package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type friendsHandler struct {
	db *bun.DB
}

type sendFriendRequest struct {
	RecipientUsername string `json:"recipient_username"`
}

type friendRequestResponse struct {
	Action string `json:"action" binding:"required,oneof=accept decline"`
}

func newFriendsHandler(db *bun.DB) *friendsHandler {
	return &friendsHandler{db: db}
}

func sortUUIDs(u1, u2 uuid.UUID) (uuid.UUID, uuid.UUID) {
	if strings.Compare(u1.String(), u2.String()) < 0 {
		return u1, u2
	}
	return u2, u1
}

// POST /api/friends/request
func (h *friendsHandler) sendRequest(c *gin.Context) {
	userId := c.MustGet("user_id").(uuid.UUID)
	var input sendFriendRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	// Debug log to terminal
	fmt.Printf("DEBUG INPUT -> Raw JSON bind result: %+v (Length: %d)\n", input, len(input.RecipientUsername))

	targetUsername := strings.ToLower(strings.TrimSpace(input.RecipientUsername))
	if targetUsername == "" {
		respondError(c, http.StatusBadRequest, "invalid target username")
		return
	}

	ctx := c.Request.Context()
	var recipient User
	if err := h.db.NewSelect().Model(&recipient).Where("username = ? AND deleted_at IS NULL", targetUsername).Scan(ctx); err != nil {
		respondError(c, http.StatusNotFound, "user not found")
		return
	}

	if recipient.ID == userId {
		respondError(c, http.StatusBadRequest, "cannot send friend request to yourself")
		return
	}

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not send friend request")
		return
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockUserPair(ctx, tx, userId, recipient.ID); errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "user not found")
		return
	} else if err != nil {
		respondError(c, http.StatusInternalServerError, "could not lock user accounts")
		return
	}

	blockedCount, err := tx.NewSelect().Model((*Block)(nil)).
		Where("(blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)",
			userId, recipient.ID, recipient.ID, userId).
		Count(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not check user restrictions")
		return
	}
	if blockedCount > 0 {
		respondError(c, http.StatusForbidden, "cannot interact with this user")
		return
	}

	userA, userB := sortUUIDs(userId, recipient.ID)

	var existing Friendship
	err = tx.NewSelect().Model(&existing).
		Where("user_a_id = ? AND user_b_id = ?", userA, userB).
		Scan(ctx)

	if err == nil {
		if existing.Status == "accepted" {
			respondError(c, http.StatusConflict, "already friends")
			return
		}
		if existing.Status == "pending" {
			respondError(c, http.StatusConflict, "a friend request already exists between these users")
			return
		}
		// If previously declined, allow re-initiating by updating the record
		existing.Status = "pending"
		existing.InitiatedBy = userId
		existing.CreatedAt = time.Now().UTC()
		existing.RespondedAt = nil
		_, err = tx.NewUpdate().Model(&existing).WherePK().Exec(ctx)
		if err != nil {
			respondError(c, http.StatusInternalServerError, "could not update friend request")
			return
		}
		if err := tx.Commit(); err != nil {
			respondError(c, http.StatusInternalServerError, "could not update friend request")
			return
		}
		c.JSON(http.StatusOK, gin.H{"message": "friend request sent successfully"})
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusInternalServerError, "could not check existing friend request")
		return
	}
	friendship := &Friendship{
		UserAID:     userA,
		UserBID:     userB,
		Status:      "pending",
		InitiatedBy: userId,
		CreatedAt:   time.Now().UTC(),
	}

	if _, err := tx.NewInsert().Model(friendship).Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not send friend request")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not send friend request")
		return
	}

	c.JSON(http.StatusCreated, gin.H{"message": "friend request sent successfully"})
}

// GET /api/friends/requests
func (h *friendsHandler) listRequests(c *gin.Context) {
	userId := c.MustGet("user_id").(uuid.UUID)
	ctx := c.Request.Context()

	var friendships []Friendship
	err := h.db.NewSelect().Model(&friendships).
		Relation("UserA").
		Relation("UserB").
		Relation("Initiator").
		Where("(user_a_id = ? OR user_b_id = ?) AND status = ? AND initiated_by != ?", userId, userId, "pending", userId).
		Scan(ctx)

	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch friend requests")
		return
	}
	type RequestDTO struct {
		ID         int64     `json:"id"`
		FromUser   string    `json:"from_username"`
		FromID     string    `json:"from_user_id"`
		CreatedAt  time.Time `json:"created_at"`
		IsIncoming bool      `json:"is_incoming"`
	}

	var results []RequestDTO
	for _, f := range friendships {
		var fromUser *User
		isIncoming := f.InitiatedBy != userId
		if f.InitiatedBy == f.UserAID {
			fromUser = f.UserA
		} else {
			fromUser = f.UserB
		}

		results = append(results, RequestDTO{
			ID:         f.ID,
			FromUser:   fromUser.Username,
			FromID:     fromUser.ID.String(),
			CreatedAt:  f.CreatedAt,
			IsIncoming: isIncoming,
		})
	}

	c.JSON(http.StatusOK, gin.H{"requests": results})
}

// PUT /api/friends/requests/:id
func (h *friendsHandler) respondRequest(c *gin.Context) {
	userId := c.MustGet("user_id").(uuid.UUID)
	requestId := c.Param("id")

	var input friendRequestResponse
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "Invalid request body")
		return
	}
	ctx := c.Request.Context()
	var initial Friendship
	if err := h.db.NewSelect().Model(&initial).
		Where("id = ? AND status = ?", requestId, "pending").
		Scan(ctx); err != nil {
		respondError(c, http.StatusNotFound, "pending request not found")
		return
	}
	if (initial.UserAID != userId && initial.UserBID != userId) || initial.InitiatedBy == userId {
		respondError(c, http.StatusForbidden, "not authorized to respond to this request")
		return
	}
	otherUserID := initial.UserAID
	if otherUserID == userId {
		otherUserID = initial.UserBID
	}

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not update friend request")
		return
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockUserPair(ctx, tx, userId, otherUserID); err != nil {
		respondError(c, http.StatusInternalServerError, "could not lock user accounts")
		return
	}

	var friendship Friendship
	err = tx.NewSelect().Model(&friendship).
		Where("id = ? AND status = ?", requestId, "pending").
		For("UPDATE").
		Scan(ctx)
	if err != nil {
		respondError(c, http.StatusNotFound, "pending request not found")
		return
	}
	blockedCount, err := tx.NewSelect().Model((*Block)(nil)).
		Where("(blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)",
			userId, otherUserID, otherUserID, userId).
		Count(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not check user restrictions")
		return
	}
	if blockedCount > 0 {
		respondError(c, http.StatusForbidden, "cannot interact with this user")
		return
	}
	now := time.Now().UTC()
	if input.Action == "accept" {
		friendship.Status = "accepted"
		friendship.RespondedAt = &now
	} else {
		friendship.Status = "declined"
		friendship.RespondedAt = &now
	}
	_, err = tx.NewUpdate().Model(&friendship).Column("status", "responded_at").Where("id  = ?", friendship.ID).Exec(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "updating friend request status failed")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "updating friend request status failed")
		return
	}

	c.JSON(http.StatusOK, gin.H{"Status": friendship.Status})
}

// GET /api/friends
func (h *friendsHandler) getFriends(c *gin.Context) {
	userId := c.MustGet("user_id").(uuid.UUID)
	ctx := c.Request.Context()

	var friendships []Friendship
	err := h.db.NewSelect().Model(&friendships).Relation("UserA").Relation("UserB").
		Where("(user_a_id=? OR user_b_id=?) AND status=?", userId, userId, "accepted").
		Where("NOT EXISTS (?)", h.db.NewSelect().Model((*Block)(nil)).
			ColumnExpr("1").
			Where("(blocker_id = ? AND blocked_id IN (user_a_id, user_b_id)) OR (blocked_id = ? AND blocker_id IN (user_a_id, user_b_id))", userId, userId)).
		Scan(ctx)

	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch friends list")
		return
	}
	type FriendDTO struct {
		ID               string    `json:"id"`
		Username         string    `json:"username"`
		PublicKey        string    `json:"public_key"`
		SigningPublicKey string    `json:"signing_public_key"`
		Since            time.Time `json:"since"`
	}
	var friends []FriendDTO
	for _, f := range friendships {
		var friend *User
		if f.UserAID == userId {
			friend = f.UserB
		} else {
			friend = f.UserA
		}

		friends = append(friends, FriendDTO{
			ID:               friend.ID.String(),
			Username:         friend.Username,
			PublicKey:        friend.PublicKey, // Needed for future E2EE session setup!
			SigningPublicKey: friend.SigningPublicKey,
			Since:            *f.RespondedAt,
		})
	}
	c.JSON(http.StatusOK, gin.H{"friends": friends})
}

// DELETE /api/friends/:id
func (h *friendsHandler) removeFriend(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	friendID, err := uuid.Parse(c.Param("id"))
	if err != nil || friendID == uuid.Nil || friendID == userID {
		respondError(c, http.StatusBadRequest, "invalid friend")
		return
	}

	userA, userB := sortUUIDs(userID, friendID)
	result, err := h.db.NewDelete().Model((*Friendship)(nil)).
		Where("user_a_id = ? AND user_b_id = ? AND status = ?", userA, userB, "accepted").
		Exec(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not remove friend")
		return
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not remove friend")
		return
	}
	if rowsAffected == 0 {
		respondError(c, http.StatusNotFound, "friend not found")
		return
	}

	c.Status(http.StatusNoContent)
}
