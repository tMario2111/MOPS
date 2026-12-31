package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

const (
	// maxGroupMembers includes the creator (FR-GRP-11).
	maxGroupMembers      = 250
	maxGroupInfoCipher   = 8 * 1024
	groupRoleAdmin       = "admin"
	groupRoleMember      = "member"
	groupChangedEventTyp = "group_changed"
)

type groupsHandler struct {
	db  *bun.DB
	hub *realtimeHub
}

func newGroupsHandler(db *bun.DB, hub *realtimeHub) *groupsHandler {
	return &groupsHandler{db: db, hub: hub}
}

// groupInfoInput is the group name and description, encrypted and signed in
// the browser. The server only checks sizes; members verify the signature.
type groupInfoInput struct {
	Ciphertext string `json:"ciphertext"`
	Nonce      string `json:"nonce"`
	Signature  string `json:"signature"`
}

type createGroupRequest struct {
	ChatID      string                 `json:"chat_id"`
	MemberIDs   []string               `json:"member_ids"`
	WrappedKeys []wrappedEpochKeyInput `json:"wrapped_keys"`
	Info        groupInfoInput         `json:"info"`
}

// realtimeGroupEvent tells members to reload a group after its membership,
// info or key epoch changed.
type realtimeGroupEvent struct {
	Type   string `json:"type"`
	ChatID string `json:"chat_id"`
}

type groupInfoResponse struct {
	Ciphertext string `json:"ciphertext"`
	Nonce      string `json:"nonce"`
	Signature  string `json:"signature"`
	Epoch      int    `json:"epoch"`
	UpdatedBy  string `json:"updated_by"`
}

type groupListRow struct {
	ID                   uuid.UUID  `bun:"chat_id"`
	CurrentEpoch         int        `bun:"current_epoch"`
	RotationRequired     bool       `bun:"rotation_required"`
	EncryptedInfo        *string    `bun:"encrypted_info"`
	InfoNonce            *string    `bun:"info_nonce"`
	InfoSignature        *string    `bun:"info_signature"`
	InfoEpoch            *int       `bun:"info_epoch"`
	InfoUpdatedBy        *uuid.UUID `bun:"info_updated_by"`
	Role                 string     `bun:"role"`
	MemberCount          int        `bun:"member_count"`
	LatestMessageID      *uuid.UUID `bun:"latest_message_id"`
	LatestEpoch          *int       `bun:"latest_epoch"`
	LatestSenderID       *uuid.UUID `bun:"latest_sender_id"`
	LatestType           *string    `bun:"latest_type"`
	LatestCiphertext     *string    `bun:"latest_ciphertext"`
	LatestNonce          *string    `bun:"latest_nonce"`
	LatestSignature      *string    `bun:"latest_signature"`
	LatestClientTime     *time.Time `bun:"latest_client_timestamp"`
	LatestServerSequence *int64     `bun:"latest_server_seq"`
	SortTime             time.Time  `bun:"sort_time"`
}

// POST /api/groups
func (h *groupsHandler) create(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	var input createGroupRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	chatID, err := uuid.Parse(input.ChatID)
	if err != nil || chatID == uuid.Nil {
		respondError(c, http.StatusBadRequest, "invalid chat id")
		return
	}
	invitees, err := parseGroupInvitees(input.MemberIDs, userID)
	if err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}
	if len(invitees)+1 > maxGroupMembers {
		respondError(c, http.StatusBadRequest, "a group can have at most 250 members")
		return
	}
	members := append([]uuid.UUID{userID}, invitees...)
	wrappedKeys, err := validateGroupWrappedKeys(input.WrappedKeys, members)
	if err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateGroupInfo(input.Info); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}

	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not create group")
		return
	}
	defer func() { _ = tx.Rollback() }()

	if ok, err := canAddToGroup(ctx, tx, userID, invitees); err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify group members")
		return
	} else if !ok {
		respondError(c, http.StatusForbidden, "you can only add your friends to a group")
		return
	}

	now := time.Now().UTC()
	creatorID := userID
	epoch := 1
	chat := &Chat{
		ID:            chatID,
		Type:          "group",
		CreatedBy:     &creatorID,
		CurrentEpoch:  epoch,
		CreatedAt:     now,
		EncryptedInfo: &input.Info.Ciphertext,
		InfoNonce:     &input.Info.Nonce,
		InfoSignature: &input.Info.Signature,
		InfoEpoch:     &epoch,
		InfoUpdatedBy: &creatorID,
	}
	if _, err := tx.NewInsert().Model(chat).Exec(ctx); err != nil {
		respondError(c, http.StatusConflict, "could not create group")
		return
	}
	rows := make([]*ChatMember, 0, len(members))
	for _, memberID := range members {
		role := groupRoleMember
		if memberID == userID {
			role = groupRoleAdmin
		}
		rows = append(rows, &ChatMember{
			ChatID: chatID, UserID: memberID, Role: role, JoinedAt: now, JoinedEpoch: epoch,
		})
	}
	if _, err := tx.NewInsert().Model(&rows).Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not add group members")
		return
	}
	if err := insertEpochKeys(ctx, tx, chatID, epoch, wrappedKeys, now); err != nil {
		respondError(c, http.StatusInternalServerError, "could not store encrypted group keys")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not create group")
		return
	}
	h.publishGroupChanged(chatID, members...)
	c.JSON(http.StatusCreated, gin.H{"id": chatID.String()})
}

type groupMemberDetailRow struct {
	UserID           uuid.UUID  `bun:"user_id"`
	Username         string     `bun:"username"`
	PublicKey        string     `bun:"public_key"`
	SigningPublicKey string     `bun:"signing_public_key"`
	Role             string     `bun:"role"`
	JoinedEpoch      int        `bun:"joined_epoch"`
	JoinedAt         time.Time  `bun:"joined_at"`
	LeftAt           *time.Time `bun:"left_at"`
}

type groupMemberResponse struct {
	ID               string    `json:"id"`
	Username         string    `json:"username"`
	PublicKey        string    `json:"public_key"`
	SigningPublicKey string    `json:"signing_public_key"`
	Role             string    `json:"role"`
	JoinedEpoch      int       `json:"joined_epoch"`
	JoinedAt         time.Time `json:"joined_at"`
}

// GET /api/groups/:id returns the group's encrypted info, its members with
// their public keys and the epoch state. Former members are listed apart so
// that their earlier messages can still be verified.
func (h *groupsHandler) get(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	member, chat, ok := h.requireGroupMember(c, ctx, h.db, userID, chatID, false)
	if !ok {
		return
	}
	var rows []groupMemberDetailRow
	err := h.db.NewRaw(`
		SELECT m.user_id, u.username, u.public_key, u.signing_public_key,
			m.role, m.joined_epoch, m.joined_at, m.left_at
		FROM chat_members AS m
		JOIN users AS u ON u.id = m.user_id
		WHERE m.chat_id = ?
		ORDER BY m.joined_at ASC, m.id ASC
	`, chatID).Scan(ctx, &rows)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group members")
		return
	}
	active := make([]groupMemberResponse, 0, len(rows))
	former := make([]groupMemberResponse, 0)
	activeIDs := make(map[uuid.UUID]bool, len(rows))
	for _, row := range rows {
		if row.LeftAt == nil {
			activeIDs[row.UserID] = true
		}
	}
	for _, row := range rows {
		item := groupMemberResponse{
			ID: row.UserID.String(), Username: row.Username, PublicKey: row.PublicKey,
			SigningPublicKey: row.SigningPublicKey, Role: row.Role,
			JoinedEpoch: row.JoinedEpoch, JoinedAt: row.JoinedAt,
		}
		if row.LeftAt == nil {
			active = append(active, item)
		} else if !activeIDs[row.UserID] {
			former = append(former, item)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"id":                chat.ID.String(),
		"current_epoch":     chat.CurrentEpoch,
		"rotation_required": chat.RotationRequired,
		"role":              member.Role,
		"joined_epoch":      member.JoinedEpoch,
		"info":              groupInfoFromColumns(chat.EncryptedInfo, chat.InfoNonce, chat.InfoSignature, chat.InfoEpoch, chat.InfoUpdatedBy),
		"members":           active,
		"former_members":    former,
	})
}

type updateGroupInfoRequest struct {
	ExpectedEpoch int            `json:"expected_epoch"`
	Info          groupInfoInput `json:"info"`
}

// PUT /api/groups/:id/info replaces the encrypted name and description. Only
// admins may change them, and the info must be encrypted for the current epoch.
func (h *groupsHandler) updateInfo(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	var input updateGroupInfoRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validateGroupInfo(input.Info); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}

	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not update group")
		return
	}
	defer func() { _ = tx.Rollback() }()

	member, chat, ok := h.requireGroupMember(c, ctx, tx, userID, chatID, true)
	if !ok {
		return
	}
	if member.Role != groupRoleAdmin {
		respondError(c, http.StatusForbidden, "only group admins can change the group info")
		return
	}
	if chat.RotationRequired || input.ExpectedEpoch != chat.CurrentEpoch {
		respondError(c, http.StatusConflict, "the group changed; reload and try again")
		return
	}
	epoch := chat.CurrentEpoch
	if _, err := tx.NewUpdate().Model((*Chat)(nil)).
		Set("encrypted_info = ?", input.Info.Ciphertext).
		Set("info_nonce = ?", input.Info.Nonce).
		Set("info_signature = ?", input.Info.Signature).
		Set("info_epoch = ?", epoch).
		Set("info_updated_by = ?", userID).
		Where("id = ?", chatID).
		Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not update group")
		return
	}
	recipients, err := activeGroupMembers(ctx, tx, chatID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group members")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not update group")
		return
	}
	h.publishGroupChanged(chatID, recipients...)
	c.JSON(http.StatusOK, gin.H{
		"info": groupInfoResponse{
			Ciphertext: input.Info.Ciphertext, Nonce: input.Info.Nonce, Signature: input.Info.Signature,
			Epoch: epoch, UpdatedBy: userID.String(),
		},
	})
}

// epochChangeRequest moves a group to a new epoch: a fresh chat key sealed
// to exactly the resulting members, and the info re-encrypted under it.
type epochChangeRequest struct {
	ExpectedEpoch int                    `json:"expected_epoch"`
	WrappedKeys   []wrappedEpochKeyInput `json:"wrapped_keys"`
	Info          groupInfoInput         `json:"info"`
}

type addGroupMembersRequest struct {
	epochChangeRequest
	MemberIDs []string `json:"member_ids"`
}

// beginEpochChange checks an epoch change before anything is written. The
// chat row must be locked. It writes the error response itself.
func beginEpochChange(c *gin.Context, chat Chat, input epochChangeRequest, members []uuid.UUID) (map[uuid.UUID]string, bool) {
	if input.ExpectedEpoch != chat.CurrentEpoch {
		respondError(c, http.StatusConflict, "the group changed; reload and try again")
		return nil, false
	}
	wrappedKeys, err := validateGroupWrappedKeys(input.WrappedKeys, members)
	if err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return nil, false
	}
	if err := validateGroupInfo(input.Info); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return nil, false
	}
	return wrappedKeys, true
}

// commitEpochChange stores the new keys and info and advances the epoch.
func commitEpochChange(
	ctx context.Context, tx bun.Tx, chat Chat, actorID uuid.UUID, input epochChangeRequest,
	wrappedKeys map[uuid.UUID]string, now time.Time,
) (int, error) {
	epoch := chat.CurrentEpoch + 1
	if err := insertEpochKeys(ctx, tx, chat.ID, epoch, wrappedKeys, now); err != nil {
		return 0, err
	}
	_, err := tx.NewUpdate().Model((*Chat)(nil)).
		Set("current_epoch = ?", epoch).
		Set("rotation_required = FALSE").
		Set("encrypted_info = ?", input.Info.Ciphertext).
		Set("info_nonce = ?", input.Info.Nonce).
		Set("info_signature = ?", input.Info.Signature).
		Set("info_epoch = ?", epoch).
		Set("info_updated_by = ?", actorID).
		Where("id = ? AND current_epoch = ?", chat.ID, chat.CurrentEpoch).
		Exec(ctx)
	return epoch, err
}

// requireGroupAdmin locks the group and checks that the user is an admin.
func (h *groupsHandler) requireGroupAdmin(c *gin.Context, ctx context.Context, tx bun.Tx, userID, chatID uuid.UUID) (Chat, bool) {
	member, chat, ok := h.requireGroupMember(c, ctx, tx, userID, chatID, true)
	if !ok {
		return Chat{}, false
	}
	if member.Role != groupRoleAdmin {
		respondError(c, http.StatusForbidden, "only group admins can manage members")
		return Chat{}, false
	}
	return chat, true
}

// POST /api/groups/:id/members adds friends of the admin and rotates the key,
// so new members cannot read earlier messages.
func (h *groupsHandler) addMembers(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	var input addGroupMembersRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	invitees, err := parseGroupInvitees(input.MemberIDs, userID)
	if err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}

	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not add members")
		return
	}
	defer func() { _ = tx.Rollback() }()

	chat, ok := h.requireGroupAdmin(c, ctx, tx, userID, chatID)
	if !ok {
		return
	}
	current, err := activeGroupMembers(ctx, tx, chatID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group members")
		return
	}
	existing := make(map[uuid.UUID]bool, len(current))
	for _, id := range current {
		existing[id] = true
	}
	for _, id := range invitees {
		if existing[id] {
			respondError(c, http.StatusBadRequest, "already a group member")
			return
		}
	}
	if len(current)+len(invitees) > maxGroupMembers {
		respondError(c, http.StatusBadRequest, "a group can have at most 250 members")
		return
	}
	resulting := append(append([]uuid.UUID{}, current...), invitees...)
	wrappedKeys, ok := beginEpochChange(c, chat, input.epochChangeRequest, resulting)
	if !ok {
		return
	}
	if allowed, err := canAddToGroup(ctx, tx, userID, invitees); err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify group members")
		return
	} else if !allowed {
		respondError(c, http.StatusForbidden, "you can only add your friends to a group")
		return
	}

	now := time.Now().UTC()
	epoch, err := commitEpochChange(ctx, tx, chat, userID, input.epochChangeRequest, wrappedKeys, now)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not rotate the group key")
		return
	}
	rows := make([]*ChatMember, 0, len(invitees))
	for _, id := range invitees {
		rows = append(rows, &ChatMember{
			ChatID: chatID, UserID: id, Role: groupRoleMember, JoinedAt: now, JoinedEpoch: epoch,
		})
	}
	if _, err := tx.NewInsert().Model(&rows).Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not add members")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not add members")
		return
	}
	h.publishGroupChanged(chatID, resulting...)
	c.JSON(http.StatusOK, gin.H{"current_epoch": epoch})
}

// DELETE /api/groups/:id/members/:userId removes a member and rotates the key,
// so the removed member cannot read later messages.
func (h *groupsHandler) removeMember(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	targetID, err := uuid.Parse(c.Param("userId"))
	if err != nil || targetID == uuid.Nil {
		respondError(c, http.StatusBadRequest, "invalid member id")
		return
	}
	if targetID == userID {
		respondError(c, http.StatusBadRequest, "leave the group instead of removing yourself")
		return
	}
	var input epochChangeRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not remove member")
		return
	}
	defer func() { _ = tx.Rollback() }()

	chat, ok := h.requireGroupAdmin(c, ctx, tx, userID, chatID)
	if !ok {
		return
	}
	current, err := activeGroupMembers(ctx, tx, chatID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group members")
		return
	}
	remaining := make([]uuid.UUID, 0, len(current))
	found := false
	for _, id := range current {
		if id == targetID {
			found = true
		} else {
			remaining = append(remaining, id)
		}
	}
	if !found {
		respondError(c, http.StatusNotFound, "group member not found")
		return
	}
	wrappedKeys, ok := beginEpochChange(c, chat, input, remaining)
	if !ok {
		return
	}
	now := time.Now().UTC()
	if _, err := tx.NewUpdate().Model((*ChatMember)(nil)).
		Set("left_at = ?", now).
		Where("chat_id = ? AND user_id = ? AND left_at IS NULL", chatID, targetID).
		Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not remove member")
		return
	}
	epoch, err := commitEpochChange(ctx, tx, chat, userID, input, wrappedKeys, now)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not rotate the group key")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not remove member")
		return
	}
	h.publishGroupChanged(chatID, current...)
	c.JSON(http.StatusOK, gin.H{"current_epoch": epoch})
}

// POST /api/groups/:id/leave removes the caller from the group. The leaving
// member must not create the next key, as they would know it, so the group is
// marked for rotation and the next remaining member to open it rotates the key.
// If the last admin leaves, the longest-standing member becomes admin.
func (h *groupsHandler) leave(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not leave group")
		return
	}
	defer func() { _ = tx.Rollback() }()

	member, _, ok := h.requireGroupMember(c, ctx, tx, userID, chatID, true)
	if !ok {
		return
	}
	current, err := activeGroupMembers(ctx, tx, chatID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group members")
		return
	}
	now := time.Now().UTC()
	if _, err := tx.NewUpdate().Model((*ChatMember)(nil)).
		Set("left_at = ?", now).
		Where("id = ?", member.ID).
		Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not leave group")
		return
	}
	remaining := make([]uuid.UUID, 0, len(current))
	for _, id := range current {
		if id != userID {
			remaining = append(remaining, id)
		}
	}
	if len(remaining) > 0 {
		if _, err := tx.NewUpdate().Model((*Chat)(nil)).
			Set("rotation_required = TRUE").
			Where("id = ?", chatID).
			Exec(ctx); err != nil {
			respondError(c, http.StatusInternalServerError, "could not leave group")
			return
		}
		if member.Role == groupRoleAdmin {
			if err := promoteIfNoAdmin(ctx, tx, chatID); err != nil {
				respondError(c, http.StatusInternalServerError, "could not choose a new admin")
				return
			}
		}
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not leave group")
		return
	}
	h.publishGroupChanged(chatID, current...)
	c.Status(http.StatusNoContent)
}

// promoteIfNoAdmin makes the longest-standing active member an admin when no
// active admin is left.
func promoteIfNoAdmin(ctx context.Context, tx bun.Tx, chatID uuid.UUID) error {
	admins, err := tx.NewSelect().Model((*ChatMember)(nil)).
		Where("chat_id = ? AND left_at IS NULL AND role = ?", chatID, groupRoleAdmin).
		Count(ctx)
	if err != nil || admins > 0 {
		return err
	}
	_, err = tx.NewRaw(`
		UPDATE chat_members SET role = ?
		WHERE id = (
			SELECT id FROM chat_members
			WHERE chat_id = ? AND left_at IS NULL
			ORDER BY joined_at ASC, id ASC
			LIMIT 1
		)`, groupRoleAdmin, chatID).Exec(ctx)
	return err
}

// POST /api/groups/:id/rotate completes a pending rotation after a member
// left. Any remaining member may do it; only the first one succeeds.
func (h *groupsHandler) rotate(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	var input epochChangeRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not rotate the group key")
		return
	}
	defer func() { _ = tx.Rollback() }()

	_, chat, ok := h.requireGroupMember(c, ctx, tx, userID, chatID, true)
	if !ok {
		return
	}
	if !chat.RotationRequired {
		respondError(c, http.StatusConflict, "the group key was already rotated")
		return
	}
	current, err := activeGroupMembers(ctx, tx, chatID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group members")
		return
	}
	wrappedKeys, ok := beginEpochChange(c, chat, input, current)
	if !ok {
		return
	}
	epoch, err := commitEpochChange(ctx, tx, chat, userID, input, wrappedKeys, time.Now().UTC())
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not rotate the group key")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not rotate the group key")
		return
	}
	h.publishGroupChanged(chatID, current...)
	c.JSON(http.StatusOK, gin.H{"current_epoch": epoch})
}

// GET /api/groups/:id/key
func (h *groupsHandler) getEpochKey(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	member, chat, ok := h.requireGroupMember(c, ctx, h.db, userID, chatID, false)
	if !ok {
		return
	}

	epoch := chat.CurrentEpoch
	if rawEpoch := c.Query("epoch"); rawEpoch != "" {
		requested, err := strconv.Atoi(rawEpoch)
		if err != nil || requested < 1 || requested > chat.CurrentEpoch {
			respondError(c, http.StatusBadRequest, "invalid conversation epoch")
			return
		}
		epoch = requested
	}
	// Members cannot read history from before they joined.
	if epoch < member.JoinedEpoch {
		respondError(c, http.StatusForbidden, "this key is from before you joined the group")
		return
	}
	var key ChatEpochKey
	err := h.db.NewSelect().Model(&key).
		Where("chat_id = ? AND epoch = ? AND user_id = ?", chatID, epoch, userID).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "group key not found")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group key")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"epoch":       key.Epoch,
		"wrapped_key": key.WrappedKey,
		"wrap_nonce":  key.WrapNonce,
	})
}

// GET /api/groups/:id/messages
func (h *groupsHandler) listMessages(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	member, _, ok := h.requireGroupMember(c, c.Request.Context(), h.db, userID, chatID, false)
	if !ok {
		return
	}
	if raw, present := c.GetQuery("image"); present {
		h.downloadGroupImage(c, chatID, userID, raw)
		return
	}
	results, ok := fetchMessagePage(c, h.db, chatID, member.JoinedEpoch)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"messages": results})
}

// POST /api/groups/:id/messages
func (h *groupsHandler) sendMessage(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	input, messageID, clientTimestamp, image, ok := readGroupMessage(c)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not send message")
		return
	}
	defer func() { _ = tx.Rollback() }()

	_, chat, ok := h.requireGroupMember(c, ctx, tx, userID, chatID, true)
	if !ok {
		return
	}
	if chat.RotationRequired {
		respondError(c, http.StatusConflict, "the group key must be rotated before sending")
		return
	}
	if input.Epoch != chat.CurrentEpoch {
		respondError(c, http.StatusConflict, "conversation key has changed; reload and try again")
		return
	}
	recipients, err := activeGroupMembers(ctx, tx, chatID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group members")
		return
	}
	message, ok := insertEncryptedMessage(c, tx, chatID, userID, input, messageID, clientTimestamp)
	if !ok {
		return
	}
	if input.Type == "image" {
		// The message row isn't visible until commit. Keep the existing
		// attachment directory and use this message UUID as the blob ID.
		if err := writeGroupImage(newChatsHandler(h.db), chatID, messageID, image); err != nil {
			respondError(c, http.StatusInternalServerError, "could not store encrypted group image")
			return
		}
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not send message")
		return
	}
	response := messageResponse(*message)
	h.hub.publish(realtimeMessageEvent{Type: "message", ChatID: chatID.String(), Message: response}, recipients...)
	c.JSON(http.StatusCreated, response)
}

// A 5 MiB file plus the XChaCha20-Poly1305 tag, encoded in standard padded
// base64 for JSON. Only the image send path gets the larger request limit.
const (
	groupImageTagBytes = 16
	maxGroupImageBytes = maxImagePlaintextBytes + groupImageTagBytes
	maxGroupImageBody  = 4*((maxGroupImageBytes+2)/3) + 256*1024
)

type groupImageUpload struct {
	encryptedMessageInput
	EncryptedImage []byte `json:"encrypted_image"`
}

// Text keeps the existing 256 KiB decoder. The explicit upload flag also
// prevents a metadata-only image from being inserted without its attachment.
func readGroupMessage(c *gin.Context) (encryptedMessageInput, uuid.UUID, time.Time, []byte, bool) {
	if c.Query("image") != "1" {
		input, id, timestamp, ok := readEncryptedMessage(c)
		if ok && input.Type != "text" {
			respondError(c, http.StatusBadRequest, "group image data required")
			ok = false
		}
		return input, id, timestamp, nil, ok
	}

	var upload groupImageUpload
	fail := func(status int, reason string) (encryptedMessageInput, uuid.UUID, time.Time, []byte, bool) {
		respondError(c, status, reason)
		return encryptedMessageInput{}, uuid.Nil, time.Time{}, nil, false
	}
	if c.Request.ContentLength > maxGroupImageBody {
		return fail(http.StatusRequestEntityTooLarge, "image request too large")
	}
	body := http.MaxBytesReader(c.Writer, c.Request.Body, maxGroupImageBody)
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&upload)
	if err == nil {
		var extra json.RawMessage
		if trailing := decoder.Decode(&extra); trailing != io.EOF {
			err = trailing
			if err == nil {
				err = errors.New("unexpected trailing data")
			}
		}
	}
	if err != nil {
		var sizeError *http.MaxBytesError
		if errors.As(err, &sizeError) {
			return fail(http.StatusRequestEntityTooLarge, "image request too large")
		}
		return fail(http.StatusBadRequest, "invalid image request")
	}
	input := upload.encryptedMessageInput
	if input.Type != "image" || len(upload.EncryptedImage) <= groupImageTagBytes {
		return fail(http.StatusBadRequest, "encrypted image required")
	}
	if len(upload.EncryptedImage) > maxGroupImageBytes {
		return fail(http.StatusRequestEntityTooLarge, "encrypted image too large")
	}
	id, err := uuid.Parse(input.ID)
	if err != nil || id == uuid.Nil || id.String() != input.ID {
		return fail(http.StatusBadRequest, "invalid image message id")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, input.ClientTimestamp)
	if err != nil {
		return fail(http.StatusBadRequest, "invalid client timestamp")
	}
	if err := validateEncryptedMessage(input); err != nil {
		return fail(http.StatusBadRequest, err.Error())
	}
	return input, id, timestamp, upload.EncryptedImage, true
}

// Use the same private <chat UUID>/<blob UUID>.bin layout as direct
// attachments. A group message's own ID is its blob ID. The caller inserts
// the message first, then writes here before committing the transaction.
// Never overwrite a pre-existing file, even if a client reuses a UUID.
func writeGroupImage(store *chatsHandler, chatID, messageID uuid.UUID, image []byte) error {
	if len(image) <= groupImageTagBytes || len(image) > maxGroupImageBytes {
		return errors.New("invalid encrypted image size")
	}
	path, ok := store.encryptedBlobPath(chatID, messageID.String())
	if !ok {
		return errors.New("invalid group attachment path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(image)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	return nil
}

// GET /api/groups/:id/messages?image=<message UUID>
// The caller already checked membership. Recheck it against the actual
// message so leaving and rejoining cannot expose earlier attachments.
const groupImageQuery = `
	SELECT m.id
	FROM messages AS m
	JOIN chats AS g ON g.id = m.chat_id AND g.type = 'group'
	JOIN chat_members AS mine ON mine.chat_id = m.chat_id
	WHERE m.chat_id = ? AND m.id = ? AND m.type = 'image'
	  AND mine.user_id = ? AND mine.left_at IS NULL
	  AND m.epoch BETWEEN mine.joined_epoch AND g.current_epoch
`

func (h *groupsHandler) downloadGroupImage(c *gin.Context, chatID, userID uuid.UUID, raw string) {
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	messageID, err := uuid.Parse(raw)
	if err != nil || messageID == uuid.Nil {
		respondError(c, http.StatusBadRequest, "invalid image message id")
		return
	}
	var row struct {
		ID uuid.UUID `bun:"id"`
	}
	err = h.db.NewRaw(groupImageQuery, chatID, messageID, userID).Scan(c.Request.Context(), &row)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "attachment not found")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify group image access")
		return
	}
	serveGroupImage(c, newChatsHandler(h.db), chatID, row.ID)
}

func serveGroupImage(c *gin.Context, store *chatsHandler, chatID, messageID uuid.UUID) {
	path, valid := store.encryptedBlobPath(chatID, messageID.String())
	if !valid {
		respondError(c, http.StatusNotFound, "attachment not found")
		return
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		respondError(c, http.StatusNotFound, "attachment not found")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not open encrypted image")
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= groupImageTagBytes || info.Size() > maxGroupImageBytes {
		respondError(c, http.StatusInternalServerError, "invalid encrypted image file")
		return
	}
	c.Header("Content-Type", "application/octet-stream")
	http.ServeContent(c.Writer, c.Request, info.Name(), info.ModTime(), file)
}

// listGroupConversations returns the viewer's groups for GET /api/chats. The
// latest message only considers epochs the viewer can read.
func listGroupConversations(ctx context.Context, db bun.IDB, userID uuid.UUID) ([]sortableConversation, error) {
	var rows []groupListRow
	err := db.NewRaw(`
		SELECT c.id AS chat_id, c.current_epoch, c.rotation_required,
			c.encrypted_info, c.info_nonce, c.info_signature, c.info_epoch, c.info_updated_by,
			mine.role,
			(SELECT count(*) FROM chat_members AS active
				WHERE active.chat_id = c.id AND active.left_at IS NULL) AS member_count,
			latest.id AS latest_message_id, latest.epoch AS latest_epoch,
			latest.sender_id AS latest_sender_id, latest.type AS latest_type,
			latest.ciphertext AS latest_ciphertext, latest.nonce AS latest_nonce,
			latest.signature AS latest_signature,
			latest.client_timestamp AS latest_client_timestamp,
			latest.server_seq AS latest_server_seq,
			COALESCE(latest.created_at, c.created_at) AS sort_time
		FROM chats AS c
		JOIN chat_members AS mine
			ON mine.chat_id = c.id AND mine.user_id = ? AND mine.left_at IS NULL
		LEFT JOIN LATERAL (
			SELECT id, epoch, sender_id, type, ciphertext, nonce, signature,
				client_timestamp, server_seq, created_at
			FROM messages
			WHERE chat_id = c.id AND epoch >= mine.joined_epoch
			ORDER BY server_seq DESC
			LIMIT 1
		) AS latest ON TRUE
		WHERE c.type = 'group'
	`, userID).Scan(ctx, &rows)
	if err != nil {
		return nil, err
	}

	result := make([]sortableConversation, 0, len(rows))
	for _, row := range rows {
		item := gin.H{
			"type":              "group",
			"id":                row.ID.String(),
			"current_epoch":     row.CurrentEpoch,
			"rotation_required": row.RotationRequired,
			"role":              row.Role,
			"member_count":      row.MemberCount,
			"info":              groupInfoFromColumns(row.EncryptedInfo, row.InfoNonce, row.InfoSignature, row.InfoEpoch, row.InfoUpdatedBy),
			"latest_message":    nil,
			"activity_at":       row.SortTime,
		}
		if row.LatestMessageID != nil {
			item["latest_message"] = chatMessageResponse{
				ID:              row.LatestMessageID.String(),
				Epoch:           *row.LatestEpoch,
				SenderID:        row.LatestSenderID.String(),
				Type:            *row.LatestType,
				Ciphertext:      *row.LatestCiphertext,
				Nonce:           *row.LatestNonce,
				Signature:       *row.LatestSignature,
				ClientTimestamp: *row.LatestClientTime,
				ServerSeq:       *row.LatestServerSequence,
			}
		}
		result = append(result, sortableConversation{item: item, sortTime: row.SortTime})
	}
	return result, nil
}

// requireGroupMember loads the user's active membership and the group chat.
// With lock set, the chat row is locked for the rest of the transaction so
// that epoch and membership changes are serialised. It writes the error
// response itself.
func (h *groupsHandler) requireGroupMember(
	c *gin.Context, ctx context.Context, db bun.IDB, userID, chatID uuid.UUID, lock bool,
) (ChatMember, Chat, bool) {
	var chat Chat
	query := db.NewSelect().Model(&chat).Where("id = ? AND type = 'group'", chatID)
	if lock {
		query = query.For("UPDATE")
	}
	if err := query.Scan(ctx); errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "group not found")
		return ChatMember{}, Chat{}, false
	} else if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch group")
		return ChatMember{}, Chat{}, false
	}
	var member ChatMember
	err := db.NewSelect().Model(&member).
		Where("chat_id = ? AND user_id = ? AND left_at IS NULL", chatID, userID).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "group not found")
		return ChatMember{}, Chat{}, false
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify group membership")
		return ChatMember{}, Chat{}, false
	}
	return member, chat, true
}

func (h *groupsHandler) publishGroupChanged(chatID uuid.UUID, userIDs ...uuid.UUID) {
	h.hub.publish(realtimeGroupEvent{Type: groupChangedEventTyp, ChatID: chatID.String()}, userIDs...)
}

func activeGroupMembers(ctx context.Context, db bun.IDB, chatID uuid.UUID) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := db.NewSelect().Model((*ChatMember)(nil)).
		Column("user_id").
		Where("chat_id = ? AND left_at IS NULL", chatID).
		Order("joined_at ASC", "id ASC").
		Scan(ctx, &ids)
	return ids, err
}

// canAddToGroup reports whether every invitee is an active account, an accepted
// friend of the actor, and not blocked by or blocking the actor.
func canAddToGroup(ctx context.Context, db bun.IDB, actorID uuid.UUID, invitees []uuid.UUID) (bool, error) {
	if len(invitees) == 0 {
		return true, nil
	}
	count, err := db.NewSelect().Model((*User)(nil)).
		Where("id IN (?)", bun.In(invitees)).
		Where("deleted_at IS NULL").
		Where(`EXISTS (
			SELECT 1 FROM friendships AS f
			WHERE f.user_a_id = LEAST(?::uuid, "user"."id")
				AND f.user_b_id = GREATEST(?::uuid, "user"."id")
				AND f.status = 'accepted'
		)`, actorID, actorID).
		Where(`NOT EXISTS (
			SELECT 1 FROM blocks AS b
			WHERE (b.blocker_id = ? AND b.blocked_id = "user"."id")
				OR (b.blocker_id = "user"."id" AND b.blocked_id = ?)
		)`, actorID, actorID).
		Count(ctx)
	if err != nil {
		return false, err
	}
	return int(count) == len(invitees), nil
}

func insertEpochKeys(
	ctx context.Context, tx bun.Tx, chatID uuid.UUID, epoch int, wrappedKeys map[uuid.UUID]string, now time.Time,
) error {
	keys := make([]*ChatEpochKey, 0, len(wrappedKeys))
	for memberID, wrappedKey := range wrappedKeys {
		keys = append(keys, &ChatEpochKey{
			ChatID: chatID, Epoch: epoch, UserID: memberID, WrappedKey: wrappedKey, WrapNonce: "", CreatedAt: now,
		})
	}
	_, err := tx.NewInsert().Model(&keys).Exec(ctx)
	return err
}

// parseGroupInvitees parses the members to add, without the acting user.
func parseGroupInvitees(raw []string, actorID uuid.UUID) ([]uuid.UUID, error) {
	if len(raw) == 0 {
		return nil, errors.New("choose at least one friend")
	}
	if len(raw) >= maxGroupMembers {
		return nil, errors.New("a group can have at most 250 members")
	}
	seen := make(map[uuid.UUID]bool, len(raw))
	ids := make([]uuid.UUID, 0, len(raw))
	for _, value := range raw {
		id, err := uuid.Parse(value)
		if err != nil || id == uuid.Nil || id == actorID {
			return nil, errors.New("invalid member id")
		}
		if seen[id] {
			return nil, errors.New("duplicate member id")
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, nil
}

// validateGroupWrappedKeys requires exactly one sealed chat key per member.
func validateGroupWrappedKeys(inputs []wrappedEpochKeyInput, members []uuid.UUID) (map[uuid.UUID]string, error) {
	expected := make(map[uuid.UUID]bool, len(members))
	for _, id := range members {
		expected[id] = true
	}
	if len(inputs) != len(expected) {
		return nil, errors.New("a wrapped key is required for every group member")
	}
	result := make(map[uuid.UUID]string, len(inputs))
	for _, input := range inputs {
		id, err := uuid.Parse(input.UserID)
		if err != nil || !expected[id] {
			return nil, errors.New("wrapped key has an invalid member")
		}
		if _, exists := result[id]; exists {
			return nil, errors.New("duplicate wrapped key member")
		}
		key, err := decodeMessage(input.WrappedKey, maxWrappedChatKey)
		if err != nil || len(key) != 80 {
			return nil, errors.New("wrapped chat key is invalid")
		}
		result[id] = input.WrappedKey
	}
	return result, nil
}

func validateGroupInfo(input groupInfoInput) error {
	ciphertext, err := decodeMessage(input.Ciphertext, maxGroupInfoCipher*2)
	if err != nil || len(ciphertext) < 16 || len(ciphertext) > maxGroupInfoCipher {
		return errors.New("invalid encrypted group info")
	}
	nonce, err := decodeMessage(input.Nonce, 64)
	if err != nil || len(nonce) != 24 {
		return errors.New("invalid group info nonce")
	}
	signature, err := decodeMessage(input.Signature, 128)
	if err != nil || len(signature) != 64 {
		return errors.New("invalid group info signature")
	}
	return nil
}

func groupInfoFromColumns(
	ciphertext, nonce, signature *string, epoch *int, updatedBy *uuid.UUID,
) *groupInfoResponse {
	if ciphertext == nil || nonce == nil || signature == nil || epoch == nil || updatedBy == nil {
		return nil
	}
	return &groupInfoResponse{
		Ciphertext: *ciphertext,
		Nonce:      *nonce,
		Signature:  *signature,
		Epoch:      *epoch,
		UpdatedBy:  updatedBy.String(),
	}
}
