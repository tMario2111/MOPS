package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type blocksHandler struct {
	db *bun.DB
}

type blockedUser struct {
	ID        uuid.UUID `bun:"id" json:"id"`
	Username  string    `bun:"username" json:"username"`
	BlockedAt time.Time `bun:"blocked_at" json:"blocked_at"`
}

func newBlocksHandler(db *bun.DB) *blocksHandler {
	return &blocksHandler{db: db}
}

func lockUserPair(ctx context.Context, tx bun.Tx, firstID, secondID uuid.UUID) error {
	userA, userB := sortUUIDs(firstID, secondID)
	var lockedIDs []uuid.UUID
	if err := tx.NewSelect().Model((*User)(nil)).
		Column("id").
		Where("id IN (?, ?) AND deleted_at IS NULL", userA, userB).
		Order("id ASC").
		For("UPDATE").
		Scan(ctx, &lockedIDs); err != nil {
		return err
	}
	if len(lockedIDs) != 2 {
		return sql.ErrNoRows
	}
	return nil
}

// POST /api/users/:id/block
func (h *blocksHandler) block(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	blockedID, err := uuid.Parse(c.Param("id"))
	if err != nil || blockedID == uuid.Nil || blockedID == userID {
		respondError(c, http.StatusBadRequest, "invalid user")
		return
	}

	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not block user")
		return
	}
	defer func() { _ = tx.Rollback() }()

	var target User
	if err := tx.NewSelect().Model(&target).
		Column("id").
		Where("id = ? AND deleted_at IS NULL", blockedID).
		Scan(ctx); errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "user not found")
		return
	} else if err != nil {
		respondError(c, http.StatusInternalServerError, "could not find user")
		return
	}
	if err := lockUserPair(ctx, tx, userID, blockedID); errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "user not found")
		return
	} else if err != nil {
		respondError(c, http.StatusInternalServerError, "could not lock user accounts")
		return
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO blocks (blocker_id, blocked_id, created_at)
		VALUES (?, ?, ?)
		ON CONFLICT (blocker_id, blocked_id) DO NOTHING
	`, userID, blockedID, time.Now().UTC()); err != nil {
		respondError(c, http.StatusInternalServerError, "could not block user")
		return
	}

	userA, userB := sortUUIDs(userID, blockedID)
	if _, err := tx.NewDelete().Model((*Friendship)(nil)).
		Where("user_a_id = ? AND user_b_id = ?", userA, userB).
		Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not remove friend connection")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not block user")
		return
	}
	c.Status(http.StatusNoContent)
}

// GET /api/blocks
func (h *blocksHandler) list(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	var users []blockedUser
	err := h.db.NewRaw(`
		SELECT u.id, u.username, b.created_at AS blocked_at
		FROM blocks AS b
		JOIN users AS u ON u.id = b.blocked_id
		WHERE b.blocker_id = ? AND u.deleted_at IS NULL
		ORDER BY u.username ASC
	`, userID).Scan(c.Request.Context(), &users)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch blocked users")
		return
	}
	c.JSON(http.StatusOK, gin.H{"blocked_users": users})
}

// DELETE /api/blocks/:id
func (h *blocksHandler) unblock(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	blockedID, err := uuid.Parse(c.Param("id"))
	if err != nil || blockedID == uuid.Nil || blockedID == userID {
		respondError(c, http.StatusBadRequest, "invalid user")
		return
	}
	if _, err := h.db.NewDelete().Model((*Block)(nil)).
		Where("blocker_id = ? AND blocked_id = ?", userID, blockedID).
		Exec(c.Request.Context()); err != nil {
		respondError(c, http.StatusInternalServerError, "could not unblock user")
		return
	}
	c.Status(http.StatusNoContent)
}
