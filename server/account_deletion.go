package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type accountDeletionStartRequest struct {
	OpaqueRequest string `json:"opaque_request"`
}

type accountDeletionStartResponse struct {
	DeletionID     string `json:"deletion_id"`
	OpaqueResponse string `json:"opaque_response"`
}

type accountDeletionFinishRequest struct {
	DeletionID   string `json:"deletion_id"`
	OpaqueFinish string `json:"opaque_finish"`
	Username     string `json:"username"`
	TOTPCode     string `json:"totp_code"`
}

// errAccountChanged means the password changed between the proof and the
// deletion, so the proof no longer matches the account.
var errAccountChanged = errors.New("account changed during deletion")

// accountDeletion is what a deletion removed and who has to be told.
type accountDeletion struct {
	// directChats were deleted with all their messages; their encrypted
	// attachments are removed after the commit.
	directChats []uuid.UUID
	// notify lists, per conversation, the members who should reload it.
	notify map[uuid.UUID][]uuid.UUID
}

// POST /api/auth/account/delete/start
//
// The client proves the password with an OPAQUE login before the account is
// deleted, so a stolen session alone cannot delete it.
func (h *authHandler) accountDeletionStart(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	var request accountDeletionStartRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	user, ok := h.activeUser(c, userID)
	if !ok {
		return
	}
	proof, response, ok := h.startPasswordProof(c, user, request.OpaqueRequest, "opaque_request")
	if !ok {
		return
	}
	id := uuid.New()
	if err := h.state.putAccountDeletion(id, proof); err != nil {
		respondError(c, http.StatusInternalServerError, "could not store account deletion state")
		return
	}
	c.JSON(http.StatusOK, accountDeletionStartResponse{
		DeletionID:     id.String(),
		OpaqueResponse: response,
	})
}

// POST /api/auth/account/delete/finish
//
// Deletes the account and the data that belongs to it, after the password
// proof, the typed username and, when enabled, the second factor.
func (h *authHandler) accountDeletionFinish(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	var request accountDeletionFinishRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	deletionID, err := uuid.Parse(request.DeletionID)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid deletion_id")
		return
	}
	// Each attempt is single-use, so a captured finish cannot be replayed.
	proof, err := h.state.takeAccountDeletion(deletionID)
	if badgerStateError(err) || (err == nil && proof.UserID != userID) {
		respondError(c, http.StatusGone, "account deletion expired; try again")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not load account deletion state")
		return
	}
	if !h.finishPasswordProof(c, proof, request.OpaqueFinish) {
		return
	}
	user, ok := h.activeUser(c, userID)
	if !ok {
		return
	}
	if strings.TrimSpace(request.Username) != user.Username {
		respondError(c, http.StatusBadRequest, "type your username to confirm the deletion")
		return
	}
	if _, ok := h.verifyAccountTOTP(c, user, request.TOTPCode); !ok {
		return
	}

	deletion, err := deleteAccount(c.Request.Context(), h.db, user)
	if errors.Is(err, errAccountChanged) {
		respondError(c, http.StatusConflict, "account changed during the deletion; try again")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not delete the account")
		return
	}

	// The account is deleted; the rest only cleans up.
	h.removeAttachments(deletion.directChats)
	stateErr := h.state.deleteUserState(user.ID)
	h.hub.endUser(user.ID)
	for chatID, members := range deletion.notify {
		h.hub.publish(realtimeGroupEvent{Type: groupChangedEventTyp, ChatID: chatID.String()}, members...)
	}
	clearSessionCookie(c)
	if stateErr != nil {
		respondError(c, http.StatusInternalServerError, "account deleted but its sessions could not be signed out")
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *authHandler) activeUser(c *gin.Context, userID uuid.UUID) (User, bool) {
	var user User
	if err := h.db.NewSelect().Model(&user).
		Where("id = ?", userID).
		Where("deleted_at IS NULL").
		Scan(c.Request.Context()); err != nil {
		respondError(c, http.StatusNotFound, "account not found")
		return User{}, false
	}
	return user, true
}

func (h *authHandler) removeAttachments(chatIDs []uuid.UUID) {
	if h.attachmentDir == "" {
		return
	}
	for _, chatID := range chatIDs {
		if err := os.RemoveAll(filepath.Join(h.attachmentDir, chatID.String())); err != nil {
			log.Printf("could not remove the attachments of deleted conversation %s: %v", chatID, err)
		}
	}
}

// deleteAccount removes the account in one transaction:
//
//   - its direct conversations, with the other member's messages too, since a
//     conversation with a deleted account cannot continue;
//   - the messages it sent, its wrapped keys and its memberships in groups.
//     Groups it was in get a new key, as when a member leaves, and groups left
//     without members are deleted;
//   - its friendships, friend requests and blocks;
//   - the account row. References that only record who did something
//     (group creator, info signer, audit log) are cleared.
func deleteAccount(ctx context.Context, db *bun.DB, user User) (accountDeletion, error) {
	result := accountDeletion{notify: map[uuid.UUID][]uuid.UUID{}}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer func() { _ = tx.Rollback() }()

	// Locking the account makes a concurrent password change or reset wait,
	// and the OPAQUE record check fails if one committed after the proof.
	var lockedID uuid.UUID
	err = tx.NewSelect().Model((*User)(nil)).
		Column("id").
		Where("id = ? AND opaque_record = ?", user.ID, user.OpaqueRecord).
		For("UPDATE").
		Scan(ctx, &lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		return result, errAccountChanged
	}
	if err != nil {
		return result, err
	}

	var memberships []struct {
		ChatID uuid.UUID `bun:"chat_id"`
		Type   string    `bun:"type"`
		Role   string    `bun:"role"`
		Active bool      `bun:"active"`
	}
	if err := tx.NewRaw(`
		SELECT member.chat_id, chat.type, member.role, member.left_at IS NULL AS active
		FROM chat_members AS member
		JOIN chats AS chat ON chat.id = member.chat_id
		WHERE member.user_id = ?
		ORDER BY member.chat_id
		FOR UPDATE OF chat
	`, user.ID).Scan(ctx, &memberships); err != nil {
		return result, err
	}
	type groupMembership struct{ active, admin bool }
	groups := map[uuid.UUID]*groupMembership{}
	var groupIDs []uuid.UUID
	for _, membership := range memberships {
		if membership.Type == "direct" {
			result.directChats = append(result.directChats, membership.ChatID)
			continue
		}
		// A member who left and was added again has more than one row.
		group, seen := groups[membership.ChatID]
		if !seen {
			group = &groupMembership{}
			groups[membership.ChatID] = group
			groupIDs = append(groupIDs, membership.ChatID)
		}
		if membership.Active {
			group.active = true
			group.admin = group.admin || membership.Role == groupRoleAdmin
		}
	}

	if len(result.directChats) > 0 {
		var peers []struct {
			ChatID uuid.UUID `bun:"chat_id"`
			UserID uuid.UUID `bun:"user_id"`
		}
		if err := tx.NewSelect().Model((*ChatMember)(nil)).
			Column("chat_id", "user_id").
			Where("chat_id IN (?) AND user_id <> ? AND left_at IS NULL", bun.In(result.directChats), user.ID).
			Scan(ctx, &peers); err != nil {
			return result, err
		}
		for _, peer := range peers {
			result.notify[peer.ChatID] = append(result.notify[peer.ChatID], peer.UserID)
		}
		if err := deleteChats(ctx, tx, result.directChats); err != nil {
			return result, err
		}
	}

	for _, owned := range []struct {
		model  any
		column string
	}{
		{(*Message)(nil), "sender_id"},
		{(*ChatEpochKey)(nil), "user_id"},
		{(*ChatMember)(nil), "user_id"},
	} {
		if _, err := tx.NewDelete().Model(owned.model).
			Where("? = ?", bun.Ident(owned.column), user.ID).
			Exec(ctx); err != nil {
			return result, err
		}
	}

	var emptyGroups, rotatedGroups []uuid.UUID
	for _, chatID := range groupIDs {
		remaining, err := activeGroupMembers(ctx, tx, chatID)
		if err != nil {
			return result, err
		}
		if len(remaining) == 0 {
			emptyGroups = append(emptyGroups, chatID)
			continue
		}
		result.notify[chatID] = remaining
		group := groups[chatID]
		if group.active {
			rotatedGroups = append(rotatedGroups, chatID)
		}
		if group.admin {
			if err := promoteIfNoAdmin(ctx, tx, chatID); err != nil {
				return result, err
			}
		}
	}
	if err := deleteChats(ctx, tx, emptyGroups); err != nil {
		return result, err
	}

	// The deleted account knew the current key of the groups it was in. Info
	// it signed can no longer be verified, so it loses its signer and the
	// rotation signs it again.
	rotation := tx.NewUpdate().Model((*Chat)(nil)).
		Set("rotation_required = TRUE").
		Set("info_updated_by = CASE WHEN info_updated_by = ? THEN NULL ELSE info_updated_by END", user.ID).
		Where("info_updated_by = ?", user.ID)
	if len(rotatedGroups) > 0 {
		rotation = rotation.WhereOr("id IN (?)", bun.In(rotatedGroups))
	}
	if _, err := rotation.Exec(ctx); err != nil {
		return result, err
	}
	if _, err := tx.NewUpdate().Model((*Chat)(nil)).
		Set("created_by = NULL").
		Where("created_by = ?", user.ID).
		Exec(ctx); err != nil {
		return result, err
	}
	if _, err := tx.NewUpdate().Model((*AdminAuditLog)(nil)).
		Set("admin_id = NULL").
		Where("admin_id = ?", user.ID).
		Exec(ctx); err != nil {
		return result, err
	}
	if _, err := tx.NewDelete().Model((*Friendship)(nil)).
		Where("user_a_id = ? OR user_b_id = ? OR initiated_by = ?", user.ID, user.ID, user.ID).
		Exec(ctx); err != nil {
		return result, err
	}
	if _, err := tx.NewDelete().Model((*Block)(nil)).
		Where("blocker_id = ? OR blocked_id = ?", user.ID, user.ID).
		Exec(ctx); err != nil {
		return result, err
	}
	if _, err := tx.NewDelete().Model((*User)(nil)).
		Where("id = ?", user.ID).
		Exec(ctx); err != nil {
		return result, err
	}
	if err := tx.Commit(); err != nil {
		return result, err
	}
	return result, nil
}

// deleteChats deletes conversations with their messages, keys and members.
func deleteChats(ctx context.Context, tx bun.Tx, chatIDs []uuid.UUID) error {
	if len(chatIDs) == 0 {
		return nil
	}
	for _, model := range []any{(*Message)(nil), (*ChatEpochKey)(nil), (*ChatMember)(nil)} {
		if _, err := tx.NewDelete().Model(model).
			Where("chat_id IN (?)", bun.In(chatIDs)).
			Exec(ctx); err != nil {
			return err
		}
	}
	_, err := tx.NewDelete().Model((*Chat)(nil)).
		Where("id IN (?)", bun.In(chatIDs)).
		Exec(ctx)
	return err
}
