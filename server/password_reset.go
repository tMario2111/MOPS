package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/dgraph-io/badger/v4"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

const (
	badgerPasswordResetPrefix = "password-reset:"
	passwordResetStateTTL     = 10 * time.Minute
	passwordResetMaxAttempts  = 3
)

var errPasswordResetAttemptsExceeded = errors.New("password reset attempts exceeded")

// pendingPasswordResetState is a forgotten-password reset. UserID is uuid.Nil
// when no account matched the identifier: the reset then behaves like a real
// one but its code can never be entered correctly.
type pendingPasswordResetState struct {
	UserID   uuid.UUID `json:"user_id"`
	CodeHash string    `json:"code_hash"`
	Attempts int       `json:"attempts"`
	Verified bool      `json:"verified"`
	Created  time.Time `json:"created"`
}

type passwordResetStartRequest struct {
	Identifier string `json:"identifier"`
}

type passwordResetVerifyRequest struct {
	ResetID string `json:"reset_id"`
	Code    string `json:"code"`
}

type passwordResetRegisterRequest struct {
	ResetID       string `json:"reset_id"`
	OpaqueRequest string `json:"opaque_request"`
}

type passwordResetFinishRequest struct {
	ResetID      string `json:"reset_id"`
	OpaqueRecord string `json:"opaque_record"`
	TOTPCode     string `json:"totp_code"`
	accountKeyMaterial
}

// identityKeyColumns are replaced on reset in addition to passwordColumns: a
// reset creates a new identity because the old private keys cannot be
// unwrapped without the forgotten password.
var identityKeyColumns = []string{"public_key", "signing_public_key"}

// POST /api/auth/password/reset/start
//
// The response is the same whether or not an account matches, so the endpoint
// cannot be used to find out which usernames or emails are registered.
func (h *authHandler) passwordResetStart(c *gin.Context) {
	var request passwordResetStartRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	identifier := strings.ToLower(strings.TrimSpace(request.Identifier))
	column := "username"
	if strings.Contains(identifier, "@") {
		column = "email"
		if len(identifier) < 3 || len(identifier) > 320 {
			respondError(c, http.StatusBadRequest, "enter your username or email")
			return
		}
	} else if validateUsername(identifier) != nil {
		respondError(c, http.StatusBadRequest, "enter your username or email")
		return
	}

	var user User
	err := h.db.NewSelect().Model(&user).
		Column("id", "email").
		Where("? = ?", bun.Ident(column), identifier).
		Where("deleted_at IS NULL").
		Scan(c.Request.Context())
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusInternalServerError, "could not start the password reset")
		return
	}

	code, err := generateVerificationCode()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not create the reset code")
		return
	}
	id := uuid.New()
	if err := h.state.putPasswordReset(id, pendingPasswordResetState{
		UserID:   user.ID,
		CodeHash: hashVerificationCode(code),
		Created:  time.Now().UTC(),
	}); err != nil {
		respondError(c, http.StatusInternalServerError, "could not store password reset state")
		return
	}
	if user.ID != uuid.Nil {
		log.Printf("mock password reset code for %s (%s): %s", user.Email, id, code)
	}
	c.JSON(http.StatusOK, gin.H{"reset_id": id.String()})
}

// POST /api/auth/password/reset/verify
func (h *authHandler) passwordResetVerify(c *gin.Context) {
	var request passwordResetVerifyRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	resetID, err := uuid.Parse(request.ResetID)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid reset_id")
		return
	}
	state, remaining, err := h.state.verifyPasswordReset(resetID, strings.ToUpper(strings.TrimSpace(request.Code)))
	if errors.Is(err, errPasswordResetAttemptsExceeded) {
		respondError(c, http.StatusGone, "too many incorrect codes; start the reset again")
		return
	}
	if badgerStateError(err) {
		respondError(c, http.StatusGone, "the reset code expired; start the reset again")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify the reset code")
		return
	}
	if !state.Verified {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":              "invalid reset code",
			"attempts_remaining": remaining,
		})
		return
	}
	user, ok := h.loadResetUser(c, state)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"verified":      true,
		"requires_totp": user.TOTPSecretEncrypted != nil && *user.TOTPSecretEncrypted != "",
	})
}

// POST /api/auth/password/reset/register starts the OPAQUE registration of the
// new password once the emailed code was verified.
func (h *authHandler) passwordResetRegister(c *gin.Context) {
	var request passwordResetRegisterRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	state, ok := h.verifiedPasswordReset(c, request.ResetID)
	if !ok {
		return
	}
	user, ok := h.loadResetUser(c, state)
	if !ok {
		return
	}
	requestBytes, err := decodeMessage(request.OpaqueRequest, maxOpaqueMessage)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid opaque_request")
		return
	}
	registrationRequest, err := h.opaqueServer.Deserialize.RegistrationRequest(requestBytes)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid OPAQUE registration request")
		return
	}
	// The credential identifier stays the username, as in registration and login.
	response, err := h.opaqueServer.RegistrationResponse(registrationRequest, []byte(user.Username), nil)
	if err != nil {
		respondError(c, http.StatusBadRequest, "could not process OPAQUE registration request")
		return
	}
	c.JSON(http.StatusOK, gin.H{"opaque_response": encodeMessage(response.Serialize())})
}

// POST /api/auth/password/reset/finish
//
// The account gets a new OPAQUE record and new identity keys. The old chat
// keys were sealed to the old X25519 key, so they are deleted and every
// conversation of the account is marked for a key rotation.
func (h *authHandler) passwordResetFinish(c *gin.Context) {
	var request passwordResetFinishRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	state, ok := h.verifiedPasswordReset(c, request.ResetID)
	if !ok {
		return
	}
	if err := validateAccountKeyMaterial(request.accountKeyMaterial); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}
	record, ok := h.decodeRegistrationRecord(c, request.OpaqueRecord)
	if !ok {
		return
	}
	user, ok := h.loadResetUser(c, state)
	if !ok {
		return
	}
	vault, ok := h.verifyAccountTOTP(c, user, request.TOTPCode)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not reset the password")
		return
	}
	defer func() { _ = tx.Rollback() }()

	updated := passwordUpdate(user.ID, record, request.accountKeyMaterial)
	query := tx.NewUpdate().Model(updated).
		Column(passwordColumns...).
		Column(identityKeyColumns...).
		WherePK().
		Where("opaque_record = ?", user.OpaqueRecord)
	if vault != nil {
		updated.TOTPSecretEncrypted = vault
		query = query.Column("totp_secret_encrypted").
			Where("totp_secret_encrypted = ?", *user.TOTPSecretEncrypted)
	}
	result, err := query.Exec(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not reset the password")
		return
	}
	if rows, err := result.RowsAffected(); err != nil || rows != 1 {
		respondError(c, http.StatusConflict, "the account changed during the reset; start again")
		return
	}

	var memberships []struct {
		ChatID uuid.UUID `bun:"chat_id"`
		UserID uuid.UUID `bun:"user_id"`
	}
	if err := tx.NewRaw(`
		SELECT other.chat_id, other.user_id
		FROM chat_members AS mine
		JOIN chat_members AS other ON other.chat_id = mine.chat_id AND other.left_at IS NULL
		WHERE mine.user_id = ? AND mine.left_at IS NULL
	`, user.ID).Scan(ctx, &memberships); err != nil {
		respondError(c, http.StatusInternalServerError, "could not find the account's conversations")
		return
	}
	if _, err := tx.NewDelete().Model((*ChatEpochKey)(nil)).
		Where("user_id = ?", user.ID).
		Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not remove the old conversation keys")
		return
	}
	// Group info this account signed can no longer be verified with its new
	// signing key, so it loses its signer and the next key rotation signs it
	// again.
	if _, err := tx.NewUpdate().Model((*Chat)(nil)).
		Set("rotation_required = TRUE").
		Set("info_updated_by = CASE WHEN info_updated_by = ? THEN NULL ELSE info_updated_by END", user.ID).
		Where(`id IN (
			SELECT chat_id FROM chat_members WHERE user_id = ? AND left_at IS NULL
		)`, user.ID).
		WhereOr("info_updated_by = ?", user.ID).
		Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not mark the conversations for a new key")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not reset the password")
		return
	}

	// The password is reset; the rest only cleans up and reports failures.
	_ = h.state.deletePasswordReset(uuid.MustParse(request.ResetID))
	if vault != nil {
		_ = h.state.clearTOTPDisableAttempts(user.ID)
	}
	if err := h.state.revokeUserSessions(user.ID); err != nil {
		respondError(c, http.StatusInternalServerError, "password reset but existing sessions could not be signed out")
		return
	}
	h.hub.endUser(user.ID)
	membersByChat := make(map[uuid.UUID][]uuid.UUID)
	for _, membership := range memberships {
		if membership.UserID != user.ID {
			membersByChat[membership.ChatID] = append(membersByChat[membership.ChatID], membership.UserID)
		}
	}
	// group_changed tells clients to reload their conversation list, which
	// carries the new keys and the pending rotation.
	for chatID, members := range membersByChat {
		h.hub.publish(realtimeGroupEvent{Type: groupChangedEventTyp, ChatID: chatID.String()}, members...)
	}
	c.Status(http.StatusNoContent)
}

// verifiedPasswordReset loads a reset whose emailed code was verified. It
// writes the error response itself.
func (h *authHandler) verifiedPasswordReset(c *gin.Context, rawID string) (pendingPasswordResetState, bool) {
	resetID, err := uuid.Parse(rawID)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid reset_id")
		return pendingPasswordResetState{}, false
	}
	state, err := h.state.getPasswordReset(resetID)
	if badgerStateError(err) {
		respondError(c, http.StatusGone, "the reset expired; start the reset again")
		return pendingPasswordResetState{}, false
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not load password reset state")
		return pendingPasswordResetState{}, false
	}
	if !state.Verified || state.UserID == uuid.Nil {
		respondError(c, http.StatusForbidden, "verify the reset code first")
		return pendingPasswordResetState{}, false
	}
	return state, true
}

func (h *authHandler) loadResetUser(c *gin.Context, state pendingPasswordResetState) (User, bool) {
	var user User
	err := h.db.NewSelect().Model(&user).
		Where("id = ?", state.UserID).
		Where("deleted_at IS NULL").
		Scan(c.Request.Context())
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusGone, "the reset expired; start the reset again")
		return User{}, false
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not load the account")
		return User{}, false
	}
	return user, true
}

func (s *badgerStore) putPasswordReset(id uuid.UUID, state pendingPasswordResetState) error {
	return s.putJSON(badgerPasswordResetPrefix+id.String(), state, passwordResetStateTTL)
}

func (s *badgerStore) getPasswordReset(id uuid.UUID) (pendingPasswordResetState, error) {
	var state pendingPasswordResetState
	err := s.getJSON(badgerPasswordResetPrefix+id.String(), &state)
	return state, err
}

func (s *badgerStore) deletePasswordReset(id uuid.UUID) error {
	return s.delete(badgerPasswordResetPrefix + id.String())
}

// verifyPasswordReset checks an emailed reset code. A wrong code uses up one
// of three attempts; the third deletes the reset. It returns the updated state
// and the attempts that remain.
func (s *badgerStore) verifyPasswordReset(id uuid.UUID, code string) (pendingPasswordResetState, int, error) {
	key := []byte(badgerPasswordResetPrefix + id.String())
	var state pendingPasswordResetState
	remaining := 0
	exceeded := false
	err := s.db.Update(func(txn *badger.Txn) error {
		item, err := txn.Get(key)
		if err != nil {
			return err
		}
		if err := item.Value(func(value []byte) error {
			return json.Unmarshal(value, &state)
		}); err != nil {
			return err
		}
		if state.Verified {
			return nil
		}
		codeHash := sha256.Sum256([]byte(code))
		expectedHash, err := hex.DecodeString(state.CodeHash)
		if err != nil {
			return fmt.Errorf("decode reset code hash: %w", err)
		}
		if state.UserID != uuid.Nil && subtle.ConstantTimeCompare(codeHash[:], expectedHash) == 1 {
			state.Verified = true
		} else {
			state.Attempts++
			if state.Attempts >= passwordResetMaxAttempts {
				exceeded = true
				return txn.Delete(key)
			}
			remaining = passwordResetMaxAttempts - state.Attempts
		}
		ttl := time.Until(state.Created.Add(passwordResetStateTTL))
		if ttl <= 0 {
			return badger.ErrKeyNotFound
		}
		data, err := json.Marshal(state)
		if err != nil {
			return fmt.Errorf("marshal password reset state: %w", err)
		}
		return txn.SetEntry(badger.NewEntry(key, data).WithTTL(ttl))
	})
	if err == nil && exceeded {
		err = errPasswordResetAttemptsExceeded
	}
	return state, remaining, err
}
