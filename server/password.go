package main

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/bytemare/opaque"
	"github.com/bytemare/opaque/message"
	"github.com/dgraph-io/badger/v4"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// accountKeyMaterial is the public identity and the password-wrapped private
// keys that a client uploads when it sets a password.
type accountKeyMaterial struct {
	PublicKey                string         `json:"public_key"`
	SigningPublicKey         string         `json:"signing_public_key"`
	WrappedX25519PrivateKey  string         `json:"wrapped_x25519_private_key"`
	WrappedEd25519PrivateKey string         `json:"wrapped_ed25519_private_key"`
	KeyWrapNonce             string         `json:"key_wrap_nonce"`
	KeyWrapSalt              string         `json:"key_wrap_salt"`
	KeyWrapParams            map[string]any `json:"key_wrap_params"`
}

type passwordChangeStartRequest struct {
	OpaqueLoginRequest        string `json:"opaque_login_request"`
	OpaqueRegistrationRequest string `json:"opaque_registration_request"`
}

type passwordChangeStartResponse struct {
	ChangeID                   string `json:"change_id"`
	OpaqueLoginResponse        string `json:"opaque_login_response"`
	OpaqueRegistrationResponse string `json:"opaque_registration_response"`
}

type passwordChangeFinishRequest struct {
	ChangeID     string `json:"change_id"`
	OpaqueFinish string `json:"opaque_finish"`
	OpaqueRecord string `json:"opaque_record"`
	TOTPCode     string `json:"totp_code"`
	accountKeyMaterial
}

// passwordColumns are the user columns that a new password replaces.
var passwordColumns = []string{
	"opaque_record",
	"wrapped_x25519_private_key",
	"wrapped_ed25519_private_key",
	"key_wrap_nonce",
	"key_wrap_salt",
	"key_wrap_params",
}

// POST /api/auth/password/change/start
//
// The client proves the current password with an OPAQUE login and, in the same
// request, starts the OPAQUE registration of the new password.
func (h *authHandler) passwordChangeStart(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	var request passwordChangeStartRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	var user User
	if err := h.db.NewSelect().Model(&user).
		Where("id = ?", userID).
		Where("deleted_at IS NULL").
		Scan(c.Request.Context()); err != nil {
		respondError(c, http.StatusNotFound, "account not found")
		return
	}

	registrationBytes, err := decodeMessage(request.OpaqueRegistrationRequest, maxOpaqueMessage)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid opaque_registration_request")
		return
	}
	registrationRequest, err := h.opaqueServer.Deserialize.RegistrationRequest(registrationBytes)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid OPAQUE registration request")
		return
	}
	proof, loginResponse, ok := h.startPasswordProof(c, user, request.OpaqueLoginRequest, "opaque_login_request")
	if !ok {
		return
	}
	registrationResponse, err := h.opaqueServer.RegistrationResponse(registrationRequest, []byte(user.Username), nil)
	if err != nil {
		respondError(c, http.StatusBadRequest, "could not process OPAQUE registration request")
		return
	}

	id := uuid.New()
	if err := h.state.putPasswordChange(id, proof); err != nil {
		respondError(c, http.StatusInternalServerError, "could not store password change state")
		return
	}
	c.JSON(http.StatusOK, passwordChangeStartResponse{
		ChangeID:                   id.String(),
		OpaqueLoginResponse:        loginResponse,
		OpaqueRegistrationResponse: encodeMessage(registrationResponse.Serialize()),
	})
}

// startPasswordProof answers the first message of an OPAQUE login with which
// a signed-in user proves their password before a sensitive change. It returns
// the state to keep until the proof is finished and the encoded response, and
// writes the error response itself when it fails. field names the request
// field that carried encodedKE1.
func (h *authHandler) startPasswordProof(c *gin.Context, user User, encodedKE1, field string) (pendingLoginState, string, bool) {
	loginBytes, err := decodeMessage(encodedKE1, maxOpaqueMessage)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid "+field)
		return pendingLoginState{}, "", false
	}
	ke1, err := h.opaqueServer.Deserialize.KE1(loginBytes)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid OPAQUE login request")
		return pendingLoginState{}, "", false
	}
	recordBytes, err := decodeMessage(user.OpaqueRecord, maxOpaqueMessage)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "stored OPAQUE record is invalid")
		return pendingLoginState{}, "", false
	}
	record, err := h.opaqueServer.Deserialize.RegistrationRecord(recordBytes)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "stored OPAQUE record is invalid")
		return pendingLoginState{}, "", false
	}

	// The credential identifier stays the username, as in registration and login.
	ke2, output, err := h.opaqueServer.GenerateKE2(ke1, &opaque.ClientRecord{
		RegistrationRecord:   record,
		CredentialIdentifier: []byte(user.Username),
	})
	if err != nil {
		respondError(c, http.StatusBadRequest, "could not process OPAQUE login request")
		return pendingLoginState{}, "", false
	}
	return pendingLoginState{
		UserID:            user.ID,
		ExpectedClientMAC: encodeMessage(output.ClientMAC),
		Created:           time.Now().UTC(),
	}, encodeMessage(ke2.Serialize()), true
}

// finishPasswordProof checks the last message of a login started with
// startPasswordProof and writes the error response itself when it fails.
func (h *authHandler) finishPasswordProof(c *gin.Context, proof pendingLoginState, encodedKE3 string) bool {
	finishBytes, err := decodeMessage(encodedKE3, maxOpaqueMessage)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid opaque_finish")
		return false
	}
	ke3, err := h.opaqueServer.Deserialize.KE3(finishBytes)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid OPAQUE login finish")
		return false
	}
	expectedMAC, err := decodeMessage(proof.ExpectedClientMAC, maxOpaqueMessage)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "stored password proof is invalid")
		return false
	}
	if err := h.opaqueServer.LoginFinish(ke3, expectedMAC); err != nil {
		respondError(c, http.StatusUnauthorized, "current password is incorrect")
		return false
	}
	return true
}

// POST /api/auth/password/change/finish
//
// The private keys stay the same: the client only wraps them again with a key
// derived from the new password, so the public keys must not change.
func (h *authHandler) passwordChangeFinish(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	var request passwordChangeFinishRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	changeID, err := uuid.Parse(request.ChangeID)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid change_id")
		return
	}
	// Each change attempt is single-use, so a captured finish cannot be replayed.
	state, err := h.state.takePasswordChange(changeID)
	if badgerStateError(err) || (err == nil && state.UserID != userID) {
		respondError(c, http.StatusGone, "password change expired; try again")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not load password change state")
		return
	}

	if !h.finishPasswordProof(c, state, request.OpaqueFinish) {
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

	ctx := c.Request.Context()
	var user User
	if err := h.db.NewSelect().Model(&user).
		Where("id = ?", userID).
		Where("deleted_at IS NULL").
		Scan(ctx); err != nil {
		respondError(c, http.StatusNotFound, "account not found")
		return
	}
	if request.PublicKey != user.PublicKey || request.SigningPublicKey != user.SigningPublicKey {
		respondError(c, http.StatusBadRequest, "public keys must not change when the password changes")
		return
	}
	vault, ok := h.verifyAccountTOTP(c, user, request.TOTPCode)
	if !ok {
		return
	}

	updated := passwordUpdate(user.ID, record, request.accountKeyMaterial)
	query := h.db.NewUpdate().Model(updated).
		Column(passwordColumns...).
		WherePK().
		Where("opaque_record = ?", user.OpaqueRecord)
	if vault != nil {
		updated.TOTPSecretEncrypted = vault
		query = query.Column("totp_secret_encrypted").
			Where("totp_secret_encrypted = ?", *user.TOTPSecretEncrypted)
	}
	result, err := query.Exec(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not change password")
		return
	}
	if rows, err := result.RowsAffected(); err != nil || rows != 1 {
		respondError(c, http.StatusConflict, "account changed during the password change; try again")
		return
	}
	if vault != nil {
		if err := h.state.clearTOTPDisableAttempts(user.ID); err != nil {
			respondError(c, http.StatusInternalServerError, "password changed but attempt cleanup failed")
			return
		}
	}

	// Other devices signed in with the old password are signed out; this one
	// keeps its session.
	currentKey := ""
	if rawToken, err := c.Cookie(sessionCookieName); err == nil && rawToken != "" {
		currentKey = sessionKey(rawToken)
	}
	if err := h.state.revokeUserSessionsExcept(user.ID, currentKey); err != nil {
		respondError(c, http.StatusInternalServerError, "password changed but other sessions could not be signed out")
		return
	}
	h.hub.end(user.ID, func(client *realtimeClient) bool { return client.sessionKey != currentKey })
	c.Status(http.StatusNoContent)
}

// verifyAccountTOTP checks the second factor for an account change when the
// account has TOTP enabled. It shares the lockout counter of disabling TOTP, so
// switching between protected operations does not reset the attempt limit.
//
// It returns the updated, encrypted vault to store with the change (nil when
// TOTP is disabled) and writes the error response itself when it fails.
func (h *authHandler) verifyAccountTOTP(c *gin.Context, user User, code string) (*string, bool) {
	if user.TOTPSecretEncrypted == nil || *user.TOTPSecretEncrypted == "" {
		return nil, true
	}
	if len(h.totpEncryptionKey) != totpEncryptionKeySize {
		respondError(c, http.StatusServiceUnavailable, "two-factor authentication is not configured")
		return nil, false
	}
	attempts, err := h.state.getTOTPDisableAttempts(user.ID)
	if err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
		respondError(c, http.StatusInternalServerError, "could not check authenticator attempts")
		return nil, false
	}
	if attempts >= totpDisableMaxAttempts {
		respondError(c, http.StatusTooManyRequests, "too many incorrect codes; try again later")
		return nil, false
	}
	code = strings.TrimSpace(code)
	if code == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":         "an authenticator or recovery code is required",
			"requires_totp": true,
		})
		return nil, false
	}
	vault, err := decryptTOTPVault(h.totpEncryptionKey, *user.TOTPSecretEncrypted)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not read authenticator secret")
		return nil, false
	}
	step, recovery, valid, err := verifyTOTPFactor(&vault, code, time.Now())
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify authenticator code")
		return nil, false
	}
	if !valid {
		remaining, err := h.state.failTOTPDisable(user.ID)
		if errors.Is(err, errTOTPDisableAttemptsExceeded) {
			respondError(c, http.StatusTooManyRequests, "too many incorrect codes; try again later")
			return nil, false
		}
		if err != nil {
			respondError(c, http.StatusInternalServerError, "could not update authenticator attempts")
			return nil, false
		}
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":              "authenticator or recovery code is incorrect",
			"requires_totp":      true,
			"attempts_remaining": remaining,
		})
		return nil, false
	}
	// Store the accepted step or the consumed recovery code with the change,
	// so the same code cannot be used again.
	if !recovery {
		vault.LastAcceptedStep = step
	}
	encrypted, err := encryptTOTPVault(h.totpEncryptionKey, vault)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not protect authenticator secret")
		return nil, false
	}
	return &encrypted, true
}

func (h *authHandler) decodeRegistrationRecord(c *gin.Context, encoded string) (*message.RegistrationRecord, bool) {
	recordBytes, err := decodeMessage(encoded, maxOpaqueMessage)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid opaque_record")
		return nil, false
	}
	record, err := h.opaqueServer.Deserialize.RegistrationRecord(recordBytes)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid OPAQUE registration record")
		return nil, false
	}
	return record, true
}

func passwordUpdate(userID uuid.UUID, record *message.RegistrationRecord, keys accountKeyMaterial) *User {
	return &User{
		ID:                       userID,
		PublicKey:                keys.PublicKey,
		SigningPublicKey:         keys.SigningPublicKey,
		OpaqueRecord:             encodeMessage(record.Serialize()),
		WrappedX25519PrivateKey:  keys.WrappedX25519PrivateKey,
		WrappedEd25519PrivateKey: keys.WrappedEd25519PrivateKey,
		KeyWrapNonce:             keys.KeyWrapNonce,
		KeyWrapSalt:              keys.KeyWrapSalt,
		KeyWrapParams:            keys.KeyWrapParams,
	}
}
