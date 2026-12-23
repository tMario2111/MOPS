package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dgraph-io/badger/v4"
	"github.com/google/uuid"
)

const testResetCode = "A1B2C3D4"

// putTestPasswordReset stores a reset for userID whose code is testResetCode.
func putTestPasswordReset(t *testing.T, handler *authHandler, userID uuid.UUID, verified bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if err := handler.state.putPasswordReset(id, pendingPasswordResetState{
		UserID:   userID,
		CodeHash: hashVerificationCode(testResetCode),
		Verified: verified,
		Created:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("put reset: %v", err)
	}
	return id
}

func resetBody(value any) string {
	body, _ := json.Marshal(value)
	return string(body)
}

func TestPasswordResetStart(t *testing.T) {
	tests := []struct {
		name       string
		identifier string
		column     string
		found      bool
	}{
		{"known username", "test_user", "username", true},
		{"known email", " Test@Example.com ", "email", true},
		{"unknown account", "nobody_here", "username", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newPasswordChangeFixture(t)
			expectation := f.mock.ExpectQuery(selectUserQuery + `.*"` + test.column + `" = '.*deleted_at IS NULL`)
			if test.found {
				expectation.WillReturnRows(sqlmock.NewRows([]string{"id", "email"}).AddRow(f.userID.String(), "test@example.com"))
			} else {
				expectation.WillReturnError(sql.ErrNoRows)
			}
			status, response := callJSONHandler(t, f.handler.passwordResetStart, "/api/auth/password/reset/start",
				resetBody(passwordResetStartRequest{Identifier: test.identifier}))
			if status != http.StatusOK {
				t.Fatalf("start = %d %v", status, response)
			}
			// The response must not reveal whether the account exists.
			if len(response) != 1 || response["reset_id"] == nil {
				t.Fatalf("response = %v", response)
			}
			state, err := f.handler.state.getPasswordReset(uuid.MustParse(response["reset_id"].(string)))
			if err != nil {
				t.Fatalf("reset not stored: %v", err)
			}
			wantUser := uuid.Nil
			if test.found {
				wantUser = f.userID
			}
			if state.UserID != wantUser || state.Verified || state.CodeHash == "" {
				t.Fatalf("state = %+v", state)
			}
		})
	}

	t.Run("rejects a malformed identifier", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := callJSONHandler(t, f.handler.passwordResetStart, "/api/auth/password/reset/start",
			resetBody(passwordResetStartRequest{Identifier: "_bad__name_"}))
		assertErrorResponse(t, status, response, http.StatusBadRequest, "enter your username or email")
	})
}

func TestPasswordResetVerify(t *testing.T) {
	verify := func(t *testing.T, f *passwordChangeFixture, id uuid.UUID, code string) (int, map[string]any) {
		return callJSONHandler(t, f.handler.passwordResetVerify, "/api/auth/password/reset/verify",
			resetBody(passwordResetVerifyRequest{ResetID: id.String(), Code: code}))
	}

	t.Run("accepts the emailed code and reports the second factor", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		vault, _ := newTOTPVaultWithRecovery(t)
		f.encrypted = encryptedTestVault(t, f.handler, vault)
		id := putTestPasswordReset(t, f.handler, f.userID, false)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		status, response := verify(t, f, id, " a1b2c3d4 ")
		if status != http.StatusOK || response["verified"] != true || response["requires_totp"] != true {
			t.Fatalf("verify = %d %v", status, response)
		}
	})

	t.Run("deletes the reset after three wrong codes", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := putTestPasswordReset(t, f.handler, f.userID, false)
		for remaining := passwordResetMaxAttempts - 1; remaining > 0; remaining-- {
			status, response := verify(t, f, id, "ZZZZZZZZ")
			assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid reset code")
			if response["attempts_remaining"] != float64(remaining) {
				t.Fatalf("attempts_remaining = %v, want %d", response["attempts_remaining"], remaining)
			}
		}
		status, response := verify(t, f, id, "ZZZZZZZZ")
		assertErrorResponse(t, status, response, http.StatusGone, "too many incorrect codes; start the reset again")
		if _, err := f.handler.state.getPasswordReset(id); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("reset not deleted: %v", err)
		}
	})

	t.Run("never verifies a reset for an unknown account", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := putTestPasswordReset(t, f.handler, uuid.Nil, false)
		status, response := verify(t, f, id, testResetCode)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid reset code")
	})

	t.Run("reports a missing reset", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := verify(t, f, uuid.New(), testResetCode)
		assertErrorResponse(t, status, response, http.StatusGone, "the reset code expired; start the reset again")
	})
}

func TestPasswordResetRegister(t *testing.T) {
	t.Run("requires a verified code", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := putTestPasswordReset(t, f.handler, f.userID, false)
		status, response := callJSONHandler(t, f.handler.passwordResetRegister, "/api/auth/password/reset/register",
			resetBody(passwordResetRegisterRequest{ResetID: id.String(), OpaqueRequest: newOpaqueRegistrationRequest(t)}))
		assertErrorResponse(t, status, response, http.StatusForbidden, "verify the reset code first")
	})

	t.Run("returns the OPAQUE registration response", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := putTestPasswordReset(t, f.handler, f.userID, true)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		status, response := callJSONHandler(t, f.handler.passwordResetRegister, "/api/auth/password/reset/register",
			resetBody(passwordResetRegisterRequest{ResetID: id.String(), OpaqueRequest: newOpaqueRegistrationRequest(t)}))
		if status != http.StatusOK || response["opaque_response"] == "" {
			t.Fatalf("register = %d %v", status, response)
		}
	})
}

func resetFinishRequest(t *testing.T, f *passwordChangeFixture, id uuid.UUID) passwordResetFinishRequest {
	t.Helper()
	return passwordResetFinishRequest{
		ResetID:      id.String(),
		OpaqueRecord: registerTestOpaqueRecord(t, f.handler, testNewPassword, passwordChangeUsername),
		accountKeyMaterial: accountKeyMaterial{
			PublicKey:                "new-x25519-public",
			SigningPublicKey:         "new-ed25519-public",
			WrappedX25519PrivateKey:  "new-wrapped-x25519",
			WrappedEd25519PrivateKey: "new-wrapped-ed25519",
			KeyWrapNonce:             "new-nonce",
			KeyWrapSalt:              "new-salt",
			KeyWrapParams:            map[string]any{"algorithm": "argon2id13"},
		},
	}
}

func TestPasswordResetFinish(t *testing.T) {
	t.Run("replaces the identity and marks the conversations for rotation", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		peerID := uuid.New()
		chatID := uuid.New()
		session, _, err := newSession(f.handler.state, f.userID)
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		f.handler.hub = newRealtimeHub()
		peer := newRealtimeClient(peerID, "peer-session")
		f.handler.hub.add(peer)
		id := putTestPasswordReset(t, f.handler, f.userID, true)

		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectBegin()
		f.mock.ExpectExec(updateUserQuery + `.*'new-x25519-public'.*'new-ed25519-public'.*opaque_record = '` + f.record + `'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		f.mock.ExpectQuery(`SELECT other.chat_id, other.user_id`).WillReturnRows(
			sqlmock.NewRows([]string{"chat_id", "user_id"}).AddRow(chatID, f.userID).AddRow(chatID, peerID))
		f.mock.ExpectExec(`DELETE FROM "chat_epoch_keys".*user_id = '` + f.userID.String() + `'`).
			WillReturnResult(sqlmock.NewResult(0, 3))
		f.mock.ExpectExec(`UPDATE "chats".*rotation_required = TRUE, info_updated_by = CASE WHEN info_updated_by = '` +
			f.userID.String() + `' THEN NULL.*chat_members WHERE user_id = '` + f.userID.String() +
			`'.*OR \(info_updated_by = '` + f.userID.String() + `'\)`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		f.mock.ExpectCommit()

		recorder := performJSON(t, f.handler.passwordResetFinish, nil, resetBody(resetFinishRequest(t, f, id)))
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("finish = %d %s", recorder.Code, recorder.Body.String())
		}
		if _, err := f.handler.state.getSession(session); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("existing session not revoked: %v", err)
		}
		if _, err := f.handler.state.getPasswordReset(id); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("reset not deleted: %v", err)
		}
		if len(peer.events) != 1 {
			t.Fatalf("peer events = %d, want 1", len(peer.events))
		}
		var event realtimeGroupEvent
		if err := json.Unmarshal(<-peer.events, &event); err != nil || event.ChatID != chatID.String() {
			t.Fatalf("event = %+v, err %v", event, err)
		}
	})

	t.Run("requires the second factor when TOTP is enabled", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		vault, _ := newTOTPVaultWithRecovery(t)
		f.encrypted = encryptedTestVault(t, f.handler, vault)
		id := putTestPasswordReset(t, f.handler, f.userID, true)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		recorder := performJSON(t, f.handler.passwordResetFinish, nil, resetBody(resetFinishRequest(t, f, id)))
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusUnauthorized,
			"an authenticator or recovery code is required")
		// The verified reset survives, so the user can enter the code.
		if _, err := f.handler.state.getPasswordReset(id); err != nil {
			t.Fatalf("reset deleted after a missing code: %v", err)
		}
	})

	t.Run("requires a verified code", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := putTestPasswordReset(t, f.handler, f.userID, false)
		recorder := performJSON(t, f.handler.passwordResetFinish, nil, resetBody(resetFinishRequest(t, f, id)))
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusForbidden, "verify the reset code first")
	})

	t.Run("rolls back when the account changed", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := putTestPasswordReset(t, f.handler, f.userID, true)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectBegin()
		f.mock.ExpectExec(updateUserQuery).WillReturnResult(sqlmock.NewResult(0, 0))
		f.mock.ExpectRollback()
		recorder := performJSON(t, f.handler.passwordResetFinish, nil, resetBody(resetFinishRequest(t, f, id)))
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusConflict,
			"the account changed during the reset; start again")
	})
}
