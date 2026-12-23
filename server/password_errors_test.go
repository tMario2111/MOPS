package main

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/google/uuid"
)

// Error paths of the password change and password reset handlers.

func newTestKE1(t *testing.T) string {
	t.Helper()
	client, err := testOpaqueConfiguration().Client()
	if err != nil {
		t.Fatalf("create OPAQUE client: %v", err)
	}
	ke1, err := client.GenerateKE1([]byte(testPassword))
	if err != nil {
		t.Fatalf("generate KE1: %v", err)
	}
	return encodeMessage(ke1.Serialize())
}

var malformedOpaqueMessage = encodeMessage([]byte("not an OPAQUE message"))

func TestPasswordChangeStartRejectsMalformedRequests(t *testing.T) {
	tests := []struct {
		name         string
		login        func(t *testing.T) string
		registration func(t *testing.T) string
		storedRecord string
		wantStatus   int
		wantError    string
	}{
		{
			name:         "malformed login request",
			login:        func(*testing.T) string { return malformedOpaqueMessage },
			registration: newOpaqueRegistrationRequest,
			wantStatus:   http.StatusBadRequest,
			wantError:    "invalid OPAQUE login request",
		},
		{
			name:         "missing registration request",
			login:        newTestKE1,
			registration: func(*testing.T) string { return "" },
			wantStatus:   http.StatusBadRequest,
			wantError:    "invalid opaque_registration_request",
		},
		{
			name:         "malformed registration request",
			login:        newTestKE1,
			registration: func(*testing.T) string { return malformedOpaqueMessage },
			wantStatus:   http.StatusBadRequest,
			wantError:    "invalid OPAQUE registration request",
		},
		{
			name:         "unreadable stored record",
			login:        newTestKE1,
			registration: newOpaqueRegistrationRequest,
			storedRecord: "not base64!",
			wantStatus:   http.StatusInternalServerError,
			wantError:    "stored OPAQUE record is invalid",
		},
		{
			name:         "malformed stored record",
			login:        newTestKE1,
			registration: newOpaqueRegistrationRequest,
			storedRecord: malformedOpaqueMessage,
			wantStatus:   http.StatusInternalServerError,
			wantError:    "stored OPAQUE record is invalid",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newPasswordChangeFixture(t)
			if test.storedRecord != "" {
				f.record = test.storedRecord
			}
			f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
			status, response := callAuthenticatedJSONHandler(t, f.handler.passwordChangeStart, f.userID,
				resetBody(passwordChangeStartRequest{
					OpaqueLoginRequest:        test.login(t),
					OpaqueRegistrationRequest: test.registration(t),
				}))
			assertErrorResponse(t, status, response, test.wantStatus, test.wantError)
		})
	}

	t.Run("invalid body", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := callAuthenticatedJSONHandler(t, f.handler.passwordChangeStart, f.userID, `not json`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid request body")
	})
}

func TestPasswordChangeFinishRejectsMalformedRequests(t *testing.T) {
	tests := []struct {
		name       string
		change     func(*passwordChangeFinishRequest)
		wantStatus int
		wantError  string
	}{
		{"invalid change ID", func(r *passwordChangeFinishRequest) { r.ChangeID = "nope" },
			http.StatusBadRequest, "invalid change_id"},
		{"missing login finish", func(r *passwordChangeFinishRequest) { r.OpaqueFinish = "" },
			http.StatusBadRequest, "invalid opaque_finish"},
		{"malformed login finish", func(r *passwordChangeFinishRequest) { r.OpaqueFinish = malformedOpaqueMessage },
			http.StatusBadRequest, "invalid OPAQUE login finish"},
		{"missing record", func(r *passwordChangeFinishRequest) { r.OpaqueRecord = "" },
			http.StatusBadRequest, "invalid opaque_record"},
		{"malformed record", func(r *passwordChangeFinishRequest) { r.OpaqueRecord = malformedOpaqueMessage },
			http.StatusBadRequest, "invalid OPAQUE registration record"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newPasswordChangeFixture(t)
			request := f.start(t, testPassword)
			test.change(&request)
			recorder := f.finish(t, request, "")
			assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), test.wantStatus, test.wantError)
		})
	}

	t.Run("invalid body", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := callAuthenticatedJSONHandler(t, f.handler.passwordChangeFinish, f.userID, `not json`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid request body")
	})

	t.Run("deleted account", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.start(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(emptyUserRows())
		recorder := f.finish(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusNotFound, "account not found")
	})

	t.Run("database failure", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.start(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectExec(updateUserQuery).WillReturnError(errors.New("database unavailable"))
		recorder := f.finish(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusInternalServerError, "could not change password")
	})
}

func TestAccountTOTPCheck(t *testing.T) {
	prepare := func(t *testing.T) (*passwordChangeFixture, totpVault, []string) {
		f := newPasswordChangeFixture(t)
		vault, codes := newTOTPVaultWithRecovery(t)
		f.encrypted = encryptedTestVault(t, f.handler, vault)
		return f, vault, codes
	}
	finish := func(t *testing.T, f *passwordChangeFixture, code string) (int, map[string]any) {
		t.Helper()
		request := f.start(t, testPassword)
		request.TOTPCode = code
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		recorder := f.finish(t, request, "")
		return recorder.Code, decodeBody(t, recorder)
	}

	t.Run("accepts a recovery code", func(t *testing.T) {
		f, _, codes := prepare(t)
		request := f.start(t, testPassword)
		request.TOTPCode = codes[0]
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectExec(updateUserQuery + `.*totp_secret_encrypted`).WillReturnResult(sqlmock.NewResult(0, 1))
		recorder := f.finish(t, request, "")
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("finish = %d %s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("locks after too many incorrect codes", func(t *testing.T) {
		f, vault, _ := prepare(t)
		for range totpDisableMaxAttempts - 1 {
			if _, err := f.handler.state.failTOTPDisable(f.userID); err != nil {
				t.Fatalf("seed attempt: %v", err)
			}
		}
		status, response := finish(t, f, wrongTOTPCode(t, vault.Secret, time.Now()))
		assertErrorResponse(t, status, response, http.StatusTooManyRequests, "too many incorrect codes; try again later")

		// A correct code is refused too while the lock lasts.
		status, response = finish(t, f, currentTOTPCode(t, vault.Secret))
		assertErrorResponse(t, status, response, http.StatusTooManyRequests, "too many incorrect codes; try again later")
	})

	t.Run("reports a missing encryption key", func(t *testing.T) {
		f, vault, _ := prepare(t)
		f.handler.totpEncryptionKey = nil
		status, response := finish(t, f, currentTOTPCode(t, vault.Secret))
		assertErrorResponse(t, status, response, http.StatusServiceUnavailable, "two-factor authentication is not configured")
	})

	t.Run("reports an unreadable vault", func(t *testing.T) {
		f, _, _ := prepare(t)
		corrupt := "not a vault"
		f.encrypted = &corrupt
		status, response := finish(t, f, "123456")
		assertErrorResponse(t, status, response, http.StatusInternalServerError, "could not read authenticator secret")
	})
}

func TestPasswordResetRejectsMalformedRequests(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := callJSONHandler(t, f.handler.passwordResetStart, "/", `not json`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid request body")

		status, response = callJSONHandler(t, f.handler.passwordResetStart, "/",
			resetBody(passwordResetStartRequest{Identifier: "@a"}))
		assertErrorResponse(t, status, response, http.StatusBadRequest, "enter your username or email")
	})

	t.Run("start database failure", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		f.mock.ExpectQuery(selectUserQuery).WillReturnError(errors.New("database unavailable"))
		status, response := callJSONHandler(t, f.handler.passwordResetStart, "/",
			resetBody(passwordResetStartRequest{Identifier: "test_user"}))
		assertErrorResponse(t, status, response, http.StatusInternalServerError, "could not start the password reset")
	})

	t.Run("verify", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := callJSONHandler(t, f.handler.passwordResetVerify, "/", `not json`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid request body")

		status, response = callJSONHandler(t, f.handler.passwordResetVerify, "/",
			resetBody(passwordResetVerifyRequest{ResetID: "nope", Code: testResetCode}))
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid reset_id")
	})

	t.Run("register", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := callJSONHandler(t, f.handler.passwordResetRegister, "/", `not json`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid request body")

		status, response = callJSONHandler(t, f.handler.passwordResetRegister, "/",
			resetBody(passwordResetRegisterRequest{ResetID: "nope"}))
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid reset_id")

		status, response = callJSONHandler(t, f.handler.passwordResetRegister, "/",
			resetBody(passwordResetRegisterRequest{ResetID: uuid.NewString()}))
		assertErrorResponse(t, status, response, http.StatusGone, "the reset expired; start the reset again")

		for opaqueRequest, wantError := range map[string]string{
			"":                     "invalid opaque_request",
			malformedOpaqueMessage: "invalid OPAQUE registration request",
		} {
			id := putTestPasswordReset(t, f.handler, f.userID, true)
			f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
			status, response = callJSONHandler(t, f.handler.passwordResetRegister, "/",
				resetBody(passwordResetRegisterRequest{ResetID: id.String(), OpaqueRequest: opaqueRequest}))
			assertErrorResponse(t, status, response, http.StatusBadRequest, wantError)
		}
	})

	t.Run("finish", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := callJSONHandler(t, f.handler.passwordResetFinish, "/", `not json`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid request body")

		id := putTestPasswordReset(t, f.handler, f.userID, true)
		request := resetFinishRequest(t, f, id)
		request.KeyWrapSalt = ""
		status, response = callJSONHandler(t, f.handler.passwordResetFinish, "/", resetBody(request))
		assertErrorResponse(t, status, response, http.StatusBadRequest, "key_wrap_salt is missing or too large")

		request = resetFinishRequest(t, f, id)
		request.OpaqueRecord = ""
		status, response = callJSONHandler(t, f.handler.passwordResetFinish, "/", resetBody(request))
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid opaque_record")
	})
}

func TestPasswordResetAccountState(t *testing.T) {
	t.Run("an expired reset cannot be verified", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := uuid.New()
		if err := f.handler.state.putPasswordReset(id, pendingPasswordResetState{
			UserID:   f.userID,
			CodeHash: hashVerificationCode(testResetCode),
			Created:  time.Now().UTC().Add(-passwordResetStateTTL - time.Minute),
		}); err != nil {
			t.Fatalf("put reset: %v", err)
		}
		status, response := callJSONHandler(t, f.handler.passwordResetVerify, "/",
			resetBody(passwordResetVerifyRequest{ResetID: id.String(), Code: testResetCode}))
		assertErrorResponse(t, status, response, http.StatusGone, "the reset code expired; start the reset again")
	})

	t.Run("the account was deleted during the reset", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := putTestPasswordReset(t, f.handler, f.userID, true)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(emptyUserRows())
		status, response := callJSONHandler(t, f.handler.passwordResetVerify, "/",
			resetBody(passwordResetVerifyRequest{ResetID: id.String(), Code: testResetCode}))
		assertErrorResponse(t, status, response, http.StatusGone, "the reset expired; start the reset again")
	})

	t.Run("the account cannot be loaded", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		id := putTestPasswordReset(t, f.handler, f.userID, true)
		f.mock.ExpectQuery(selectUserQuery).WillReturnError(errors.New("database unavailable"))
		status, response := callJSONHandler(t, f.handler.passwordResetVerify, "/",
			resetBody(passwordResetVerifyRequest{ResetID: id.String(), Code: testResetCode}))
		assertErrorResponse(t, status, response, http.StatusInternalServerError, "could not load the account")
	})
}

func TestPasswordResetFinishTransaction(t *testing.T) {
	failure := errors.New("database unavailable")
	expectUpdate := func(mock sqlmock.Sqlmock) {
		mock.ExpectExec(updateUserQuery).WillReturnResult(sqlmock.NewResult(0, 1))
	}
	expectMemberships := func(mock sqlmock.Sqlmock) {
		mock.ExpectQuery(`SELECT other.chat_id, other.user_id`).
			WillReturnRows(sqlmock.NewRows([]string{"chat_id", "user_id"}))
	}
	expectKeyDelete := func(mock sqlmock.Sqlmock) {
		mock.ExpectExec(`DELETE FROM "chat_epoch_keys"`).WillReturnResult(sqlmock.NewResult(0, 0))
	}
	expectRotation := func(mock sqlmock.Sqlmock) {
		mock.ExpectExec(`UPDATE "chats"`).WillReturnResult(sqlmock.NewResult(0, 0))
	}

	tests := []struct {
		name      string
		expect    func(sqlmock.Sqlmock)
		wantError string
	}{
		{"begin fails", func(mock sqlmock.Sqlmock) {
			mock.ExpectBegin().WillReturnError(failure)
		}, "could not reset the password"},
		{"update fails", func(mock sqlmock.Sqlmock) {
			mock.ExpectBegin()
			mock.ExpectExec(updateUserQuery).WillReturnError(failure)
			mock.ExpectRollback()
		}, "could not reset the password"},
		{"membership lookup fails", func(mock sqlmock.Sqlmock) {
			mock.ExpectBegin()
			expectUpdate(mock)
			mock.ExpectQuery(`SELECT other.chat_id, other.user_id`).WillReturnError(failure)
			mock.ExpectRollback()
		}, "could not find the account's conversations"},
		{"key deletion fails", func(mock sqlmock.Sqlmock) {
			mock.ExpectBegin()
			expectUpdate(mock)
			expectMemberships(mock)
			mock.ExpectExec(`DELETE FROM "chat_epoch_keys"`).WillReturnError(failure)
			mock.ExpectRollback()
		}, "could not remove the old conversation keys"},
		{"rotation marking fails", func(mock sqlmock.Sqlmock) {
			mock.ExpectBegin()
			expectUpdate(mock)
			expectMemberships(mock)
			expectKeyDelete(mock)
			mock.ExpectExec(`UPDATE "chats"`).WillReturnError(failure)
			mock.ExpectRollback()
		}, "could not mark the conversations for a new key"},
		{"commit fails", func(mock sqlmock.Sqlmock) {
			mock.ExpectBegin()
			expectUpdate(mock)
			expectMemberships(mock)
			expectKeyDelete(mock)
			expectRotation(mock)
			mock.ExpectCommit().WillReturnError(failure)
		}, "could not reset the password"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newPasswordChangeFixture(t)
			id := putTestPasswordReset(t, f.handler, f.userID, true)
			f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
			test.expect(f.mock)
			status, response := callJSONHandler(t, f.handler.passwordResetFinish, "/", resetBody(resetFinishRequest(t, f, id)))
			assertErrorResponse(t, status, response, http.StatusInternalServerError, test.wantError)
			// The reset stays usable, so the user can try again.
			if _, err := f.handler.state.getPasswordReset(id); err != nil {
				t.Fatalf("reset deleted after a failure: %v", err)
			}
		})
	}

	t.Run("stores the accepted second factor", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		vault, _ := newTOTPVaultWithRecovery(t)
		f.encrypted = encryptedTestVault(t, f.handler, vault)
		id := putTestPasswordReset(t, f.handler, f.userID, true)
		request := resetFinishRequest(t, f, id)
		request.TOTPCode = currentTOTPCode(t, vault.Secret)

		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectBegin()
		f.mock.ExpectExec(updateUserQuery + `.*totp_secret_encrypted = '` + *f.encrypted + `'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		expectMemberships(f.mock)
		expectKeyDelete(f.mock)
		expectRotation(f.mock)
		f.mock.ExpectCommit()

		recorder := performJSON(t, f.handler.passwordResetFinish, nil, resetBody(request))
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("finish = %d %s", recorder.Code, recorder.Body.String())
		}
	})
}
