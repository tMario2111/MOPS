package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/bytemare/opaque"
	"github.com/dgraph-io/badger/v4"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	testNewPassword        = "a different long passphrase"
	testX25519PublicKey    = "x25519-public"
	testEd25519PublicKey   = "ed25519-public"
	passwordChangeUsername = "test_user"
)

// passwordChangeFixture is an account whose OPAQUE record was registered with
// testPassword against the handler's server key material.
type passwordChangeFixture struct {
	handler   *authHandler
	mock      sqlmock.Sqlmock
	userID    uuid.UUID
	record    string
	encrypted *string
}

func newPasswordChangeFixture(t *testing.T) *passwordChangeFixture {
	t.Helper()
	handler := newTestAuthHandler(t)
	return &passwordChangeFixture{
		handler: handler,
		mock:    attachSQLMock(t, handler),
		userID:  uuid.New(),
		record:  registerTestOpaqueRecord(t, handler, testPassword, passwordChangeUsername),
	}
}

func registerTestOpaqueRecord(t *testing.T, handler *authHandler, password, username string) string {
	t.Helper()
	client, err := testOpaqueConfiguration().Client()
	if err != nil {
		t.Fatalf("create OPAQUE client: %v", err)
	}
	request, err := client.RegistrationInit([]byte(password))
	if err != nil {
		t.Fatalf("registration init: %v", err)
	}
	response, err := handler.opaqueServer.RegistrationResponse(request, []byte(username), nil)
	if err != nil {
		t.Fatalf("registration response: %v", err)
	}
	record, _, err := client.RegistrationFinalize(response, nil, []byte(testServerID))
	if err != nil {
		t.Fatalf("registration finalize: %v", err)
	}
	return encodeMessage(record.Serialize())
}

func (f *passwordChangeFixture) userRow() *sqlmock.Rows {
	var encrypted any
	if f.encrypted != nil {
		encrypted = *f.encrypted
	}
	return sqlmock.NewRows([]string{
		"id", "username", "email", "totp_secret_encrypted", "opaque_record", "public_key", "signing_public_key",
	}).AddRow(f.userID.String(), passwordChangeUsername, "test@example.com", encrypted, f.record,
		testX25519PublicKey, testEd25519PublicKey)
}

// start runs passwordChangeStart with currentPassword and returns the finish
// request a client would send for testNewPassword.
func (f *passwordChangeFixture) start(t *testing.T, currentPassword string) passwordChangeFinishRequest {
	t.Helper()
	config := testOpaqueConfiguration()
	loginClient, err := config.Client()
	if err != nil {
		t.Fatalf("create OPAQUE client: %v", err)
	}
	ke1, err := loginClient.GenerateKE1([]byte(currentPassword))
	if err != nil {
		t.Fatalf("generate KE1: %v", err)
	}
	registrationClient, err := config.Client()
	if err != nil {
		t.Fatalf("create OPAQUE client: %v", err)
	}
	registrationRequest, err := registrationClient.RegistrationInit([]byte(testNewPassword))
	if err != nil {
		t.Fatalf("registration init: %v", err)
	}

	f.mock.ExpectQuery(selectUserQuery + `.*deleted_at IS NULL`).WillReturnRows(f.userRow())
	body, _ := json.Marshal(passwordChangeStartRequest{
		OpaqueLoginRequest:        encodeMessage(ke1.Serialize()),
		OpaqueRegistrationRequest: encodeMessage(registrationRequest.Serialize()),
	})
	status, response := callAuthenticatedJSONHandler(t, f.handler.passwordChangeStart, f.userID, string(body))
	if status != http.StatusOK {
		t.Fatalf("password change start = %d %v", status, response)
	}

	registrationResponse, err := registrationClient.Deserialize.RegistrationResponse(
		decodeTestMessage(t, response["opaque_registration_response"]))
	if err != nil {
		t.Fatalf("deserialize registration response: %v", err)
	}
	record, _, err := registrationClient.RegistrationFinalize(registrationResponse, nil, []byte(testServerID))
	if err != nil {
		t.Fatalf("registration finalize: %v", err)
	}

	ke2, err := loginClient.Deserialize.KE2(decodeTestMessage(t, response["opaque_login_response"]))
	if err != nil {
		t.Fatalf("deserialize KE2: %v", err)
	}
	var finish string
	if ke3, _, _, err := loginClient.GenerateKE3(ke2, nil, []byte(testServerID)); err == nil {
		finish = encodeMessage(ke3.Serialize())
	} else if currentPassword == testPassword {
		t.Fatalf("generate KE3: %v", err)
	} else {
		// A real client cannot finish the login with a wrong password; send a
		// well-formed KE3 from a different login instead.
		finish = forgedKE3(t, config)
	}

	return passwordChangeFinishRequest{
		ChangeID:     response["change_id"].(string),
		OpaqueFinish: finish,
		OpaqueRecord: encodeMessage(record.Serialize()),
		accountKeyMaterial: accountKeyMaterial{
			PublicKey:                testX25519PublicKey,
			SigningPublicKey:         testEd25519PublicKey,
			WrappedX25519PrivateKey:  "rewrapped-x25519",
			WrappedEd25519PrivateKey: "rewrapped-ed25519",
			KeyWrapNonce:             "new-nonce",
			KeyWrapSalt:              "new-salt",
			KeyWrapParams:            map[string]any{"algorithm": "argon2id13"},
		},
	}
}

func forgedKE3(t *testing.T, config *opaque.Configuration) string {
	t.Helper()
	other := newTestAuthHandler(t)
	record, err := other.opaqueServer.Deserialize.RegistrationRecord(
		decodeTestMessage(t, registerTestOpaqueRecord(t, other, testPassword, passwordChangeUsername)))
	if err != nil {
		t.Fatalf("deserialize record: %v", err)
	}
	client, err := config.Client()
	if err != nil {
		t.Fatalf("create OPAQUE client: %v", err)
	}
	ke1, err := client.GenerateKE1([]byte(testPassword))
	if err != nil {
		t.Fatalf("generate KE1: %v", err)
	}
	ke2, _, err := other.opaqueServer.GenerateKE2(ke1, &opaque.ClientRecord{
		RegistrationRecord: record, CredentialIdentifier: []byte(passwordChangeUsername),
	})
	if err != nil {
		t.Fatalf("generate KE2: %v", err)
	}
	ke3, _, _, err := client.GenerateKE3(ke2, nil, []byte(testServerID))
	if err != nil {
		t.Fatalf("generate KE3: %v", err)
	}
	return encodeMessage(ke3.Serialize())
}

func decodeTestMessage(t *testing.T, value any) []byte {
	t.Helper()
	encoded, _ := value.(string)
	decoded, err := decodeMessage(encoded, maxOpaqueMessage)
	if err != nil {
		t.Fatalf("decode %q: %v", encoded, err)
	}
	return decoded
}

// finish calls passwordChangeFinish, sending rawToken as the session cookie
// when it is not empty.
func (f *passwordChangeFixture) finish(t *testing.T, request passwordChangeFinishRequest, rawToken string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(request)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/api/auth/password/change/finish", strings.NewReader(string(body)))
	context.Request.Header.Set("Content-Type", "application/json")
	if rawToken != "" {
		context.Request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: rawToken})
	}
	context.Set("user_id", f.userID)
	f.handler.passwordChangeFinish(context)
	context.Writer.WriteHeaderNow()
	return recorder
}

func TestPasswordChange(t *testing.T) {
	t.Run("replaces the password and signs out other sessions", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		current, _, err := newSession(f.handler.state, f.userID)
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		other, _, err := newSession(f.handler.state, f.userID)
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		request := f.start(t, testPassword)

		f.mock.ExpectQuery(selectUserQuery + `.*deleted_at IS NULL`).WillReturnRows(f.userRow())
		f.mock.ExpectExec(updateUserQuery + `.*'rewrapped-x25519'.*opaque_record = '` + f.record + `'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		recorder := f.finish(t, request, current)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("finish = %d %s", recorder.Code, recorder.Body.String())
		}
		if _, err := f.handler.state.getSession(current); err != nil {
			t.Fatalf("current session revoked: %v", err)
		}
		if _, err := f.handler.state.getSession(other); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("other session not revoked: %v", err)
		}
		if _, err := f.handler.state.takePasswordChange(uuid.MustParse(request.ChangeID)); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("password change state not consumed: %v", err)
		}
	})

	t.Run("rejects an incorrect current password", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.start(t, "not the current password")
		recorder := f.finish(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusUnauthorized, "current password is incorrect")

		// The attempt is used up even though it failed.
		retry := f.finish(t, request, "")
		assertErrorResponse(t, retry.Code, decodeBody(t, retry), http.StatusGone, "password change expired; try again")
	})

	t.Run("rejects a change started by another account", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.start(t, testPassword)
		f.userID = uuid.New()
		recorder := f.finish(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusGone, "password change expired; try again")
	})

	t.Run("refuses to replace the public keys", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.start(t, testPassword)
		request.PublicKey = "attacker-x25519"
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		recorder := f.finish(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusBadRequest,
			"public keys must not change when the password changes")
	})

	t.Run("requires the wrapped keys", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.start(t, testPassword)
		request.KeyWrapSalt = ""
		recorder := f.finish(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusBadRequest, "key_wrap_salt is missing or too large")
	})

	t.Run("reports a concurrent change", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.start(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectExec(updateUserQuery).WillReturnResult(sqlmock.NewResult(0, 0))
		recorder := f.finish(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusConflict,
			"account changed during the password change; try again")
	})
}

func TestPasswordChangeWithTOTP(t *testing.T) {
	prepare := func(t *testing.T) (*passwordChangeFixture, totpVault) {
		f := newPasswordChangeFixture(t)
		vault, _ := newTOTPVaultWithRecovery(t)
		f.encrypted = encryptedTestVault(t, f.handler, vault)
		return f, vault
	}

	t.Run("requires a code", func(t *testing.T) {
		f, _ := prepare(t)
		request := f.start(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		recorder := f.finish(t, request, "")
		response := decodeBody(t, recorder)
		assertErrorResponse(t, recorder.Code, response, http.StatusUnauthorized, "an authenticator or recovery code is required")
		if response["requires_totp"] != true {
			t.Fatalf("requires_totp = %v", response["requires_totp"])
		}
	})

	t.Run("counts an incorrect code", func(t *testing.T) {
		f, vault := prepare(t)
		request := f.start(t, testPassword)
		request.TOTPCode = wrongTOTPCode(t, vault.Secret, time.Now())
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		recorder := f.finish(t, request, "")
		response := decodeBody(t, recorder)
		assertErrorResponse(t, recorder.Code, response, http.StatusUnauthorized, "authenticator or recovery code is incorrect")
		if response["attempts_remaining"] != float64(totpDisableMaxAttempts-1) {
			t.Fatalf("attempts_remaining = %v", response["attempts_remaining"])
		}
	})

	t.Run("stores the accepted code with the new password", func(t *testing.T) {
		f, vault := prepare(t)
		if _, err := f.handler.state.failTOTPDisable(f.userID); err != nil {
			t.Fatalf("seed attempt: %v", err)
		}
		request := f.start(t, testPassword)
		request.TOTPCode = currentTOTPCode(t, vault.Secret)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectExec(updateUserQuery + `.*totp_secret_encrypted = '` + *f.encrypted + `'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		recorder := f.finish(t, request, "")
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("finish = %d %s", recorder.Code, recorder.Body.String())
		}
		if _, err := f.handler.state.getTOTPDisableAttempts(f.userID); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("attempts not cleared: %v", err)
		}
	})
}

func TestPasswordChangeStartValidation(t *testing.T) {
	t.Run("account not found", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(emptyUserRows())
		status, response := callAuthenticatedJSONHandler(t, f.handler.passwordChangeStart, f.userID, `{}`)
		assertErrorResponse(t, status, response, http.StatusNotFound, "account not found")
	})

	t.Run("invalid login request", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		status, response := callAuthenticatedJSONHandler(t, f.handler.passwordChangeStart, f.userID,
			`{"opaque_login_request":"","opaque_registration_request":"`+newOpaqueRegistrationRequest(t)+`"}`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid opaque_login_request")
	})
}

func TestRevokeUserSessionsExceptKeepsOneSession(t *testing.T) {
	store := newTestBadgerStore(t)
	userID := uuid.New()
	keep, _, err := newSession(store, userID)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	drop, _, err := newSession(store, userID)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	stranger, _, err := newSession(store, uuid.New())
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := store.revokeUserSessionsExcept(userID, sessionKey(keep)); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := store.getSession(keep); err != nil {
		t.Fatalf("kept session revoked: %v", err)
	}
	if _, err := store.getSession(drop); !errors.Is(err, badger.ErrKeyNotFound) {
		t.Fatalf("other session not revoked: %v", err)
	}
	if _, err := store.getSession(stranger); err != nil {
		t.Fatalf("another user's session revoked: %v", err)
	}
}
