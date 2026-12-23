package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dgraph-io/badger/v4"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// startDeletion runs accountDeletionStart with password and returns the
// finish request a client would send.
func (f *passwordChangeFixture) startDeletion(t *testing.T, password string) accountDeletionFinishRequest {
	t.Helper()
	config := testOpaqueConfiguration()
	client, err := config.Client()
	if err != nil {
		t.Fatalf("create OPAQUE client: %v", err)
	}
	ke1, err := client.GenerateKE1([]byte(password))
	if err != nil {
		t.Fatalf("generate KE1: %v", err)
	}
	f.mock.ExpectQuery(selectUserQuery + `.*deleted_at IS NULL`).WillReturnRows(f.userRow())
	status, response := callAuthenticatedJSONHandler(t, f.handler.accountDeletionStart, f.userID,
		resetBody(accountDeletionStartRequest{OpaqueRequest: encodeMessage(ke1.Serialize())}))
	if status != http.StatusOK {
		t.Fatalf("deletion start = %d %v", status, response)
	}
	ke2, err := client.Deserialize.KE2(decodeTestMessage(t, response["opaque_response"]))
	if err != nil {
		t.Fatalf("deserialize KE2: %v", err)
	}
	var finish string
	if ke3, _, _, err := client.GenerateKE3(ke2, nil, []byte(testServerID)); err == nil {
		finish = encodeMessage(ke3.Serialize())
	} else if password == testPassword {
		t.Fatalf("generate KE3: %v", err)
	} else {
		finish = forgedKE3(t, config)
	}
	return accountDeletionFinishRequest{
		DeletionID:   response["deletion_id"].(string),
		OpaqueFinish: finish,
		Username:     passwordChangeUsername,
	}
}

// finishDeletion calls accountDeletionFinish, sending rawToken as the session
// cookie when it is not empty.
func (f *passwordChangeFixture) finishDeletion(t *testing.T, request accountDeletionFinishRequest, rawToken string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(request)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/api/auth/account/delete/finish", strings.NewReader(string(body)))
	context.Request.Header.Set("Content-Type", "application/json")
	if rawToken != "" {
		context.Request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: rawToken})
	}
	context.Set("user_id", f.userID)
	f.handler.accountDeletionFinish(context)
	context.Writer.WriteHeaderNow()
	return recorder
}

// deletionStep is one statement of deleteAccount, in order.
type deletionStep func(mock sqlmock.Sqlmock, err error)

func deletionExec(pattern string) deletionStep {
	return func(mock sqlmock.Sqlmock, err error) {
		expectation := mock.ExpectExec(pattern)
		if err != nil {
			expectation.WillReturnError(err)
			return
		}
		expectation.WillReturnResult(sqlmock.NewResult(0, 1))
	}
}

func deletionQuery(pattern string, rows func() *sqlmock.Rows) deletionStep {
	return func(mock sqlmock.Sqlmock, err error) {
		expectation := mock.ExpectQuery(pattern)
		if err != nil {
			expectation.WillReturnError(err)
			return
		}
		expectation.WillReturnRows(rows())
	}
}

func deleteChatSteps() []deletionStep {
	return []deletionStep{
		deletionExec(`DELETE FROM "messages" .*chat_id IN`),
		deletionExec(`DELETE FROM "chat_epoch_keys" .*chat_id IN`),
		deletionExec(`DELETE FROM "chat_members" .*chat_id IN`),
		deletionExec(`DELETE FROM "chats" .*id IN`),
	}
}

// deletionSteps are the statements deleteAccount runs for an account with a
// direct chat, a group it administers that keeps a member, and a group it is
// the last member of.
func deletionSteps(userID, peerID, directID, groupID, emptyID uuid.UUID) []deletionStep {
	steps := []deletionStep{
		deletionQuery(`SELECT "user"."id" FROM "users" .*FOR UPDATE`, func() *sqlmock.Rows {
			return sqlmock.NewRows([]string{"id"}).AddRow(userID)
		}),
		deletionQuery(`FROM chat_members AS member`, func() *sqlmock.Rows {
			return sqlmock.NewRows([]string{"chat_id", "type", "role", "active"}).
				AddRow(directID, "direct", groupRoleMember, true).
				AddRow(groupID, "group", groupRoleMember, false).
				AddRow(groupID, "group", groupRoleAdmin, true).
				AddRow(emptyID, "group", groupRoleMember, true)
		}),
		deletionQuery(`SELECT "chat_member"."chat_id", "chat_member"."user_id" FROM "chat_members"`, func() *sqlmock.Rows {
			return sqlmock.NewRows([]string{"chat_id", "user_id"}).AddRow(directID, peerID)
		}),
	}
	steps = append(steps, deleteChatSteps()...)
	steps = append(steps,
		deletionExec(`DELETE FROM "messages" .*"sender_id" = '`+userID.String()),
		deletionExec(`DELETE FROM "chat_epoch_keys" .*"user_id" = '`+userID.String()),
		deletionExec(`DELETE FROM "chat_members" .*"user_id" = '`+userID.String()),
		deletionQuery(`SELECT "chat_member"."user_id" FROM "chat_members" .*`+groupID.String(), func() *sqlmock.Rows {
			return sqlmock.NewRows([]string{"user_id"}).AddRow(peerID)
		}),
		deletionQuery(`SELECT count\(\*\) FROM "chat_members"`, func() *sqlmock.Rows {
			return sqlmock.NewRows([]string{"count"}).AddRow(0)
		}),
		deletionExec(`UPDATE chat_members SET role`),
		deletionQuery(`SELECT "chat_member"."user_id" FROM "chat_members" .*`+emptyID.String(), func() *sqlmock.Rows {
			return sqlmock.NewRows([]string{"user_id"})
		}),
	)
	steps = append(steps, deleteChatSteps()...)
	return append(steps,
		deletionExec(`UPDATE "chats" .*rotation_required = TRUE.*info_updated_by = '`+userID.String()+`'.*id IN \('`+groupID.String()+`'\)`),
		deletionExec(`UPDATE "chats" .*created_by = NULL`),
		deletionExec(`UPDATE "admin_audit_log" .*admin_id = NULL`),
		deletionExec(`DELETE FROM "friendships"`),
		deletionExec(`DELETE FROM "blocks"`),
		deletionExec(`DELETE FROM "users" .*id = '`+userID.String()),
	)
}

func TestAccountDeletion(t *testing.T) {
	t.Run("deletes the account and cleans up after it", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		peerID, directID, groupID, emptyID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
		f.handler.attachmentDir = t.TempDir()
		attachments := filepath.Join(f.handler.attachmentDir, directID.String())
		if err := os.MkdirAll(attachments, 0o700); err != nil {
			t.Fatalf("create attachments: %v", err)
		}
		if err := os.WriteFile(filepath.Join(attachments, uuid.NewString()+".bin"), []byte("x"), 0o600); err != nil {
			t.Fatalf("write attachment: %v", err)
		}
		session, _, err := newSession(f.handler.state, f.userID)
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		if _, err := f.handler.state.failTOTPDisable(f.userID); err != nil {
			t.Fatalf("seed attempt: %v", err)
		}
		f.handler.hub = newRealtimeHub()
		peer := newRealtimeClient(peerID, "peer-session")
		own := newRealtimeClient(f.userID, "own-session")
		f.handler.hub.add(peer)
		f.handler.hub.add(own)

		request := f.startDeletion(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery + `.*deleted_at IS NULL`).WillReturnRows(f.userRow())
		f.mock.ExpectBegin()
		for _, step := range deletionSteps(f.userID, peerID, directID, groupID, emptyID) {
			step(f.mock, nil)
		}
		f.mock.ExpectCommit()

		recorder := f.finishDeletion(t, request, session)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("finish = %d %s", recorder.Code, recorder.Body.String())
		}
		if cookie := recorder.Header().Get("Set-Cookie"); !strings.Contains(cookie, sessionCookieName+"=;") {
			t.Fatalf("session cookie not cleared: %q", cookie)
		}
		if _, err := f.handler.state.getSession(session); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("session not revoked: %v", err)
		}
		if _, err := f.handler.state.getTOTPDisableAttempts(f.userID); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("attempts not deleted: %v", err)
		}
		if _, err := f.handler.state.takeAccountDeletion(uuid.MustParse(request.DeletionID)); !errors.Is(err, badger.ErrKeyNotFound) {
			t.Fatalf("deletion state not consumed: %v", err)
		}
		if _, err := os.Stat(attachments); !os.IsNotExist(err) {
			t.Fatalf("attachments kept: %v", err)
		}
		if len(peer.events) != 2 {
			t.Fatalf("peer events = %d, want 2", len(peer.events))
		}
		select {
		case <-own.stopped:
		default:
			t.Fatal("the deleted account's connection is still open")
		}
	})

	t.Run("rejects an incorrect password", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.startDeletion(t, "not the password")
		recorder := f.finishDeletion(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusUnauthorized, "current password is incorrect")

		// The attempt is used up even though it failed.
		retry := f.finishDeletion(t, request, "")
		assertErrorResponse(t, retry.Code, decodeBody(t, retry), http.StatusGone, "account deletion expired; try again")
	})

	t.Run("rejects a deletion started by another account", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.startDeletion(t, testPassword)
		f.userID = uuid.New()
		recorder := f.finishDeletion(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusGone, "account deletion expired; try again")
	})

	t.Run("requires the username", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.startDeletion(t, testPassword)
		request.Username = "someone_else"
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		recorder := f.finishDeletion(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusBadRequest,
			"type your username to confirm the deletion")
	})

	t.Run("requires the second factor", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		vault, _ := newTOTPVaultWithRecovery(t)
		f.encrypted = encryptedTestVault(t, f.handler, vault)
		request := f.startDeletion(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		recorder := f.finishDeletion(t, request, "")
		response := decodeBody(t, recorder)
		assertErrorResponse(t, recorder.Code, response, http.StatusUnauthorized, "an authenticator or recovery code is required")
		if response["requires_totp"] != true {
			t.Fatalf("requires_totp = %v", response["requires_totp"])
		}
	})

	t.Run("reports an account that is gone", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.startDeletion(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(emptyUserRows())
		recorder := f.finishDeletion(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusNotFound, "account not found")
	})

	t.Run("reports a password changed after the proof", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.startDeletion(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectBegin()
		f.mock.ExpectQuery(`SELECT "user"."id" FROM "users" .*FOR UPDATE`).WillReturnRows(sqlmock.NewRows([]string{"id"}))
		f.mock.ExpectRollback()
		recorder := f.finishDeletion(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusConflict,
			"account changed during the deletion; try again")
	})

	t.Run("reports a failed deletion", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		request := f.startDeletion(t, testPassword)
		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		f.mock.ExpectBegin().WillReturnError(errors.New("database unavailable"))
		recorder := f.finishDeletion(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusInternalServerError,
			"could not delete the account")
	})
}

func TestAccountDeletionRejectsMalformedRequests(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		status, response := callAuthenticatedJSONHandler(t, f.handler.accountDeletionStart, f.userID, `not json`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid request body")

		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(emptyUserRows())
		status, response = callAuthenticatedJSONHandler(t, f.handler.accountDeletionStart, f.userID, `{}`)
		assertErrorResponse(t, status, response, http.StatusNotFound, "account not found")

		f.mock.ExpectQuery(selectUserQuery).WillReturnRows(f.userRow())
		status, response = callAuthenticatedJSONHandler(t, f.handler.accountDeletionStart, f.userID, `{}`)
		assertErrorResponse(t, status, response, http.StatusBadRequest, "invalid opaque_request")
	})

	t.Run("finish", func(t *testing.T) {
		f := newPasswordChangeFixture(t)
		for _, test := range []struct {
			body      string
			wantError string
			status    int
		}{
			{`not json`, "invalid request body", http.StatusBadRequest},
			{`{"deletion_id":"nope"}`, "invalid deletion_id", http.StatusBadRequest},
			{`{"deletion_id":"` + uuid.NewString() + `"}`, "account deletion expired; try again", http.StatusGone},
		} {
			recorder := performJSON(t, f.handler.accountDeletionFinish, &f.userID, test.body)
			assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), test.status, test.wantError)
		}

		request := f.startDeletion(t, testPassword)
		request.OpaqueFinish = malformedOpaqueMessage
		recorder := f.finishDeletion(t, request, "")
		assertErrorResponse(t, recorder.Code, decodeBody(t, recorder), http.StatusBadRequest, "invalid OPAQUE login finish")
	})
}

func TestDeleteAccountReportsEachFailedStep(t *testing.T) {
	userID, peerID, directID, groupID, emptyID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	steps := deletionSteps(userID, peerID, directID, groupID, emptyID)
	failure := errors.New("database unavailable")
	for failing := range len(steps) + 1 {
		f := newPasswordChangeFixture(t)
		f.mock.ExpectBegin()
		for index, step := range steps[:min(failing+1, len(steps))] {
			if index == failing {
				step(f.mock, failure)
			} else {
				step(f.mock, nil)
			}
		}
		if failing == len(steps) {
			f.mock.ExpectCommit().WillReturnError(failure)
		} else {
			f.mock.ExpectRollback()
		}
		if _, err := deleteAccount(context.Background(), f.handler.db, User{ID: userID, OpaqueRecord: f.record}); !errors.Is(err, failure) {
			t.Fatalf("step %d: error = %v, want the database failure", failing, err)
		}
	}
}

func TestDeleteAccountWithoutConversations(t *testing.T) {
	f := newPasswordChangeFixture(t)
	f.mock.ExpectBegin()
	f.mock.ExpectQuery(`FOR UPDATE`).WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(f.userID))
	f.mock.ExpectQuery(`FROM chat_members AS member`).
		WillReturnRows(sqlmock.NewRows([]string{"chat_id", "type", "role", "active"}))
	for _, pattern := range []string{
		`DELETE FROM "messages"`, `DELETE FROM "chat_epoch_keys"`, `DELETE FROM "chat_members"`,
	} {
		f.mock.ExpectExec(pattern).WillReturnResult(sqlmock.NewResult(0, 0))
	}
	// Without groups to rotate, only info the account signed is touched.
	f.mock.ExpectExec(`UPDATE "chats" .*WHERE \(info_updated_by = '` + f.userID.String() + `'\)$`).
		WillReturnResult(sqlmock.NewResult(0, 0))
	for _, pattern := range []string{
		`UPDATE "chats"`, `UPDATE "admin_audit_log"`, `DELETE FROM "friendships"`, `DELETE FROM "blocks"`, `DELETE FROM "users"`,
	} {
		f.mock.ExpectExec(pattern).WillReturnResult(sqlmock.NewResult(0, 0))
	}
	f.mock.ExpectCommit()
	deletion, err := deleteAccount(context.Background(), f.handler.db, User{ID: f.userID, OpaqueRecord: f.record})
	if err != nil || len(deletion.directChats) != 0 || len(deletion.notify) != 0 {
		t.Fatalf("deletion = %+v, %v", deletion, err)
	}
}

func TestDeleteUserStateKeepsOtherAccounts(t *testing.T) {
	store := newTestBadgerStore(t)
	deleted, kept := uuid.New(), uuid.New()
	deletedSession, _, err := newSession(store, deleted)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	keptSession, _, err := newSession(store, kept)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	for _, id := range []uuid.UUID{deleted, kept} {
		if _, err := store.failTOTPDisable(id); err != nil {
			t.Fatalf("seed attempt: %v", err)
		}
	}
	if err := store.deleteUserState(deleted); err != nil {
		t.Fatalf("delete user state: %v", err)
	}
	if _, err := store.getSession(deletedSession); !errors.Is(err, badger.ErrKeyNotFound) {
		t.Fatalf("deleted account's session kept: %v", err)
	}
	if _, err := store.getSession(keptSession); err != nil {
		t.Fatalf("other session revoked: %v", err)
	}
	if attempts, err := store.getTOTPDisableAttempts(kept); err != nil || attempts != 1 {
		t.Fatalf("other attempts = %d, %v", attempts, err)
	}
}
