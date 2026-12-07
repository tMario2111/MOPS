package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
)

func newSQLMockFriendsHandler(t *testing.T) (*friendsHandler, sqlmock.Sqlmock) {
	t.Helper()
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("create SQL mock: %v", err)
	}
	db := bun.NewDB(sqlDB, pgdialect.New())
	t.Cleanup(func() {
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet SQL expectations: %v", err)
		}
		_ = db.Close()
	})
	return newFriendsHandler(db), mock
}

func callRemoveFriend(
	t *testing.T,
	handler *friendsHandler,
	userID uuid.UUID,
	friendID string,
) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodDelete, "/api/friends/"+friendID, nil)
	context.Params = gin.Params{{Key: "id", Value: friendID}}
	context.Set("user_id", userID)
	handler.removeFriend(context)
	context.Writer.WriteHeaderNow()
	return recorder
}

func callFriendHandler(
	t *testing.T,
	handler gin.HandlerFunc,
	method, path, body string,
	userID uuid.UUID,
	requestID string,
) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(method, path, strings.NewReader(body))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Params = gin.Params{{Key: "id", Value: requestID}}
	context.Set("user_id", userID)
	handler(context)
	context.Writer.WriteHeaderNow()
	return recorder
}

func TestSendFriendRequestCreatesNewRequest(t *testing.T) {
	handler, mock := newSQLMockFriendsHandler(t)
	userID := uuid.New()
	recipientID := uuid.New()
	userA, userB := sortUUIDs(userID, recipientID)
	mock.ExpectQuery(`SELECT .* FROM "users"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(recipientID))
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectQuery(`SELECT .* FROM "friendships"`).WillReturnError(sql.ErrNoRows)
	mock.ExpectQuery(`INSERT INTO "friendships"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1))
	mock.ExpectCommit()

	body, err := json.Marshal(sendFriendRequest{RecipientUsername: " Recipient_User "})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	recorder := callFriendHandler(
		t, handler.sendRequest, http.MethodPost, "/api/friends/request",
		string(body), userID, "",
	)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusCreated, recorder.Body.String())
	}
}

func TestSendFriendRequestReactivatesDeclinedRequest(t *testing.T) {
	handler, mock := newSQLMockFriendsHandler(t)
	userID := uuid.New()
	recipientID := uuid.New()
	userA, userB := sortUUIDs(userID, recipientID)
	createdAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	mock.ExpectQuery(`SELECT .* FROM "users"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(recipientID))
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectQuery(`SELECT .* FROM "friendships"`).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "user_a_id", "user_b_id", "status", "initiated_by", "created_at", "responded_at",
		}).AddRow(1, userA, userB, "declined", recipientID, createdAt, createdAt))
	mock.ExpectExec(`UPDATE "friendships"`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	body, err := json.Marshal(sendFriendRequest{RecipientUsername: "recipient_user"})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	recorder := callFriendHandler(
		t, handler.sendRequest, http.MethodPost, "/api/friends/request",
		string(body), userID, "",
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusOK, recorder.Body.String())
	}
}

func TestRespondFriendRequestAcceptsOrDeclines(t *testing.T) {
	for _, action := range []string{"accept", "decline"} {
		t.Run(action, func(t *testing.T) {
			handler, mock := newSQLMockFriendsHandler(t)
			userID := uuid.New()
			peerID := uuid.New()
			userA, userB := sortUUIDs(userID, peerID)
			createdAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
			rows := func() *sqlmock.Rows {
				return sqlmock.NewRows([]string{
					"id", "user_a_id", "user_b_id", "status", "initiated_by", "created_at", "responded_at",
				}).AddRow(1, userA, userB, "pending", peerID, createdAt, nil)
			}
			mock.ExpectQuery(`SELECT .* FROM "friendships"`).WillReturnRows(rows())
			mock.ExpectBegin()
			mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
				WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
			mock.ExpectQuery(`SELECT .* FROM "friendships".*FOR UPDATE`).WillReturnRows(rows())
			mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
				WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
			mock.ExpectExec(`UPDATE "friendships"`).WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectCommit()

			body := `{"action":"` + action + `"}`
			recorder := callFriendHandler(
				t, handler.respondRequest, http.MethodPut, "/api/friends/requests/1",
				body, userID, "1",
			)
			if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), action) {
				t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestRespondFriendRequestRejectsBlockedRequester(t *testing.T) {
	handler, mock := newSQLMockFriendsHandler(t)
	userID := uuid.New()
	peerID := uuid.New()
	userA, userB := sortUUIDs(userID, peerID)
	createdAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	rows := func() *sqlmock.Rows {
		return sqlmock.NewRows([]string{
			"id", "user_a_id", "user_b_id", "status", "initiated_by", "created_at", "responded_at",
		}).AddRow(1, userA, userB, "pending", peerID, createdAt, nil)
	}
	mock.ExpectQuery(`SELECT .* FROM "friendships"`).WillReturnRows(rows())
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT .* FROM "friendships".*FOR UPDATE`).WillReturnRows(rows())
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectRollback()

	recorder := callFriendHandler(
		t, handler.respondRequest, http.MethodPut, "/api/friends/requests/1",
		`{"action":"accept"}`, userID, "1",
	)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusForbidden, recorder.Body.String())
	}
}

func TestSendFriendRequestRejectsBlockedUser(t *testing.T) {
	handler, mock := newSQLMockFriendsHandler(t)
	userID := uuid.New()
	recipientID := uuid.New()
	userA, userB := sortUUIDs(userID, recipientID)
	mock.ExpectQuery(`SELECT .* FROM "users"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(recipientID))
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectRollback()

	body, err := json.Marshal(sendFriendRequest{RecipientUsername: "blocked_user"})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/api/friends/request", strings.NewReader(string(body)))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Set("user_id", userID)
	handler.sendRequest(context)
	context.Writer.WriteHeaderNow()

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusForbidden, recorder.Body.String())
	}
}

func TestRemoveFriendDeletesAcceptedFriendship(t *testing.T) {
	handler, mock := newSQLMockFriendsHandler(t)
	userID := uuid.New()
	friendID := uuid.New()
	mock.ExpectExec(`DELETE FROM "friendships"`).
		WillReturnResult(sqlmock.NewResult(0, 1))

	recorder := callRemoveFriend(t, handler, userID, friendID.String())
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d (response %s)", recorder.Code, http.StatusNoContent, recorder.Body.String())
	}
}

func TestRemoveFriendRejectsInvalidOrSelfIDs(t *testing.T) {
	handler, mock := newSQLMockFriendsHandler(t)
	userID := uuid.New()
	tests := []struct {
		name     string
		friendID string
	}{
		{name: "invalid UUID", friendID: "not-a-uuid"},
		{name: "self", friendID: userID.String()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := callRemoveFriend(t, handler, userID, test.friendID)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
			}
		})
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database request: %v", err)
	}
}

func TestRemoveFriendReturnsNotFoundWhenUsersAreNotFriends(t *testing.T) {
	handler, mock := newSQLMockFriendsHandler(t)
	userID := uuid.New()
	friendID := uuid.New()
	mock.ExpectExec(`DELETE FROM "friendships"`).
		WillReturnResult(sqlmock.NewResult(0, 0))

	recorder := callRemoveFriend(t, handler, userID, friendID.String())
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotFound)
	}
}

func TestRemovedFriendCanNoLongerSendMessages(t *testing.T) {
	handler, mock := newSQLMockFriendsHandler(t)
	userID := uuid.New()
	friendID := uuid.New()
	mock.ExpectQuery(`SELECT count\(\*\) FROM "friendships"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))

	err := newChatsHandler(handler.db).ensureCanMessage(
		t.Context(),
		userID,
		friendID,
	)
	if !errors.Is(err, errChatInteractionDenied) {
		t.Fatalf("ensureCanMessage error = %v, want interaction denied", err)
	}
}
