package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
