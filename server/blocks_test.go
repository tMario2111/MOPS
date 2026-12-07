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

func newSQLMockBlocksHandler(t *testing.T) (*blocksHandler, sqlmock.Sqlmock) {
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
	return newBlocksHandler(db), mock
}

func callBlockEndpoint(
	t *testing.T,
	handler gin.HandlerFunc,
	method string,
	path string,
	userID uuid.UUID,
	targetID string,
) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(method, path, strings.NewReader(""))
	context.Params = gin.Params{{Key: "id", Value: targetID}}
	context.Set("user_id", userID)
	handler(context)
	context.Writer.WriteHeaderNow()
	return recorder
}

func TestBlockUserRemovesFriendshipAndIsIdempotent(t *testing.T) {
	handler, mock := newSQLMockBlocksHandler(t)
	userID := uuid.New()
	targetID := uuid.New()

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(targetID))
	userA, userB := sortUUIDs(userID, targetID)
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectExec(`INSERT INTO blocks`).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`DELETE FROM "friendships"`).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	recorder := callBlockEndpoint(
		t, handler.block, http.MethodPost, "/api/users/"+targetID.String()+"/block",
		userID, targetID.String(),
	)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusNoContent, recorder.Body.String())
	}
}

func TestBlockUserRejectsMalformedSelfAndMissingIDs(t *testing.T) {
	handler, mock := newSQLMockBlocksHandler(t)
	userID := uuid.New()
	for _, targetID := range []string{"not-a-uuid", userID.String(), uuid.Nil.String()} {
		recorder := callBlockEndpoint(
			t, handler.block, http.MethodPost, "/api/users/"+targetID+"/block",
			userID, targetID,
		)
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("target %q: status = %d, want %d", targetID, recorder.Code, http.StatusBadRequest)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("invalid IDs unexpectedly reached database: %v", err)
	}
}

func TestBlockUserReturnsNotFoundForDeletedOrMissingUser(t *testing.T) {
	handler, mock := newSQLMockBlocksHandler(t)
	userID := uuid.New()
	targetID := uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users"`).
		WillReturnError(sql.ErrNoRows)
	mock.ExpectRollback()

	recorder := callBlockEndpoint(
		t, handler.block, http.MethodPost, "/api/users/"+targetID.String()+"/block",
		userID, targetID.String(),
	)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusNotFound, recorder.Body.String())
	}
}

func TestBlockUserRollsBackWhenBlockInsertFails(t *testing.T) {
	handler, mock := newSQLMockBlocksHandler(t)
	userID := uuid.New()
	targetID := uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(targetID))
	userA, userB := sortUUIDs(userID, targetID)
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectExec(`INSERT INTO blocks`).WillReturnError(errors.New("database failure"))
	mock.ExpectRollback()

	recorder := callBlockEndpoint(
		t, handler.block, http.MethodPost, "/api/users/"+targetID.String()+"/block",
		userID, targetID.String(),
	)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusInternalServerError)
	}
}

func TestListBlockedUsers(t *testing.T) {
	handler, mock := newSQLMockBlocksHandler(t)
	userID := uuid.New()
	blockedID := uuid.New()
	blockedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`SELECT u.id, u.username, b.created_at AS blocked_at`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "username", "blocked_at"}).
			AddRow(blockedID, "blocked_user", blockedAt))

	recorder := callBlockEndpoint(t, handler.list, http.MethodGet, "/api/blocks", userID, "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	var response struct {
		BlockedUsers []blockedUser `json:"blocked_users"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode blocked users: %v", err)
	}
	if len(response.BlockedUsers) != 1 || response.BlockedUsers[0].ID != blockedID ||
		response.BlockedUsers[0].Username != "blocked_user" ||
		!response.BlockedUsers[0].BlockedAt.Equal(blockedAt) {
		t.Fatalf("blocked users = %+v", response.BlockedUsers)
	}
}

func TestUnblockUserIsIdempotentAndScopedToCurrentUser(t *testing.T) {
	handler, mock := newSQLMockBlocksHandler(t)
	userID := uuid.New()
	targetID := uuid.New()
	mock.ExpectExec(`DELETE FROM "blocks"`).
		WillReturnResult(sqlmock.NewResult(0, 0))

	recorder := callBlockEndpoint(
		t, handler.unblock, http.MethodDelete, "/api/blocks/"+targetID.String(),
		userID, targetID.String(),
	)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusNoContent, recorder.Body.String())
	}
}

func TestUnblockRejectsInvalidAndSelfIDs(t *testing.T) {
	handler, mock := newSQLMockBlocksHandler(t)
	userID := uuid.New()
	for _, targetID := range []string{"invalid", userID.String()} {
		recorder := callBlockEndpoint(
			t, handler.unblock, http.MethodDelete, "/api/blocks/"+targetID,
			userID, targetID,
		)
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("target %q: status = %d, want %d", targetID, recorder.Code, http.StatusBadRequest)
		}
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("invalid unblock unexpectedly reached database: %v", err)
	}
}

func TestUnblockReturnsServerErrorWhenDeleteFails(t *testing.T) {
	handler, mock := newSQLMockBlocksHandler(t)
	userID := uuid.New()
	targetID := uuid.New()
	mock.ExpectExec(`DELETE FROM "blocks"`).WillReturnError(errors.New("database failure"))

	recorder := callBlockEndpoint(
		t, handler.unblock, http.MethodDelete, "/api/blocks/"+targetID.String(),
		userID, targetID.String(),
	)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusInternalServerError)
	}
}

func TestEnsureBlockUniqueIndex(t *testing.T) {
	sqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("create SQL mock: %v", err)
	}
	db := bun.NewDB(sqlDB, pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	mock.ExpectExec(`CREATE UNIQUE INDEX IF NOT EXISTS blocks_blocker_blocked_idx`).
		WillReturnResult(sqlmock.NewResult(0, 0))

	if err := ensureBlockUniqueIndex(t.Context(), db); err != nil {
		t.Fatalf("ensure block unique index: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("index query was not issued: %v", err)
	}
}
