package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/google/uuid"
)

func directChatRow(chatID, creatorID uuid.UUID, epoch int, rotationRequired bool) *sqlmock.Rows {
	return sqlmock.NewRows([]string{
		"id", "type", "created_by", "current_epoch", "dm_pair_key", "rotation_required", "created_at",
	}).AddRow(chatID, "direct", creatorID, epoch, "pair", rotationRequired, time.Now().UTC())
}

func directRotationBody(epoch int, userID, peerID uuid.UUID) string {
	key := encodeMessage(make([]byte, 80))
	body, _ := json.Marshal(directRotationRequest{
		ExpectedEpoch: epoch,
		WrappedKeys: []wrappedEpochKeyInput{
			{UserID: userID.String(), WrappedKey: key},
			{UserID: peerID.String(), WrappedKey: key},
		},
	})
	return string(body)
}

func TestRotateDirectConversation(t *testing.T) {
	expectMember := func(mock sqlmock.Sqlmock) {
		mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members"`).
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	}

	t.Run("stores a key for both members and advances the epoch", func(t *testing.T) {
		handler, mock := newSQLMockChatsHandler(t)
		handler.hub = newRealtimeHub()
		userID, peerID, chatID := uuid.New(), uuid.New(), uuid.New()
		peer := newRealtimeClient(peerID, "peer-session")
		handler.hub.add(peer)

		expectMember(mock)
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT .* FROM "chats".*FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 2, true))
		mock.ExpectQuery(`SELECT "chat_member"\."user_id" FROM "chat_members"`).
			WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(peerID))
		mock.ExpectQuery(`INSERT INTO "chat_epoch_keys"`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1).AddRow(2))
		mock.ExpectExec(`UPDATE "chats" .*current_epoch = 3.*rotation_required = FALSE.*current_epoch = 2`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		recorder := callChatHandler(t, handler.rotate, http.MethodPost, "/api/chats/"+chatID.String()+"/rotate",
			chatID.String(), directRotationBody(2, userID, peerID), userID)
		if recorder.Code != http.StatusOK {
			t.Fatalf("rotate = %d %s", recorder.Code, recorder.Body.String())
		}
		var response map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || response["current_epoch"] != float64(3) {
			t.Fatalf("response = %v, err %v", response, err)
		}
		if len(peer.events) != 1 {
			t.Fatalf("peer events = %d, want 1", len(peer.events))
		}
	})

	t.Run("refuses when no rotation is pending", func(t *testing.T) {
		handler, mock := newSQLMockChatsHandler(t)
		userID, peerID, chatID := uuid.New(), uuid.New(), uuid.New()
		expectMember(mock)
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT .* FROM "chats".*FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 2, false))
		mock.ExpectRollback()
		recorder := callChatHandler(t, handler.rotate, http.MethodPost, "/api/chats/"+chatID.String()+"/rotate",
			chatID.String(), directRotationBody(2, userID, peerID), userID)
		if recorder.Code != http.StatusConflict {
			t.Fatalf("rotate = %d %s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("refuses a stale epoch", func(t *testing.T) {
		handler, mock := newSQLMockChatsHandler(t)
		userID, peerID, chatID := uuid.New(), uuid.New(), uuid.New()
		expectMember(mock)
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT .* FROM "chats".*FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 3, true))
		mock.ExpectRollback()
		recorder := callChatHandler(t, handler.rotate, http.MethodPost, "/api/chats/"+chatID.String()+"/rotate",
			chatID.String(), directRotationBody(2, userID, peerID), userID)
		if recorder.Code != http.StatusConflict {
			t.Fatalf("rotate = %d %s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("requires a key for each member", func(t *testing.T) {
		handler, mock := newSQLMockChatsHandler(t)
		userID, peerID, chatID := uuid.New(), uuid.New(), uuid.New()
		expectMember(mock)
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT .* FROM "chats".*FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 2, true))
		mock.ExpectQuery(`SELECT "chat_member"\."user_id" FROM "chat_members"`).
			WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(peerID))
		mock.ExpectRollback()
		recorder := callChatHandler(t, handler.rotate, http.MethodPost, "/api/chats/"+chatID.String()+"/rotate",
			chatID.String(), directRotationBody(2, userID, uuid.New()), userID)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("rotate = %d %s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("reports failures", func(t *testing.T) {
		failure := errors.New("database unavailable")
		tests := []struct {
			name       string
			expect     func(mock sqlmock.Sqlmock, chatID, userID, peerID uuid.UUID)
			wantStatus int
		}{
			{"begin fails", func(mock sqlmock.Sqlmock, _, _, _ uuid.UUID) {
				mock.ExpectBegin().WillReturnError(failure)
			}, http.StatusInternalServerError},
			{"group conversation", func(mock sqlmock.Sqlmock, chatID, userID, _ uuid.UUID) {
				mock.ExpectBegin()
				mock.ExpectQuery(`FOR UPDATE`).WillReturnRows(sqlmock.NewRows([]string{
					"id", "type", "created_by", "current_epoch", "rotation_required",
				}).AddRow(chatID, "group", userID, 2, true))
				mock.ExpectRollback()
			}, http.StatusNotFound},
			{"peer missing", func(mock sqlmock.Sqlmock, chatID, userID, _ uuid.UUID) {
				mock.ExpectBegin()
				mock.ExpectQuery(`FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 2, true))
				mock.ExpectQuery(`SELECT "chat_member"\."user_id"`).WillReturnError(sql.ErrNoRows)
				mock.ExpectRollback()
			}, http.StatusNotFound},
			{"key insert fails", func(mock sqlmock.Sqlmock, chatID, userID, peerID uuid.UUID) {
				mock.ExpectBegin()
				mock.ExpectQuery(`FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 2, true))
				mock.ExpectQuery(`SELECT "chat_member"\."user_id"`).
					WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(peerID))
				mock.ExpectQuery(`INSERT INTO "chat_epoch_keys"`).WillReturnError(failure)
				mock.ExpectRollback()
			}, http.StatusInternalServerError},
			{"epoch update fails", func(mock sqlmock.Sqlmock, chatID, userID, peerID uuid.UUID) {
				mock.ExpectBegin()
				mock.ExpectQuery(`FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 2, true))
				mock.ExpectQuery(`SELECT "chat_member"\."user_id"`).
					WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(peerID))
				mock.ExpectQuery(`INSERT INTO "chat_epoch_keys"`).
					WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1).AddRow(2))
				mock.ExpectExec(`UPDATE "chats"`).WillReturnError(failure)
				mock.ExpectRollback()
			}, http.StatusInternalServerError},
			{"commit fails", func(mock sqlmock.Sqlmock, chatID, userID, peerID uuid.UUID) {
				mock.ExpectBegin()
				mock.ExpectQuery(`FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 2, true))
				mock.ExpectQuery(`SELECT "chat_member"\."user_id"`).
					WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(peerID))
				mock.ExpectQuery(`INSERT INTO "chat_epoch_keys"`).
					WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1).AddRow(2))
				mock.ExpectExec(`UPDATE "chats"`).WillReturnResult(sqlmock.NewResult(0, 1))
				mock.ExpectCommit().WillReturnError(failure)
			}, http.StatusInternalServerError},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				handler, mock := newSQLMockChatsHandler(t)
				userID, peerID, chatID := uuid.New(), uuid.New(), uuid.New()
				expectMember(mock)
				test.expect(mock, chatID, userID, peerID)
				recorder := callChatHandler(t, handler.rotate, http.MethodPost, "/api/chats/"+chatID.String()+"/rotate",
					chatID.String(), directRotationBody(2, userID, peerID), userID)
				if recorder.Code != test.wantStatus {
					t.Fatalf("rotate = %d %s, want %d", recorder.Code, recorder.Body.String(), test.wantStatus)
				}
			})
		}
	})

	t.Run("rejects malformed requests", func(t *testing.T) {
		handler, _ := newSQLMockChatsHandler(t)
		chatID := uuid.New()
		for path, body := range map[string]string{"not-a-uuid": "{}", chatID.String(): "not json"} {
			recorder := callChatHandler(t, handler.rotate, http.MethodPost, "/api/chats/"+path+"/rotate", path, body, uuid.New())
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("rotate %s = %d %s", path, recorder.Code, recorder.Body.String())
			}
		}
	})

	t.Run("rejects non-members", func(t *testing.T) {
		handler, mock := newSQLMockChatsHandler(t)
		mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members"`).
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
		chatID := uuid.New()
		recorder := callChatHandler(t, handler.rotate, http.MethodPost, "/api/chats/"+chatID.String()+"/rotate",
			chatID.String(), directRotationBody(2, uuid.New(), uuid.New()), uuid.New())
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("rotate = %d %s", recorder.Code, recorder.Body.String())
		}
	})
}

func TestSendMessageRefusesPendingRotation(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID, peerID, chatID := uuid.New(), uuid.New(), uuid.New()
	userA, userB := sortUUIDs(userID, peerID)

	mock.ExpectQuery(`SELECT "chat_member"\."user_id" FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(peerID))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "friendships"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectQuery(`SELECT .* FROM "chats".*FOR UPDATE`).WillReturnRows(directChatRow(chatID, userID, 1, true))
	mock.ExpectRollback()

	body, _ := json.Marshal(encryptedMessageInput{
		ID:              uuid.NewString(),
		Epoch:           1,
		Type:            "text",
		Ciphertext:      encodeMessage(make([]byte, 32)),
		Nonce:           encodeMessage(make([]byte, 24)),
		Signature:       encodeMessage(make([]byte, 64)),
		ClientTimestamp: "2026-12-23T10:00:00Z",
	})
	recorder := callChatHandler(t, handler.sendMessage, http.MethodPost, "/api/chats/"+chatID.String()+"/messages",
		chatID.String(), string(body), userID)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("send = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestGetEpochKeyReportsMissingKeyAsNotFound(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID, chatID := uuid.New(), uuid.New()
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "chat_id", "user_id", "role", "joined_at", "left_at",
	}).AddRow(1, chatID, userID, "member", time.Now().UTC(), nil))
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(directChatRow(chatID, userID, 2, true))
	mock.ExpectQuery(`SELECT .* FROM "chat_epoch_keys"`).WillReturnError(sql.ErrNoRows)

	recorder := callChatHandler(t, handler.getEpochKey, http.MethodGet, "/api/chats/"+chatID.String()+"/key?epoch=1",
		chatID.String(), "", userID)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d %s", recorder.Code, recorder.Body.String())
	}
}
