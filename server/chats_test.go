package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
)

func newSQLMockChatsHandler(t *testing.T) (*chatsHandler, sqlmock.Sqlmock) {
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
	return newChatsHandler(db), mock
}

// expectNoGroupConversations answers the group part of GET /api/chats with no
// groups.
func expectNoGroupConversations(mock sqlmock.Sqlmock) {
	mock.ExpectQuery(`SELECT c.id AS chat_id, c.current_epoch, c.rotation_required`).
		WillReturnRows(sqlmock.NewRows([]string{"chat_id"}))
}

func callChatHandler(
	t *testing.T,
	handler gin.HandlerFunc,
	method, path, chatID, body string,
	userID uuid.UUID,
) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(method, path, strings.NewReader(body))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Params = gin.Params{{Key: "id", Value: chatID}}
	context.Set("user_id", userID)
	handler(context)
	return recorder
}

func TestValidateWrappedEpochKeys(t *testing.T) {
	userID := uuid.New()
	peerID := uuid.New()
	validKey := encodeMessage(make([]byte, 80))
	tests := []struct {
		name  string
		keys  []wrappedEpochKeyInput
		valid bool
	}{
		{
			name: "both members",
			keys: []wrappedEpochKeyInput{
				{UserID: userID.String(), WrappedKey: validKey},
				{UserID: peerID.String(), WrappedKey: validKey},
			},
			valid: true,
		},
		{
			name: "missing member",
			keys: []wrappedEpochKeyInput{
				{UserID: userID.String(), WrappedKey: validKey},
			},
		},
		{
			name: "duplicate member",
			keys: []wrappedEpochKeyInput{
				{UserID: userID.String(), WrappedKey: validKey},
				{UserID: userID.String(), WrappedKey: validKey},
			},
		},
		{
			name: "wrong key length",
			keys: []wrappedEpochKeyInput{
				{UserID: userID.String(), WrappedKey: encodeMessage([]byte("not sealed"))},
				{UserID: peerID.String(), WrappedKey: validKey},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := validateWrappedEpochKeys(test.keys, userID, peerID)
			if (err == nil) != test.valid {
				t.Fatalf("validation error = %v, valid = %v", err, test.valid)
			}
		})
	}
}

func TestValidateEncryptedMessage(t *testing.T) {
	valid := encryptedMessageInput{
		ID:              uuid.NewString(),
		Epoch:           1,
		Type:            "text",
		Ciphertext:      encodeMessage(make([]byte, 16)),
		Nonce:           encodeMessage(make([]byte, 24)),
		Signature:       encodeMessage(make([]byte, 64)),
		ClientTimestamp: "2026-11-28T15:31:13.123Z",
	}
	for _, messageType := range []string{"text", "image"} {
		message := valid
		message.Type = messageType
		if err := validateEncryptedMessage(message); err != nil {
			t.Errorf("valid %q message rejected: %v", messageType, err)
		}
	}

	tests := []struct {
		name   string
		change func(*encryptedMessageInput)
	}{
		{name: "unknown type", change: func(message *encryptedMessageInput) { message.Type = "video" }},
		{name: "missing ciphertext", change: func(message *encryptedMessageInput) { message.Ciphertext = "" }},
		{name: "invalid nonce size", change: func(message *encryptedMessageInput) { message.Nonce = encodeMessage([]byte{1}) }},
		{name: "invalid signature size", change: func(message *encryptedMessageInput) { message.Signature = encodeMessage([]byte{1}) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			message := valid
			test.change(&message)
			if err := validateEncryptedMessage(message); err == nil {
				t.Fatal("invalid encrypted message was accepted")
			}
		})
	}
}

func TestEncryptedMessageRequestRejectsPlaintextFields(t *testing.T) {
	gin.SetMode(gin.TestMode)
	body := `{
		"id":"` + uuid.NewString() + `",
		"epoch":1,
		"type":"text",
		"ciphertext":"` + encodeMessage(make([]byte, 16)) + `",
		"nonce":"` + encodeMessage(make([]byte, 24)) + `",
		"signature":"` + encodeMessage(make([]byte, 64)) + `",
		"client_timestamp":"2026-11-28T15:31:13.123Z",
		"text":"plaintext must not be sent"
	}`
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/api/chats/id/messages", strings.NewReader(body))
	context.Request.Header.Set("Content-Type", "application/json")
	var request encryptedMessageInput

	if err := decodeEncryptedMessageRequest(context, &request); err == nil {
		t.Fatal("request containing a plaintext field was accepted")
	}
}

func TestListConversationsReturnsCiphertextOnlyPreview(t *testing.T) {
	gin.SetMode(gin.TestMode)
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

	userID := uuid.New()
	peerID := uuid.New()
	chatID := uuid.New()
	messageID := uuid.New()
	createdAt := time.Date(2026, 11, 28, 15, 31, 13, 0, time.UTC)
	mock.ExpectQuery("WITH viewer AS .*SELECT c.id AS chat_id").WillReturnRows(
		sqlmock.NewRows([]string{
			"chat_id", "peer_id", "peer_username", "peer_public_key", "peer_signing_public_key",
			"current_epoch", "interaction_status", "latest_message_id", "latest_epoch", "latest_sender_id", "latest_type",
			"latest_ciphertext", "latest_nonce", "latest_signature", "latest_client_timestamp",
			"latest_server_seq",
		}).AddRow(
			chatID, peerID, "friend_name", "peer-public-key", "peer-signing-key", 1, "allowed",
			messageID, 1, peerID, "text", "encrypted-content", "encrypted-nonce", "signature",
			createdAt, int64(4),
		),
	)
	expectNoGroupConversations(mock)

	handler := newChatsHandler(db)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodGet, "/api/chats", nil)
	context.Set("user_id", userID)
	handler.list(context)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Conversations []struct {
			InteractionStatus string         `json:"interaction_status"`
			LatestMessage     map[string]any `json:"latest_message"`
		} `json:"conversations"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response.Conversations) != 1 {
		t.Fatalf("conversation count = %d, want 1", len(response.Conversations))
	}
	if response.Conversations[0].InteractionStatus != "allowed" {
		t.Fatalf("interaction status = %q, want allowed", response.Conversations[0].InteractionStatus)
	}
	latestMessage := response.Conversations[0].LatestMessage
	if latestMessage["ciphertext"] != "encrypted-content" {
		t.Fatalf("ciphertext = %v", latestMessage["ciphertext"])
	}
	if _, containsPlaintext := latestMessage["text"]; containsPlaintext {
		t.Fatal("conversation response exposed a plaintext message field")
	}
}

func TestListConversationsReturnsInteractionStatusWithoutLatestMessage(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID := uuid.New()
	statuses := []string{"blocked_by_you", "blocked_you", "not_friends"}
	rows := sqlmock.NewRows([]string{
		"chat_id", "peer_id", "peer_username", "peer_public_key", "peer_signing_public_key",
		"current_epoch", "interaction_status", "latest_message_id", "latest_epoch",
		"latest_sender_id", "latest_type", "latest_ciphertext", "latest_nonce",
		"latest_signature", "latest_client_timestamp", "latest_server_seq",
	})
	for _, status := range statuses {
		rows.AddRow(
			uuid.New(), uuid.New(), "other_user", "public-key", "signing-key", 1, status,
			nil, nil, nil, nil, nil, nil, nil, nil, nil,
		)
	}
	mock.ExpectQuery(`WITH viewer AS .*SELECT c.id AS chat_id`).WillReturnRows(rows)
	expectNoGroupConversations(mock)

	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodGet, "/api/chats", nil)
	context.Set("user_id", userID)
	handler.list(context)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusOK, recorder.Body.String())
	}

	var response struct {
		Conversations []struct {
			InteractionStatus string `json:"interaction_status"`
			LatestMessage     any    `json:"latest_message"`
		} `json:"conversations"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode conversations: %v", err)
	}
	if len(response.Conversations) != len(statuses) {
		t.Fatalf("conversation count = %d, want %d", len(response.Conversations), len(statuses))
	}
	for i, status := range statuses {
		if response.Conversations[i].InteractionStatus != status ||
			response.Conversations[i].LatestMessage != nil {
			t.Errorf("conversation %d = %+v, want status %q with no latest message",
				i, response.Conversations[i], status)
		}
	}
}

func TestOpenDirectReturnsExistingConversationIdempotently(t *testing.T) {
	gin.SetMode(gin.TestMode)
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

	userID := uuid.New()
	peerID := uuid.New()
	userA, userB := sortUUIDs(userID, peerID)
	chatID := uuid.New()
	createdAt := time.Date(2026, 11, 28, 15, 31, 13, 0, time.UTC)
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT .* FROM "friendships".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "user_a_id", "user_b_id", "status", "initiated_by", "created_at", "responded_at",
		}).AddRow(1, userA, userB, "accepted", userID, createdAt, createdAt))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectQuery(`SELECT .* FROM "chats"`).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "type", "created_by", "current_epoch", "dm_pair_key", "encrypted_name", "created_at",
		}).AddRow(chatID, "direct", userID, 1, userA.String()+":"+userB.String(), nil, createdAt))
	mock.ExpectCommit()

	body, err := json.Marshal(createDirectChatRequest{PeerID: peerID.String()})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/api/chats/direct", strings.NewReader(string(body)))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Set("user_id", userID)
	newChatsHandler(db).openDirect(context)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response["id"] != chatID.String() || response["created"] != false {
		t.Fatalf("response = %v, want existing conversation %s", response, chatID)
	}
}

func TestOpenDirectRejectsBlockedFriend(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID := uuid.New()
	peerID := uuid.New()
	userA, userB := sortUUIDs(userID, peerID)
	createdAt := time.Date(2026, 11, 28, 15, 31, 13, 0, time.UTC)

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT .* FROM "friendships".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "user_a_id", "user_b_id", "status", "initiated_by", "created_at", "responded_at",
		}).AddRow(1, userA, userB, "accepted", userID, createdAt, createdAt))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectRollback()

	body, err := json.Marshal(createDirectChatRequest{PeerID: peerID.String()})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/api/chats/direct", strings.NewReader(string(body)))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Set("user_id", userID)
	handler.openDirect(context)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusForbidden, recorder.Body.String())
	}
}

func TestOpenDirectRejectsRemovedFriendship(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID := uuid.New()
	peerID := uuid.New()
	userA, userB := sortUUIDs(userID, peerID)
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT .* FROM "friendships".*FOR UPDATE`).WillReturnError(sql.ErrNoRows)
	mock.ExpectRollback()

	body, err := json.Marshal(createDirectChatRequest{PeerID: peerID.String()})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/api/chats/direct", strings.NewReader(string(body)))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Set("user_id", userID)
	handler.openDirect(context)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusForbidden, recorder.Body.String())
	}
}

func TestGetEpochKeyReturnsMemberKey(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID := uuid.New()
	chatID := uuid.New()
	createdAt := time.Date(2026, 11, 28, 15, 31, 13, 0, time.UTC)

	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "chat_id", "user_id", "role", "joined_at", "left_at",
	}).AddRow(1, chatID, userID, "member", createdAt, nil))
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "type", "created_by", "current_epoch", "dm_pair_key", "encrypted_name", "created_at",
	}).AddRow(chatID, "direct", userID, 2, "pair", nil, createdAt))
	mock.ExpectQuery(`SELECT .* FROM "chat_epoch_keys"`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "chat_id", "epoch", "user_id", "wrapped_key", "wrap_nonce", "created_at",
	}).AddRow(1, chatID, 1, userID, "wrapped-key", "nonce", createdAt))

	recorder := callChatHandler(
		t, handler.getEpochKey, http.MethodGet, "/api/chats/"+chatID.String()+"/key?epoch=1",
		chatID.String(), "", userID,
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response["epoch"] != float64(1) || response["wrapped_key"] != "wrapped-key" {
		t.Fatalf("response = %v", response)
	}
}

func TestGetEpochKeyRejectsNonMembers(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnError(sql.ErrNoRows)

	recorder := callChatHandler(
		t, handler.getEpochKey, http.MethodGet, "/api/chats/"+uuid.NewString()+"/key",
		uuid.NewString(), "", uuid.New(),
	)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotFound)
	}
}

func TestListMessagesReturnsMessagesInAscendingOrder(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID := uuid.New()
	chatID := uuid.New()
	firstID := uuid.New()
	secondID := uuid.New()
	senderID := uuid.New()
	createdAt := time.Date(2026, 11, 28, 15, 31, 13, 0, time.UTC)
	timestamp := createdAt.Add(-time.Minute)

	mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery(`SELECT .* FROM "messages"`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "chat_id", "epoch", "sender_id", "type", "ciphertext", "nonce", "signature",
		"client_timestamp", "server_seq", "created_at",
	}).AddRow(
		secondID, chatID, 1, senderID, "text", "ciphertext-2", "nonce", "signature", timestamp, 2, createdAt,
	).AddRow(
		firstID, chatID, 1, senderID, "text", "ciphertext-1", "nonce", "signature", timestamp, 1, createdAt,
	))

	recorder := callChatHandler(
		t, handler.listMessages, http.MethodGet, "/api/chats/"+chatID.String()+"/messages?limit=20&before=3",
		chatID.String(), "", userID,
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Messages []chatMessageResponse `json:"messages"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response.Messages) != 2 || response.Messages[0].ID != firstID.String() ||
		response.Messages[1].ID != secondID.String() {
		t.Fatalf("messages are not in ascending order: %+v", response.Messages)
	}
}

func TestListMessagesAfterCursorPagesForward(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID := uuid.New()
	chatID := uuid.New()
	createdAt := time.Date(2026, 11, 28, 15, 31, 13, 0, time.UTC)
	rows := sqlmock.NewRows([]string{
		"id", "chat_id", "epoch", "sender_id", "type", "ciphertext", "nonce", "signature",
		"client_timestamp", "server_seq", "created_at",
	})
	for sequence := 8; sequence <= 9; sequence++ {
		rows.AddRow(uuid.New(), chatID, 1, userID, "text", "ciphertext", "nonce", "signature",
			createdAt, sequence, createdAt)
	}
	mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery(`SELECT .* FROM "messages".*server_seq > 7.*ORDER BY "server_seq" ASC`).
		WillReturnRows(rows)

	recorder := callChatHandler(
		t, handler.listMessages, http.MethodGet, "/api/chats/"+chatID.String()+"/messages?after=7",
		chatID.String(), "", userID,
	)
	var response struct {
		Messages []chatMessageResponse `json:"messages"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if recorder.Code != http.StatusOK || len(response.Messages) != 2 ||
		response.Messages[0].ServerSeq != 8 || response.Messages[1].ServerSeq != 9 {
		t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestListMessagesRejectsInvalidLimitAndCursor(t *testing.T) {
	tests := []struct {
		name        string
		query       string
		wantMessage string
	}{
		{name: "limit", query: "?limit=101", wantMessage: "invalid message limit"},
		{name: "cursor", query: "?before=0", wantMessage: "invalid message cursor"},
		{name: "after cursor", query: "?after=0", wantMessage: "invalid message cursor"},
		{name: "both cursors", query: "?before=5&after=1", wantMessage: "invalid message cursor"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, mock := newSQLMockChatsHandler(t)
			userID := uuid.New()
			chatID := uuid.New()
			mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members"`).
				WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))

			recorder := callChatHandler(
				t, handler.listMessages, http.MethodGet,
				"/api/chats/"+chatID.String()+"/messages"+test.query,
				chatID.String(), "", userID,
			)
			if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), test.wantMessage) {
				t.Fatalf("response = %d %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestSendMessageStoresCiphertextAndAssignsSequence(t *testing.T) {
	for _, messageType := range []string{"text", "image"} {
		t.Run(messageType, func(t *testing.T) {
			handler, mock := newSQLMockChatsHandler(t)
			userID := uuid.New()
			peerID := uuid.New()
			chatID := uuid.New()
			messageID := uuid.New()
			createdAt := time.Date(2026, 11, 28, 15, 31, 13, 0, time.UTC)
			userA, userB := sortUUIDs(userID, peerID)
			timestamp := "2026-11-28T15:30:00.123Z"
			ciphertext := encodeMessage(bytes.Repeat([]byte{0x42}, 32))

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
			mock.ExpectQuery(`SELECT .* FROM "chats".*FOR UPDATE`).
				WillReturnRows(sqlmock.NewRows([]string{
					"id", "type", "created_by", "current_epoch", "dm_pair_key", "encrypted_name", "created_at",
				}).AddRow(chatID, "direct", userID, 1, userA.String()+":"+userB.String(), nil, createdAt))
			mock.ExpectQuery(`SELECT COALESCE\(MAX\(server_seq\), 0\) FROM "messages"`).
				WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(int64(4)))
			mock.ExpectExec(`INSERT INTO "messages"`).WillReturnResult(sqlmock.NewResult(1, 1))
			mock.ExpectCommit()

			body, err := json.Marshal(encryptedMessageInput{
				ID:              messageID.String(),
				Epoch:           1,
				Type:            messageType,
				Ciphertext:      ciphertext,
				Nonce:           encodeMessage(make([]byte, 24)),
				Signature:       encodeMessage(make([]byte, 64)),
				ClientTimestamp: timestamp,
			})
			if err != nil {
				t.Fatalf("encode request: %v", err)
			}
			handler.hub = newRealtimeHub()
			recipient := newRealtimeClient(peerID, "peer-session")
			sender := newRealtimeClient(userID, "own-session")
			handler.hub.add(recipient)
			handler.hub.add(sender)

			recorder := callChatHandler(
				t, handler.sendMessage, http.MethodPost, "/api/chats/"+chatID.String()+"/messages",
				chatID.String(), string(body), userID,
			)
			if recorder.Code != http.StatusCreated {
				t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
			}
			var response chatMessageResponse
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if response.ID != messageID.String() || response.SenderID != userID.String() ||
				response.ServerSeq != 5 || response.Type != messageType || response.Ciphertext != ciphertext {
				t.Fatalf("response = %+v", response)
			}
			for _, client := range []*realtimeClient{recipient, sender} {
				if len(client.events) != 1 {
					t.Fatalf("queued events = %d, want 1", len(client.events))
				}
				var event realtimeMessageEvent
				if err := json.Unmarshal(<-client.events, &event); err != nil {
					t.Fatalf("decode event: %v", err)
				}
				if event.Type != "message" || event.ChatID != chatID.String() ||
					event.Message.ID != messageID.String() || event.Message.Type != messageType ||
					event.Message.Ciphertext != ciphertext {
					t.Fatalf("event = %+v", event)
				}
			}
		})
	}
}

func TestSendMessageRejectsBlockedFriend(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID := uuid.New()
	peerID := uuid.New()
	chatID := uuid.New()
	messageID := uuid.New()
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
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectRollback()

	body, err := json.Marshal(encryptedMessageInput{
		ID:              messageID.String(),
		Epoch:           1,
		Type:            "text",
		Ciphertext:      encodeMessage(make([]byte, 16)),
		Nonce:           encodeMessage(make([]byte, 24)),
		Signature:       encodeMessage(make([]byte, 64)),
		ClientTimestamp: "2026-11-28T15:30:00.123Z",
	})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}

	recorder := callChatHandler(
		t, handler.sendMessage, http.MethodPost, "/api/chats/"+chatID.String()+"/messages",
		chatID.String(), string(body), userID,
	)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusForbidden, recorder.Body.String())
	}
}

func TestSendMessageRejectsRemovedFriendship(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID := uuid.New()
	peerID := uuid.New()
	chatID := uuid.New()
	messageID := uuid.New()
	userA, userB := sortUUIDs(userID, peerID)

	mock.ExpectQuery(`SELECT "chat_member"\."user_id" FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(peerID))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "users".*FOR UPDATE`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(userA).AddRow(userB))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "friendships"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectRollback()

	body, err := json.Marshal(encryptedMessageInput{
		ID:              messageID.String(),
		Epoch:           1,
		Type:            "text",
		Ciphertext:      encodeMessage(make([]byte, 16)),
		Nonce:           encodeMessage(make([]byte, 24)),
		Signature:       encodeMessage(make([]byte, 64)),
		ClientTimestamp: "2026-11-28T15:30:00.123Z",
	})
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}

	recorder := callChatHandler(
		t, handler.sendMessage, http.MethodPost, "/api/chats/"+chatID.String()+"/messages",
		chatID.String(), string(body), userID,
	)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d (%s)", recorder.Code, http.StatusForbidden, recorder.Body.String())
	}
}

func newAttachmentTestRouter(handler *chatsHandler) *gin.Engine {
	router := gin.New()
	protected := router.Group("/api")
	protected.Use(func(c *gin.Context) {
		userID, err := uuid.Parse(c.GetHeader("X-Test-User"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("user_id", userID)
		c.Next()
	})
	protected.POST("/chats/:id/attachments", handler.uploadEncryptedImage)
	protected.GET("/chats/:id/attachments/:blobId", handler.downloadEncryptedAttachment)
	return router
}

func serveAttachmentTestRequest(router *gin.Engine, req *http.Request, userID uuid.UUID) *httptest.ResponseRecorder {
	req.Header.Set("X-Test-User", userID.String())
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	return recorder
}

func expectAttachmentMembership(mock sqlmock.Sqlmock, count int) {
	mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(count))
}

func expectAttachmentUploadAccess(mock sqlmock.Sqlmock, peerID uuid.UUID, blockCount int) {
	expectAttachmentMembership(mock, 1)
	mock.ExpectQuery(`SELECT "chat_member"\."user_id" FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(peerID))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "friendships"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "blocks"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(blockCount))
}

func TestEncryptedBlobPath(t *testing.T) {
	handler := &chatsHandler{attachmentDir: t.TempDir()}
	chatID := uuid.New()
	blobID := uuid.NewString()

	path, valid := handler.encryptedBlobPath(chatID, blobID)
	want := filepath.Join(handler.attachmentDir, chatID.String(), blobID+".bin")
	if !valid || path != want {
		t.Fatalf("encryptedBlobPath() = %q, %t; want %q, true", path, valid, want)
	}

	tests := []struct {
		name   string
		blobID string
	}{
		{name: "empty"},
		{name: "too short", blobID: blobID[:35]},
		{name: "too long", blobID: blobID + "a"},
		{name: "non-hex character", blobID: "z" + blobID[1:]},
		{name: "forward slash", blobID: "../" + blobID[3:]},
		{name: "backslash", blobID: `..\` + blobID[3:]},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path, valid := handler.encryptedBlobPath(chatID, test.blobID)
			if valid || path != "" {
				t.Fatalf("encryptedBlobPath(%q) = %q, %t; want empty path, false", test.blobID, path, valid)
			}
		})
	}
}

func TestEncryptedAttachmentRoundTrip(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	handler.attachmentDir = t.TempDir()
	router := newAttachmentTestRouter(handler)
	chatID, senderID, receiverID := uuid.New(), uuid.New(), uuid.New()
	uploadPath := "/api/chats/" + chatID.String() + "/attachments"
	payload := []byte{0x00, 0xff, 0x80, 0x10, 0x42}

	expectAttachmentUploadAccess(mock, receiverID, 0)
	req := httptest.NewRequest(http.MethodPost, uploadPath, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	uploaded := serveAttachmentTestRequest(router, req, senderID)
	if uploaded.Code != http.StatusCreated {
		t.Fatalf("upload status = %d, body = %s", uploaded.Code, uploaded.Body)
	}

	var response struct {
		BlobURL string `json:"blob_url"`
	}
	if err := json.Unmarshal(uploaded.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode upload response: %v", err)
	}
	blobID, ok := strings.CutPrefix(response.BlobURL, uploadPath+"/")
	if _, err := uuid.Parse(blobID); !ok || err != nil {
		t.Fatalf("unexpected blob URL %q", response.BlobURL)
	}

	storedPath := filepath.Join(handler.attachmentDir, chatID.String(), blobID+".bin")
	stored, err := os.ReadFile(storedPath)
	if err != nil {
		t.Fatalf("read stored attachment: %v", err)
	}
	if !bytes.Equal(stored, payload) {
		t.Fatal("stored attachment differs from uploaded bytes")
	}

	expectAttachmentMembership(mock, 1)
	req = httptest.NewRequest(http.MethodGet, response.BlobURL, nil)
	received := serveAttachmentTestRequest(router, req, receiverID)
	if received.Code != http.StatusOK {
		t.Fatalf("receiver status = %d, body = %s", received.Code, received.Body)
	}
	if !bytes.Equal(received.Body.Bytes(), payload) {
		t.Fatal("downloaded attachment differs from uploaded bytes")
	}

	wantHeaders := map[string]string{
		"Content-Type":           "application/octet-stream",
		"Cache-Control":          "private, no-store",
		"X-Content-Type-Options": "nosniff",
	}
	for key, want := range wantHeaders {
		if got := received.Header().Get(key); got != want {
			t.Errorf("download header %s = %q, want %q", key, got, want)
		}
	}

	expectAttachmentMembership(mock, 0)
	req = httptest.NewRequest(http.MethodGet, response.BlobURL, nil)
	denied := serveAttachmentTestRequest(router, req, uuid.New())
	if denied.Code != http.StatusNotFound || !strings.Contains(denied.Body.String(), "conversation not found") {
		t.Fatalf("nonmember download status = %d, body = %s", denied.Code, denied.Body)
	}
}

func TestUploadEncryptedImageRejectsInvalidRequests(t *testing.T) {
	tests := []struct {
		name          string
		bodySize      int
		unknownLength bool
		nonmember     bool
		blockCount    int
		wantStatus    int
	}{
		{name: "nonmember", bodySize: 1, nonmember: true, wantStatus: http.StatusNotFound},
		{name: "blocked", bodySize: 1, blockCount: 1, wantStatus: http.StatusForbidden},
		{name: "empty body", wantStatus: http.StatusBadRequest},
		{
			name:       "declared body too large",
			bodySize:   maxEncryptedImageBlobSize + 1,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:          "body too large without content length",
			bodySize:      maxEncryptedImageBlobSize + 1,
			unknownLength: true,
			wantStatus:    http.StatusRequestEntityTooLarge,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, mock := newSQLMockChatsHandler(t)
			handler.attachmentDir = t.TempDir()
			router := newAttachmentTestRouter(handler)
			chatID, senderID, peerID := uuid.New(), uuid.New(), uuid.New()
			if test.nonmember {
				expectAttachmentMembership(mock, 0)
			} else {
				expectAttachmentUploadAccess(mock, peerID, test.blockCount)
			}

			path := "/api/chats/" + chatID.String() + "/attachments"
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(make([]byte, test.bodySize)))
			req.Header.Set("Content-Type", "application/octet-stream")
			if test.unknownLength {
				req.ContentLength = -1
			}

			recorder := serveAttachmentTestRequest(router, req, senderID)
			if recorder.Code != test.wantStatus {
				t.Fatalf("upload status = %d, want %d; body = %s", recorder.Code, test.wantStatus, recorder.Body)
			}
			entries, err := os.ReadDir(handler.attachmentDir)
			if err != nil {
				t.Fatalf("read attachment directory: %v", err)
			}
			if len(entries) != 0 {
				t.Fatalf("rejected upload created entries: %v", entries)
			}
		})
	}
}

func TestDownloadEncryptedAttachmentRejectsInvalidRequests(t *testing.T) {
	tests := []struct {
		name        string
		blobID      string
		wantStatus  int
		wantMessage string
	}{
		{
			name:        "malformed blob id",
			blobID:      "invalid",
			wantStatus:  http.StatusBadRequest,
			wantMessage: "invalid attachment id",
		},
		{
			name:        "missing file",
			blobID:      uuid.NewString(),
			wantStatus:  http.StatusNotFound,
			wantMessage: "attachment not found",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, mock := newSQLMockChatsHandler(t)
			handler.attachmentDir = t.TempDir()
			router := newAttachmentTestRouter(handler)
			chatID, userID := uuid.New(), uuid.New()
			expectAttachmentMembership(mock, 1)

			path := "/api/chats/" + chatID.String() + "/attachments/" + test.blobID
			req := httptest.NewRequest(http.MethodGet, path, nil)
			recorder := serveAttachmentTestRequest(router, req, userID)
			if recorder.Code != test.wantStatus || !strings.Contains(recorder.Body.String(), test.wantMessage) {
				t.Fatalf("download status = %d, want %d; body = %s", recorder.Code, test.wantStatus, recorder.Body)
			}
		})
	}
}
