package main

import (
	"encoding/json"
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
	if err := validateEncryptedMessage(valid); err != nil {
		t.Fatalf("valid encrypted message rejected: %v", err)
	}

	tests := []struct {
		name   string
		change func(*encryptedMessageInput)
	}{
		{name: "unknown type", change: func(message *encryptedMessageInput) { message.Type = "image" }},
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
	mock.ExpectQuery("SELECT c.id AS chat_id").WillReturnRows(
		sqlmock.NewRows([]string{
			"chat_id", "peer_id", "peer_username", "peer_public_key", "peer_signing_public_key",
			"current_epoch", "latest_message_id", "latest_epoch", "latest_sender_id", "latest_type",
			"latest_ciphertext", "latest_nonce", "latest_signature", "latest_client_timestamp",
			"latest_server_seq",
		}).AddRow(
			chatID, peerID, "friend_name", "peer-public-key", "peer-signing-key", 1,
			messageID, 1, peerID, "text", "encrypted-content", "encrypted-nonce", "signature",
			createdAt, int64(4),
		),
	)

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
			LatestMessage map[string]any `json:"latest_message"`
		} `json:"conversations"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response.Conversations) != 1 {
		t.Fatalf("conversation count = %d, want 1", len(response.Conversations))
	}
	latestMessage := response.Conversations[0].LatestMessage
	if latestMessage["ciphertext"] != "encrypted-content" {
		t.Fatalf("ciphertext = %v", latestMessage["ciphertext"])
	}
	if _, containsPlaintext := latestMessage["text"]; containsPlaintext {
		t.Fatal("conversation response exposed a plaintext message field")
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
