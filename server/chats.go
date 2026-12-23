package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

const (
	maxMessageCiphertext      = 128 * 1024
	maxWrappedChatKey         = 1024
	maxImagePlaintextBytes    = 5 * 1024 * 1024
	maxEncryptedImageBlobSize = maxImagePlaintextBytes + 4096
)

var blobIDPattern = regexp.MustCompile(`^[a-fA-F0-9-]{36}$`)

type chatsHandler struct {
	db            *bun.DB
	hub           *realtimeHub
	attachmentDir string
}

type createDirectChatRequest struct {
	PeerID      string                 `json:"peer_id"`
	ChatID      string                 `json:"chat_id"`
	WrappedKeys []wrappedEpochKeyInput `json:"wrapped_keys"`
}

type wrappedEpochKeyInput struct {
	UserID     string `json:"user_id"`
	WrappedKey string `json:"wrapped_key"`
}

type encryptedMessageInput struct {
	ID              string `json:"id"`
	Epoch           int    `json:"epoch"`
	Type            string `json:"type"`
	Ciphertext      string `json:"ciphertext"`
	Nonce           string `json:"nonce"`
	Signature       string `json:"signature"`
	ClientTimestamp string `json:"client_timestamp"`
}

type chatListRow struct {
	ID                   uuid.UUID  `bun:"chat_id"`
	PeerID               uuid.UUID  `bun:"peer_id"`
	PeerUsername         string     `bun:"peer_username"`
	PeerPublicKey        string     `bun:"peer_public_key"`
	PeerSigningPublicKey string     `bun:"peer_signing_public_key"`
	CurrentEpoch         int        `bun:"current_epoch"`
	RotationRequired     bool       `bun:"rotation_required"`
	InteractionStatus    string     `bun:"interaction_status"`
	LatestMessageID      *uuid.UUID `bun:"latest_message_id"`
	LatestEpoch          *int       `bun:"latest_epoch"`
	LatestSenderID       *uuid.UUID `bun:"latest_sender_id"`
	LatestType           *string    `bun:"latest_type"`
	LatestCiphertext     *string    `bun:"latest_ciphertext"`
	LatestNonce          *string    `bun:"latest_nonce"`
	LatestSignature      *string    `bun:"latest_signature"`
	LatestClientTime     *time.Time `bun:"latest_client_timestamp"`
	LatestServerSequence *int64     `bun:"latest_server_seq"`
	SortTime             time.Time  `bun:"sort_time"`
}

type chatMessageResponse struct {
	ID              string    `json:"id"`
	Epoch           int       `json:"epoch"`
	SenderID        string    `json:"sender_id"`
	Type            string    `json:"type"`
	Ciphertext      string    `json:"ciphertext"`
	Nonce           string    `json:"nonce"`
	Signature       string    `json:"signature"`
	ClientTimestamp time.Time `json:"client_timestamp"`
	ServerSeq       int64     `json:"server_seq"`
}

func newChatsHandler(db *bun.DB) *chatsHandler {
	return &chatsHandler{
		db:            db,
		attachmentDir: filepath.Join(os.TempDir(), "chat-attachments"),
	}
}

// GET /api/chats
func (h *chatsHandler) list(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	var rows []chatListRow
	err := h.db.NewRaw(`
		WITH viewer AS (SELECT ?::uuid AS id)
		SELECT c.id AS chat_id, other_user.id AS peer_id,
			other_user.username AS peer_username, other_user.public_key AS peer_public_key,
			other_user.signing_public_key AS peer_signing_public_key, c.current_epoch,
			c.rotation_required,
			CASE
				WHEN EXISTS (
					SELECT 1 FROM blocks
					WHERE blocker_id = viewer.id AND blocked_id = other_user.id
				) THEN 'blocked_by_you'
				WHEN EXISTS (
					SELECT 1 FROM blocks
					WHERE blocker_id = other_user.id AND blocked_id = viewer.id
				) THEN 'blocked_you'
				WHEN EXISTS (
					SELECT 1 FROM friendships
					WHERE user_a_id = LEAST(viewer.id, other_user.id)
						AND user_b_id = GREATEST(viewer.id, other_user.id)
						AND status = 'accepted'
				) THEN 'allowed'
				ELSE 'not_friends'
			END AS interaction_status,
			latest.id AS latest_message_id, latest.epoch AS latest_epoch,
			latest.sender_id AS latest_sender_id, latest.type AS latest_type,
			latest.ciphertext AS latest_ciphertext, latest.nonce AS latest_nonce,
			latest.signature AS latest_signature,
			latest.client_timestamp AS latest_client_timestamp,
			latest.server_seq AS latest_server_seq,
			COALESCE(latest.created_at, c.created_at) AS sort_time
		FROM viewer
		JOIN chats AS c ON TRUE
		JOIN chat_members AS mine
			ON mine.chat_id = c.id AND mine.user_id = viewer.id AND mine.left_at IS NULL
		JOIN chat_members AS other
			ON other.chat_id = c.id AND other.user_id <> mine.user_id AND other.left_at IS NULL
		JOIN users AS other_user ON other_user.id = other.user_id
		LEFT JOIN LATERAL (
			SELECT id, epoch, sender_id, type, ciphertext, nonce, signature,
				client_timestamp, server_seq, created_at
			FROM messages
			WHERE chat_id = c.id
			ORDER BY server_seq DESC
			LIMIT 1
		) AS latest ON TRUE
		WHERE c.type = 'direct'
		ORDER BY latest.created_at DESC NULLS LAST, c.created_at DESC
	`, userID).Scan(c.Request.Context(), &rows)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch conversations")
		return
	}

	groups, err := listGroupConversations(c.Request.Context(), h.db, userID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch conversations")
		return
	}

	conversations := make([]sortableConversation, 0, len(rows)+len(groups))
	for _, row := range rows {
		item := gin.H{
			"type":                    "direct",
			"id":                      row.ID.String(),
			"peer_id":                 row.PeerID.String(),
			"peer_username":           row.PeerUsername,
			"peer_public_key":         row.PeerPublicKey,
			"peer_signing_public_key": row.PeerSigningPublicKey,
			"current_epoch":           row.CurrentEpoch,
			"rotation_required":       row.RotationRequired,
			"interaction_status":      row.InteractionStatus,
			"activity_at":             row.SortTime,
		}
		if row.LatestMessageID != nil {
			item["latest_message"] = chatMessageResponse{
				ID:              row.LatestMessageID.String(),
				Epoch:           *row.LatestEpoch,
				SenderID:        row.LatestSenderID.String(),
				Type:            *row.LatestType,
				Ciphertext:      *row.LatestCiphertext,
				Nonce:           *row.LatestNonce,
				Signature:       *row.LatestSignature,
				ClientTimestamp: *row.LatestClientTime,
				ServerSeq:       *row.LatestServerSequence,
			}
		} else {
			item["latest_message"] = nil
		}
		conversations = append(conversations, sortableConversation{item: item, sortTime: row.SortTime})
	}
	conversations = append(conversations, groups...)
	// Most recent activity first; a stable sort keeps the query order for ties.
	slices.SortStableFunc(conversations, func(a, b sortableConversation) int {
		return b.sortTime.Compare(a.sortTime)
	})
	result := make([]gin.H, 0, len(conversations))
	for _, conversation := range conversations {
		result = append(result, conversation.item)
	}
	c.JSON(http.StatusOK, gin.H{"conversations": result})
}

type sortableConversation struct {
	item     gin.H
	sortTime time.Time
}

// POST /api/chats/direct
func (h *chatsHandler) openDirect(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	var input createDirectChatRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	peerID, err := uuid.Parse(input.PeerID)
	if err != nil || peerID == userID {
		respondError(c, http.StatusBadRequest, "invalid friend")
		return
	}

	ctx := c.Request.Context()
	userA, userB := sortUUIDs(userID, peerID)
	pairKey := userA.String() + ":" + userB.String()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not create conversation")
		return
	}
	defer func() { _ = tx.Rollback() }()

	if err := lockUserPair(ctx, tx, userID, peerID); errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusForbidden, "you can only message an accepted friend")
		return
	} else if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify friend")
		return
	}

	var friendship Friendship
	err = tx.NewSelect().Model(&friendship).
		Where("user_a_id = ? AND user_b_id = ? AND status = ?", userA, userB, "accepted").
		For("UPDATE").
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusForbidden, "you can only message an accepted friend")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify friend")
		return
	}
	blockCount, err := tx.NewSelect().Model((*Block)(nil)).
		Where("(blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)",
			userID, peerID, peerID, userID).
		Count(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify friend")
		return
	}
	if blockCount > 0 {
		respondError(c, http.StatusForbidden, "you can only message an accepted friend")
		return
	}

	var existing Chat
	err = tx.NewSelect().Model(&existing).Where("dm_pair_key = ?", pairKey).Scan(ctx)
	if err == nil {
		if err := tx.Commit(); err != nil {
			respondError(c, http.StatusInternalServerError, "could not open conversation")
			return
		}
		c.JSON(http.StatusOK, gin.H{"id": existing.ID.String(), "created": false})
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusInternalServerError, "could not find conversation")
		return
	}

	chatID, err := uuid.Parse(input.ChatID)
	if err != nil || chatID == uuid.Nil {
		respondError(c, http.StatusBadRequest, "invalid chat id")
		return
	}
	wrappedKeys, err := validateWrappedEpochKeys(input.WrappedKeys, userID, peerID)
	if err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}

	now := time.Now().UTC()
	creatorID := userID
	chat := &Chat{
		ID:           chatID,
		Type:         "direct",
		CreatedBy:    &creatorID,
		CurrentEpoch: 1,
		DMPairKey:    pairKey,
		CreatedAt:    now,
	}

	if _, err := tx.NewInsert().Model(chat).Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not create conversation")
		return
	}
	members := []*ChatMember{
		{ChatID: chatID, UserID: userID, Role: "member", JoinedAt: now},
		{ChatID: chatID, UserID: peerID, Role: "member", JoinedAt: now},
	}
	if _, err := tx.NewInsert().Model(&members).Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not create conversation members")
		return
	}
	keys := make([]*ChatEpochKey, 0, 2)
	for id, wrappedKey := range wrappedKeys {
		keys = append(keys, &ChatEpochKey{
			ChatID: chatID, Epoch: 1, UserID: id, WrappedKey: wrappedKey, WrapNonce: "", CreatedAt: now,
		})
	}
	if _, err := tx.NewInsert().Model(&keys).Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not store encrypted conversation keys")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not create conversation")
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": chatID.String(), "created": true})
}

// GET /api/chats/:id/key
func (h *chatsHandler) getEpochKey(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()

	var member ChatMember
	err := h.db.NewSelect().Model(&member).
		Where("chat_id = ? AND user_id = ? AND left_at IS NULL", chatID, userID).
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "conversation not found")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify conversation membership")
		return
	}

	var chat Chat
	if err := h.db.NewSelect().Model(&chat).Where("id = ?", chatID).Scan(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch conversation")
		return
	}
	// Group keys go through /api/groups so that the history cutoff applies.
	if chat.Type != "direct" {
		respondError(c, http.StatusNotFound, "conversation not found")
		return
	}
	epoch := chat.CurrentEpoch
	if rawEpoch := c.Query("epoch"); rawEpoch != "" {
		requestedEpoch, err := strconv.Atoi(rawEpoch)
		if err != nil || requestedEpoch < 1 || requestedEpoch > chat.CurrentEpoch {
			respondError(c, http.StatusBadRequest, "invalid conversation epoch")
			return
		}
		epoch = requestedEpoch
	}
	var key ChatEpochKey
	err = h.db.NewSelect().Model(&key).
		Where("chat_id = ? AND epoch = ? AND user_id = ?", chatID, epoch, userID).
		Scan(ctx)
	// After a password reset the keys sealed to the old identity are gone.
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "conversation key not found")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch conversation key")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"epoch":       key.Epoch,
		"wrapped_key": key.WrappedKey,
		"wrap_nonce":  key.WrapNonce,
	})
}

// GET /api/chats/:id/messages
func (h *chatsHandler) listMessages(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	if !h.requireMember(c, ctx, userID, chatID) {
		return
	}

	results, ok := fetchMessagePage(c, h.db, chatID, 0)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"messages": results})
}

// POST /api/chats/:id/messages
func (h *chatsHandler) sendMessage(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	input, messageID, clientTimestamp, ok := readEncryptedMessage(c)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	var peerID uuid.UUID
	err := h.db.NewSelect().Model((*ChatMember)(nil)).
		Column("user_id").
		Where("chat_id = ? AND user_id <> ? AND left_at IS NULL", chatID, userID).
		Scan(ctx, &peerID)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "conversation not found")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify conversation")
		return
	}
	if !h.requireMember(c, ctx, userID, chatID) {
		return
	}
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not send message")
		return
	}
	defer func() { _ = tx.Rollback() }()

	if err := lockUserPair(ctx, tx, userID, peerID); errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusForbidden, "you can no longer message this friend")
		return
	} else if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify friend")
		return
	}
	userA, userB := sortUUIDs(userID, peerID)
	friendCount, err := tx.NewSelect().Model((*Friendship)(nil)).
		Where("user_a_id = ? AND user_b_id = ? AND status = ?", userA, userB, "accepted").
		Count(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify friend")
		return
	}
	blockCount, err := tx.NewSelect().Model((*Block)(nil)).
		Where("(blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)",
			userID, peerID, peerID, userID).
		Count(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify friend")
		return
	}
	if friendCount == 0 || blockCount > 0 {
		respondError(c, http.StatusForbidden, "you can no longer message this friend")
		return
	}

	var chat Chat
	if err := tx.NewSelect().Model(&chat).Where("id = ?", chatID).For("UPDATE").Scan(ctx); err != nil ||
		chat.Type != "direct" {
		respondError(c, http.StatusNotFound, "conversation not found")
		return
	}
	if chat.RotationRequired {
		respondError(c, http.StatusConflict, "the conversation key must be rotated before sending")
		return
	}
	if input.Epoch != chat.CurrentEpoch {
		respondError(c, http.StatusConflict, "conversation key has changed; reload and try again")
		return
	}
	message, ok := insertEncryptedMessage(c, tx, chatID, userID, input, messageID, clientTimestamp)
	if !ok {
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not send message")
		return
	}
	response := messageResponse(*message)
	// The sender is included so that their other tabs and devices stay in sync.
	h.hub.publish(realtimeMessageEvent{Type: "message", ChatID: chatID.String(), Message: response}, peerID, userID)
	c.JSON(http.StatusCreated, response)
}

type directRotationRequest struct {
	ExpectedEpoch int                    `json:"expected_epoch"`
	WrappedKeys   []wrappedEpochKeyInput `json:"wrapped_keys"`
}

// POST /api/chats/:id/rotate moves a direct conversation to a new epoch after
// a member reset their password. Either member may do it, with a fresh chat
// key sealed to both members' current keys; only the first one succeeds.
func (h *chatsHandler) rotate(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	var input directRotationRequest
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := c.Request.Context()
	if !h.requireMember(c, ctx, userID, chatID) {
		return
	}
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not rotate the conversation key")
		return
	}
	defer func() { _ = tx.Rollback() }()

	var chat Chat
	if err := tx.NewSelect().Model(&chat).Where("id = ?", chatID).For("UPDATE").Scan(ctx); err != nil ||
		chat.Type != "direct" {
		respondError(c, http.StatusNotFound, "conversation not found")
		return
	}
	if !chat.RotationRequired {
		respondError(c, http.StatusConflict, "the conversation key was already rotated")
		return
	}
	if input.ExpectedEpoch != chat.CurrentEpoch {
		respondError(c, http.StatusConflict, "the conversation changed; reload and try again")
		return
	}
	var peerID uuid.UUID
	if err := tx.NewSelect().Model((*ChatMember)(nil)).
		Column("user_id").
		Where("chat_id = ? AND user_id <> ? AND left_at IS NULL", chatID, userID).
		Scan(ctx, &peerID); err != nil {
		respondError(c, http.StatusNotFound, "conversation not found")
		return
	}
	wrappedKeys, err := validateWrappedEpochKeys(input.WrappedKeys, userID, peerID)
	if err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}
	epoch := chat.CurrentEpoch + 1
	if err := insertEpochKeys(ctx, tx, chatID, epoch, wrappedKeys, time.Now().UTC()); err != nil {
		respondError(c, http.StatusInternalServerError, "could not store encrypted conversation keys")
		return
	}
	if _, err := tx.NewUpdate().Model((*Chat)(nil)).
		Set("current_epoch = ?", epoch).
		Set("rotation_required = FALSE").
		Where("id = ? AND current_epoch = ?", chatID, chat.CurrentEpoch).
		Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not rotate the conversation key")
		return
	}
	if err := tx.Commit(); err != nil {
		respondError(c, http.StatusInternalServerError, "could not rotate the conversation key")
		return
	}
	h.hub.publish(realtimeGroupEvent{Type: groupChangedEventTyp, ChatID: chatID.String()}, peerID, userID)
	c.JSON(http.StatusOK, gin.H{"current_epoch": epoch})
}

// fetchMessagePage reads one page of a chat's messages using the limit, before
// and after query parameters. Messages from epochs below minEpoch are left out;
// pass 0 to include every epoch. It writes the error response itself.
func fetchMessagePage(c *gin.Context, db bun.IDB, chatID uuid.UUID, minEpoch int) ([]chatMessageResponse, bool) {
	ctx := c.Request.Context()
	limit := 50
	if rawLimit := c.Query("limit"); rawLimit != "" {
		value, err := strconv.Atoi(rawLimit)
		if err != nil || value < 1 || value > 100 {
			respondError(c, http.StatusBadRequest, "invalid message limit")
			return nil, false
		}
		limit = value
	}
	query := db.NewSelect().Model((*Message)(nil)).
		Where("chat_id = ?", chatID).
		Limit(int64(limit))
	if minEpoch > 1 {
		query = query.Where("epoch >= ?", minEpoch)
	}
	before, after := c.Query("before"), c.Query("after")
	if before != "" && after != "" {
		respondError(c, http.StatusBadRequest, "invalid message cursor")
		return nil, false
	}
	// "after" pages forward from the client's newest message to catch up on what
	// it missed; otherwise the newest messages are selected.
	if after != "" {
		sequence, err := strconv.ParseInt(after, 10, 64)
		if err != nil || sequence < 1 {
			respondError(c, http.StatusBadRequest, "invalid message cursor")
			return nil, false
		}
		query = query.Where("server_seq > ?", sequence).Order("server_seq ASC")
	} else {
		query = query.Order("server_seq DESC")
	}
	if before != "" {
		sequence, err := strconv.ParseInt(before, 10, 64)
		if err != nil || sequence < 1 {
			respondError(c, http.StatusBadRequest, "invalid message cursor")
			return nil, false
		}
		query = query.Where("server_seq < ?", sequence)
	}

	var messages []Message
	if err := query.Scan(ctx, &messages); err != nil {
		respondError(c, http.StatusInternalServerError, "could not fetch messages")
		return nil, false
	}
	if after == "" {
		slices.Reverse(messages)
	}
	results := make([]chatMessageResponse, 0, len(messages))
	for _, message := range messages {
		results = append(results, messageResponse(message))
	}
	return results, true
}

// readEncryptedMessage decodes and validates a message-send request body. It
// writes the error response itself.
func readEncryptedMessage(c *gin.Context) (encryptedMessageInput, uuid.UUID, time.Time, bool) {
	var input encryptedMessageInput
	if err := decodeEncryptedMessageRequest(c, &input); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return input, uuid.Nil, time.Time{}, false
	}
	messageID, err := uuid.Parse(input.ID)
	if err != nil || messageID == uuid.Nil {
		respondError(c, http.StatusBadRequest, "invalid message id")
		return input, uuid.Nil, time.Time{}, false
	}
	clientTimestamp, err := time.Parse(time.RFC3339Nano, input.ClientTimestamp)
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid client timestamp")
		return input, uuid.Nil, time.Time{}, false
	}
	if err := validateEncryptedMessage(input); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return input, uuid.Nil, time.Time{}, false
	}
	return input, messageID, clientTimestamp, true
}

// insertEncryptedMessage stores a message with the next server sequence number.
// The caller must hold the chat row lock. It writes the error response itself.
func insertEncryptedMessage(
	c *gin.Context, tx bun.Tx, chatID, senderID uuid.UUID,
	input encryptedMessageInput, messageID uuid.UUID, clientTimestamp time.Time,
) (*Message, bool) {
	ctx := c.Request.Context()
	var lastSequence int64
	if err := tx.NewSelect().Model((*Message)(nil)).
		ColumnExpr("COALESCE(MAX(server_seq), 0)").
		Where("chat_id = ?", chatID).
		Scan(ctx, &lastSequence); err != nil {
		respondError(c, http.StatusInternalServerError, "could not order message")
		return nil, false
	}
	message := &Message{
		ID:              messageID,
		ChatID:          chatID,
		Epoch:           input.Epoch,
		SenderID:        senderID,
		Type:            input.Type,
		Ciphertext:      input.Ciphertext,
		Nonce:           input.Nonce,
		Signature:       input.Signature,
		ClientTimestamp: clientTimestamp.UTC(),
		ServerSeq:       lastSequence + 1,
		CreatedAt:       time.Now().UTC(),
	}
	if _, err := tx.NewInsert().Model(message).Exec(ctx); err != nil {
		respondError(c, http.StatusInternalServerError, "could not store encrypted message")
		return nil, false
	}
	return message, true
}

func decodeEncryptedMessageRequest(c *gin.Context, input *encryptedMessageInput) error {
	decoder := json.NewDecoder(io.LimitReader(c.Request.Body, 256*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("request body has trailing data")
	}
	return nil
}

func (h *chatsHandler) ensureCanMessage(ctx context.Context, userID, peerID uuid.UUID) error {
	userA, userB := sortUUIDs(userID, peerID)
	friendCount, err := h.db.NewSelect().Model((*Friendship)(nil)).
		Where("user_a_id = ? AND user_b_id = ? AND status = ?", userA, userB, "accepted").
		Count(ctx)
	if err != nil {
		return err
	}
	blockCount, err := h.db.NewSelect().Model((*Block)(nil)).
		Where("(blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)",
			userID, peerID, peerID, userID).
		Count(ctx)
	if err != nil {
		return err
	}
	if friendCount == 0 || blockCount > 0 {
		return errChatInteractionDenied
	}
	return nil
}

var errChatInteractionDenied = errors.New("chat interaction is not allowed")

func validateWrappedEpochKeys(inputs []wrappedEpochKeyInput, userID, peerID uuid.UUID) (map[uuid.UUID]string, error) {
	if len(inputs) != 2 {
		return nil, errors.New("wrapped keys for both conversation members are required")
	}
	result := make(map[uuid.UUID]string, 2)
	for _, input := range inputs {
		id, err := uuid.Parse(input.UserID)
		if err != nil || (id != userID && id != peerID) {
			return nil, errors.New("wrapped key has an invalid member")
		}
		if _, exists := result[id]; exists {
			return nil, errors.New("duplicate wrapped key member")
		}
		key, err := decodeMessage(input.WrappedKey, maxWrappedChatKey)
		if err != nil || len(key) != 80 {
			return nil, errors.New("wrapped chat key is invalid")
		}
		result[id] = input.WrappedKey
	}
	if len(result) != 2 {
		return nil, errors.New("wrapped keys for both conversation members are required")
	}
	return result, nil
}

func validateEncryptedMessage(input encryptedMessageInput) error {
	if input.Epoch < 1 || (input.Type != "text" && input.Type != "image") {
		return errors.New("unsupported message type or epoch")
	}
	ciphertext, err := decodeMessage(input.Ciphertext, maxMessageCiphertext)
	if err != nil || len(ciphertext) < 16 {
		return errors.New("invalid encrypted message")
	}
	nonce, err := decodeMessage(input.Nonce, 64)
	if err != nil || len(nonce) != 24 {
		return errors.New("invalid message nonce")
	}
	signature, err := decodeMessage(input.Signature, 128)
	if err != nil || len(signature) != 64 {
		return errors.New("invalid message signature")
	}
	return nil
}

// requireMember checks that the user is an active member of a direct chat.
// Group chats are served by the group endpoints, which apply the history cutoff.
func (h *chatsHandler) requireMember(c *gin.Context, ctx context.Context, userID, chatID uuid.UUID) bool {
	count, err := h.db.NewSelect().Model((*ChatMember)(nil)).
		Join("JOIN chats AS direct_chat ON direct_chat.id = chat_member.chat_id AND direct_chat.type = 'direct'").
		Where("chat_member.chat_id = ? AND chat_member.user_id = ? AND chat_member.left_at IS NULL", chatID, userID).
		Count(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify conversation membership")
		return false
	}
	if count == 0 {
		respondError(c, http.StatusNotFound, "conversation not found")
		return false
	}
	return true
}

func parseChatID(c *gin.Context) (uuid.UUID, bool) {
	chatID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		respondError(c, http.StatusBadRequest, "invalid conversation id")
		return uuid.Nil, false
	}
	return chatID, true
}

func messageResponse(message Message) chatMessageResponse {
	return chatMessageResponse{
		ID:              message.ID.String(),
		Epoch:           message.Epoch,
		SenderID:        message.SenderID.String(),
		Type:            message.Type,
		Ciphertext:      message.Ciphertext,
		Nonce:           message.Nonce,
		Signature:       message.Signature,
		ClientTimestamp: message.ClientTimestamp,
		ServerSeq:       message.ServerSeq,
	}
}

func (h *chatsHandler) encryptedBlobPath(chatID uuid.UUID, blobID string) (string, bool) {
	if !blobIDPattern.MatchString(blobID) {
		return "", false
	}
	chatDir := filepath.Join(h.attachmentDir, chatID.String())
	fullPath := filepath.Join(chatDir, blobID+".bin")
	cleanChatDir := filepath.Clean(chatDir) + string(os.PathSeparator)
	if !filepath.HasPrefix(filepath.Clean(fullPath), cleanChatDir) {
		return "", false
	}
	return fullPath, true
}

// POST /api/chats/:id/attachments
func (h *chatsHandler) uploadEncryptedImage(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	if !h.requireMember(c, ctx, userID, chatID) {
		return
	}

	var peerID uuid.UUID
	err := h.db.NewSelect().Model((*ChatMember)(nil)).
		Column("user_id").
		Where("chat_id = ? AND user_id <> ? AND left_at IS NULL", chatID, userID).
		Scan(ctx, &peerID)
	if errors.Is(err, sql.ErrNoRows) {
		respondError(c, http.StatusNotFound, "conversation not found")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not verify conversation")
		return
	}
	if err := h.ensureCanMessage(ctx, userID, peerID); err != nil {
		if errors.Is(err, errChatInteractionDenied) {
			respondError(c, http.StatusForbidden, "you can no longer message this friend")
			return
		}
		respondError(c, http.StatusInternalServerError, "could not verify friend")
		return
	}
	if c.Request.ContentLength > maxEncryptedImageBlobSize {
		respondError(c, http.StatusRequestEntityTooLarge, "encrypted image excceds maximum allowed size")
		return
	}
	limitedReader := io.LimitReader(c.Request.Body, maxEncryptedImageBlobSize+1)
	encryptedBlob, err := io.ReadAll(limitedReader)
	if err != nil {
		respondError(c, http.StatusBadRequest, "could not read encrypted image")
		return
	}
	if len(encryptedBlob) == 0 {
		respondError(c, http.StatusBadRequest, "encrypted image is empty")
		return
	}
	if len(encryptedBlob) > maxEncryptedImageBlobSize {
		respondError(c, http.StatusRequestEntityTooLarge, "encrypted image exceeds maximum allowed size")
		return
	}
	blobId := uuid.New().String()
	chatDir := filepath.Join(h.attachmentDir, chatID.String())
	if err := os.MkdirAll(chatDir, 0o700); err != nil {
		respondError(c, http.StatusInternalServerError, "could not prepare attachment storage")
		return
	}
	finalPath, valid := h.encryptedBlobPath(chatID, blobId)
	if !valid {
		respondError(c, http.StatusInternalServerError, "invalid attachment path")
		return
	}
	tmpFile, err := os.CreateTemp(chatDir, ".tmp-*")
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not store encrypted image")
		return
	}
	tmpName := tmpFile.Name()
	cleanupTemp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
	}

	if _, err := tmpFile.Write(encryptedBlob); err != nil {
		cleanupTemp()
		respondError(c, http.StatusInternalServerError, "could not store encrypted image")
		return
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		respondError(c, http.StatusInternalServerError, "could not finalize encrypted image")
		return
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		_ = os.Remove(tmpName)
		respondError(c, http.StatusInternalServerError, "could not store encrypted image")
		return
	}

	blobURL := "/api/chats/" + chatID.String() + "/attachments/" + blobId
	c.JSON(http.StatusCreated, gin.H{
		"blob_url": blobURL,
	})
}

// GET /api/chats/:id/attachments/:blobId
func (h *chatsHandler) downloadEncryptedAttachment(c *gin.Context) {
	userID := c.MustGet("user_id").(uuid.UUID)
	chatID, ok := parseChatID(c)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	if !h.requireMember(c, ctx, userID, chatID) {
		return
	}

	blobPath, valid := h.encryptedBlobPath(chatID, c.Param("blobId"))
	if !valid {
		respondError(c, http.StatusBadRequest, "invalid attachment id")
		return
	}

	file, err := os.Open(blobPath)
	if errors.Is(err, os.ErrNotExist) {
		respondError(c, http.StatusNotFound, "attachment not found")
		return
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not open attachment")
		return
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		respondError(c, http.StatusInternalServerError, "could not inspect attachment")
		return
	}

	c.Header("Content-Type", "application/octet-stream")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cache-Control", "private, no-store")
	http.ServeContent(c.Writer, c.Request, info.Name(), info.ModTime(), file)
}
