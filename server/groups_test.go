package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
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

func newSQLMockGroupsHandler(t *testing.T) (*groupsHandler, sqlmock.Sqlmock) {
	t.Helper()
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
	return newGroupsHandler(db, newRealtimeHub()), mock
}

// callGroupHandler runs a group handler with the given path parameters.
func callGroupHandler(
	t *testing.T, handler gin.HandlerFunc, method, path, body string, userID uuid.UUID, params ...gin.Param,
) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(method, path, strings.NewReader(body))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Params = params
	context.Set("user_id", userID)
	handler(context)
	// Gin writes a status without a body once the handlers return.
	context.Writer.WriteHeaderNow()
	return recorder
}

var groupChatColumns = []string{
	"id", "type", "created_by", "current_epoch", "dm_pair_key", "encrypted_name", "created_at",
	"encrypted_info", "info_nonce", "info_signature", "info_epoch", "info_updated_by", "rotation_required",
}

func groupChatRow(chatID, creatorID uuid.UUID, epoch int, rotationRequired bool) *sqlmock.Rows {
	createdAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return sqlmock.NewRows(groupChatColumns).AddRow(
		chatID, "group", creatorID, epoch, nil, nil, createdAt,
		"info-ciphertext", "info-nonce", "info-signature", epoch, creatorID, rotationRequired,
	)
}

var groupMemberColumns = []string{"id", "chat_id", "user_id", "role", "joined_at", "left_at", "joined_epoch"}

func groupMemberRow(chatID, userID uuid.UUID, role string, joinedEpoch int) *sqlmock.Rows {
	return sqlmock.NewRows(groupMemberColumns).AddRow(
		1, chatID, userID, role, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), nil, joinedEpoch,
	)
}

func validGroupInfo() groupInfoInput {
	return groupInfoInput{
		Ciphertext: encodeMessage(make([]byte, 40)),
		Nonce:      encodeMessage(make([]byte, 24)),
		Signature:  encodeMessage(make([]byte, 64)),
	}
}

func wrappedKeysFor(ids ...uuid.UUID) []wrappedEpochKeyInput {
	keys := make([]wrappedEpochKeyInput, 0, len(ids))
	for _, id := range ids {
		keys = append(keys, wrappedEpochKeyInput{UserID: id.String(), WrappedKey: encodeMessage(make([]byte, 80))})
	}
	return keys
}

func drainGroupEvents(t *testing.T, client *realtimeClient) []string {
	t.Helper()
	var types []string
	for len(client.events) > 0 {
		var event map[string]any
		if err := json.Unmarshal(<-client.events, &event); err != nil {
			t.Fatalf("decode event: %v", err)
		}
		types = append(types, event["type"].(string))
	}
	return types
}

func TestParseGroupInvitees(t *testing.T) {
	actor := uuid.New()
	friend := uuid.New()
	if ids, err := parseGroupInvitees([]string{friend.String()}, actor); err != nil || len(ids) != 1 {
		t.Fatalf("valid invitees rejected: %v", err)
	}
	invalid := map[string][]string{
		"empty":     {},
		"self":      {actor.String()},
		"duplicate": {friend.String(), friend.String()},
		"not uuid":  {"friend"},
		"nil uuid":  {uuid.Nil.String()},
	}
	for name, raw := range invalid {
		if _, err := parseGroupInvitees(raw, actor); err == nil {
			t.Errorf("%s: invitees accepted", name)
		}
	}
	tooMany := make([]string, maxGroupMembers)
	for i := range tooMany {
		tooMany[i] = uuid.NewString()
	}
	if _, err := parseGroupInvitees(tooMany, actor); err == nil {
		t.Error("more than 249 invitees accepted")
	}
}

func TestValidateGroupWrappedKeys(t *testing.T) {
	a, b, c := uuid.New(), uuid.New(), uuid.New()
	if keys, err := validateGroupWrappedKeys(wrappedKeysFor(a, b, c), []uuid.UUID{a, b, c}); err != nil || len(keys) != 3 {
		t.Fatalf("valid keys rejected: %v", err)
	}
	cases := map[string][]wrappedEpochKeyInput{
		"missing member": wrappedKeysFor(a, b),
		"extra member":   wrappedKeysFor(a, b, c, uuid.New()),
		"wrong member":   wrappedKeysFor(a, b, uuid.New()),
		"duplicate":      wrappedKeysFor(a, b, b),
		"short key": {
			{UserID: a.String(), WrappedKey: encodeMessage(make([]byte, 80))},
			{UserID: b.String(), WrappedKey: encodeMessage(make([]byte, 80))},
			{UserID: c.String(), WrappedKey: encodeMessage(make([]byte, 32))},
		},
	}
	for name, keys := range cases {
		if _, err := validateGroupWrappedKeys(keys, []uuid.UUID{a, b, c}); err == nil {
			t.Errorf("%s: keys accepted", name)
		}
	}
}

func TestValidateGroupInfo(t *testing.T) {
	if err := validateGroupInfo(validGroupInfo()); err != nil {
		t.Fatalf("valid info rejected: %v", err)
	}
	cases := map[string]groupInfoInput{
		"short ciphertext": {Ciphertext: encodeMessage(make([]byte, 8)), Nonce: validGroupInfo().Nonce, Signature: validGroupInfo().Signature},
		"huge ciphertext":  {Ciphertext: encodeMessage(make([]byte, maxGroupInfoCipher+1)), Nonce: validGroupInfo().Nonce, Signature: validGroupInfo().Signature},
		"bad nonce":        {Ciphertext: validGroupInfo().Ciphertext, Nonce: encodeMessage(make([]byte, 12)), Signature: validGroupInfo().Signature},
		"bad signature":    {Ciphertext: validGroupInfo().Ciphertext, Nonce: validGroupInfo().Nonce, Signature: encodeMessage(make([]byte, 32))},
		"plaintext":        {Ciphertext: "My group", Nonce: validGroupInfo().Nonce, Signature: validGroupInfo().Signature},
	}
	for name, info := range cases {
		if err := validateGroupInfo(info); err == nil {
			t.Errorf("%s: info accepted", name)
		}
	}
}

func TestCreateGroupStoresMembersKeysAndNotifiesMembers(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	creator, friendA, friendB := uuid.New(), uuid.New(), uuid.New()
	chatID := uuid.New()

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT count\(\*\) FROM "users".*friendships.*blocks`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(2))
	// Bun adds RETURNING for columns with defaults, so the inserts run as queries.
	mock.ExpectQuery(`INSERT INTO "chats"`).WillReturnRows(sqlmock.NewRows([]string{"rotation_required"}).AddRow(false))
	mock.ExpectQuery(`INSERT INTO "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1).AddRow(2).AddRow(3))
	mock.ExpectQuery(`INSERT INTO "chat_epoch_keys"`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1).AddRow(2).AddRow(3))
	mock.ExpectCommit()

	clients := map[uuid.UUID]*realtimeClient{}
	for _, id := range []uuid.UUID{creator, friendA, friendB} {
		clients[id] = newRealtimeClient(id, "session-"+id.String())
		handler.hub.add(clients[id])
	}

	body, _ := json.Marshal(createGroupRequest{
		ChatID:      chatID.String(),
		MemberIDs:   []string{friendA.String(), friendB.String()},
		WrappedKeys: wrappedKeysFor(creator, friendA, friendB),
		Info:        validGroupInfo(),
	})
	recorder := callGroupHandler(t, handler.create, http.MethodPost, "/api/groups", string(body), creator)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), chatID.String()) {
		t.Fatalf("response = %s", recorder.Body.String())
	}
	for id, client := range clients {
		if events := drainGroupEvents(t, client); len(events) != 1 || events[0] != "group_changed" {
			t.Errorf("member %s events = %v", id, events)
		}
	}
}

func TestCreateGroupRejectsNonFriends(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	creator, friend, stranger := uuid.New(), uuid.New(), uuid.New()

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT count\(\*\) FROM "users"`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectRollback()

	body, _ := json.Marshal(createGroupRequest{
		ChatID:      uuid.NewString(),
		MemberIDs:   []string{friend.String(), stranger.String()},
		WrappedKeys: wrappedKeysFor(creator, friend, stranger),
		Info:        validGroupInfo(),
	})
	recorder := callGroupHandler(t, handler.create, http.MethodPost, "/api/groups", string(body), creator)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func TestCreateGroupRejectsMissingCreatorKey(t *testing.T) {
	handler, _ := newSQLMockGroupsHandler(t)
	creator, friend := uuid.New(), uuid.New()
	body, _ := json.Marshal(createGroupRequest{
		ChatID:      uuid.NewString(),
		MemberIDs:   []string{friend.String()},
		WrappedKeys: wrappedKeysFor(friend, uuid.New()),
		Info:        validGroupInfo(),
	})
	recorder := callGroupHandler(t, handler.create, http.MethodPost, "/api/groups", string(body), creator)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func TestGroupKeyRefusesEpochsBeforeJoining(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	userID, chatID := uuid.New(), uuid.New()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, uuid.New(), 3, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, userID, groupRoleMember, 2))

	recorder := callGroupHandler(
		t, handler.getEpochKey, http.MethodGet, "/api/groups/"+chatID.String()+"/key?epoch=1", "",
		userID, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func TestGroupKeyReturnsCurrentEpochKey(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	userID, chatID := uuid.New(), uuid.New()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, uuid.New(), 3, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, userID, groupRoleMember, 2))
	mock.ExpectQuery(`SELECT .* FROM "chat_epoch_keys"`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "chat_id", "epoch", "user_id", "wrapped_key", "wrap_nonce", "created_at",
	}).AddRow(1, chatID, 3, userID, "wrapped-3", "", time.Now()))

	recorder := callGroupHandler(
		t, handler.getEpochKey, http.MethodGet, "/api/groups/"+chatID.String()+"/key", "",
		userID, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "wrapped-3") {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func TestGroupEndpointsRejectNonMembers(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	chatID := uuid.New()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, uuid.New(), 1, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(sqlmock.NewRows(groupMemberColumns))

	recorder := callGroupHandler(
		t, handler.listMessages, http.MethodGet, "/api/groups/"+chatID.String()+"/messages", "",
		uuid.New(), gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func TestGroupMessagesHideHistoryBeforeJoining(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	userID, chatID := uuid.New(), uuid.New()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, uuid.New(), 3, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, userID, groupRoleMember, 2))
	mock.ExpectQuery(`SELECT .* FROM "messages" .*epoch >= 2`).WillReturnRows(sqlmock.NewRows([]string{"id"}))

	recorder := callGroupHandler(
		t, handler.listMessages, http.MethodGet, "/api/groups/"+chatID.String()+"/messages", "",
		userID, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func groupMessageBody(t *testing.T, epoch int) string {
	t.Helper()
	body, err := json.Marshal(encryptedMessageInput{
		ID:              uuid.NewString(),
		Epoch:           epoch,
		Type:            "text",
		Ciphertext:      encodeMessage(make([]byte, 16)),
		Nonce:           encodeMessage(make([]byte, 24)),
		Signature:       encodeMessage(make([]byte, 64)),
		ClientTimestamp: "2026-12-01T10:00:00Z",
	})
	if err != nil {
		t.Fatalf("encode message: %v", err)
	}
	return string(body)
}

func TestGroupSendDeliversToEveryActiveMember(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	sender, memberA, memberB, chatID := uuid.New(), uuid.New(), uuid.New(), uuid.New()

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).WillReturnRows(groupChatRow(chatID, sender, 2, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, sender, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id" FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(sender).AddRow(memberA).AddRow(memberB))
	mock.ExpectQuery(`SELECT COALESCE\(MAX\(server_seq\), 0\) FROM "messages"`).
		WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(int64(9)))
	mock.ExpectExec(`INSERT INTO "messages"`).WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	clients := []*realtimeClient{}
	for _, id := range []uuid.UUID{sender, memberA, memberB} {
		client := newRealtimeClient(id, "session-"+id.String())
		handler.hub.add(client)
		clients = append(clients, client)
	}
	outsider := newRealtimeClient(uuid.New(), "outsider")
	handler.hub.add(outsider)

	recorder := callGroupHandler(
		t, handler.sendMessage, http.MethodPost, "/api/groups/"+chatID.String()+"/messages",
		groupMessageBody(t, 2), sender, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusCreated || !strings.Contains(recorder.Body.String(), `"server_seq":10`) {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	for i, client := range clients {
		if events := drainGroupEvents(t, client); len(events) != 1 || events[0] != "message" {
			t.Errorf("member %d events = %v", i, events)
		}
	}
	if len(outsider.events) != 0 {
		t.Error("a non-member received the group message")
	}
}

func TestGroupSendRejectsStaleEpochAndPendingRotation(t *testing.T) {
	for name, tc := range map[string]struct {
		epoch            int
		rotationRequired bool
	}{
		"stale epoch":      {epoch: 1, rotationRequired: false},
		"pending rotation": {epoch: 2, rotationRequired: true},
	} {
		t.Run(name, func(t *testing.T) {
			handler, mock := newSQLMockGroupsHandler(t)
			sender, chatID := uuid.New(), uuid.New()
			mock.ExpectBegin()
			mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).WillReturnRows(groupChatRow(chatID, sender, 2, tc.rotationRequired))
			mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, sender, groupRoleMember, 1))
			mock.ExpectRollback()

			recorder := callGroupHandler(
				t, handler.sendMessage, http.MethodPost, "/api/groups/"+chatID.String()+"/messages",
				groupMessageBody(t, tc.epoch), sender, gin.Param{Key: "id", Value: chatID.String()},
			)
			if recorder.Code != http.StatusConflict {
				t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

// The handlers construct their own chatsHandler. Redirect both the current
// temporary directory and the optional attachment override into the test.
func groupPhotoPath(t *testing.T, chatID, messageID uuid.UUID) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(name, root)
	}
	dir := filepath.Join(root, "chat-attachments")
	t.Setenv("CHAT_ATTACHMENT_DIR", dir)
	if got := newChatsHandler(nil).attachmentDir; filepath.Clean(got) != dir {
		t.Fatalf("attachment directory = %q, want isolated directory %q", got, dir)
	}
	return filepath.Join(dir, chatID.String(), messageID.String()+".bin")
}

// Marshal the client's JSON fields independently of the server request type.
// JSON encodes []byte as standard padded Base64, including non-UTF-8 bytes.
func groupPhotoBody(t *testing.T, id uuid.UUID, epoch int, image []byte) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"id":               id.String(),
		"epoch":            epoch,
		"type":             "image",
		"ciphertext":       encodeMessage(make([]byte, 40)),
		"nonce":            encodeMessage(make([]byte, 24)),
		"signature":        encodeMessage(make([]byte, 64)),
		"client_timestamp": "2026-12-01T10:00:00Z",
		"encrypted_image":  image,
	})
	if err != nil {
		t.Fatalf("encode group photo: %v", err)
	}
	return string(body)
}

func expectGroupPhotoInsert(mock sqlmock.Sqlmock, chatID, sender uuid.UUID, recipients ...uuid.UUID) {
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).
		WillReturnRows(groupChatRow(chatID, sender, 2, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).
		WillReturnRows(groupMemberRow(chatID, sender, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id" FROM "chat_members"`).
		WillReturnRows(activeMemberRows(append([]uuid.UUID{sender}, recipients...)...))
	mock.ExpectQuery(`SELECT COALESCE\(MAX\(server_seq\), 0\) FROM "messages"`).
		WillReturnRows(sqlmock.NewRows([]string{"coalesce"}).AddRow(int64(9)))
	mock.ExpectExec(`INSERT INTO "messages".*'image'`).WillReturnResult(sqlmock.NewResult(1, 1))
}

// Bun interpolates UUIDs into the raw query. Match their order and the
// authorization predicates independently of the production SQL constant.
func expectGroupPhotoLookup(mock sqlmock.Sqlmock, chatID, messageID, viewer uuid.UUID) *sqlmock.ExpectedQuery {
	return mock.ExpectQuery(
		`SELECT m\.id FROM messages AS m JOIN chats AS g ON g\.id = m\.chat_id AND g\.type = 'group' ` +
			`JOIN chat_members AS mine ON mine\.chat_id = m\.chat_id ` +
			`WHERE m\.chat_id = .*` + chatID.String() + `.* AND m\.id = .*` + messageID.String() +
			`.* AND m\.type = 'image' AND mine\.user_id = .*` + viewer.String() +
			`.* AND mine\.left_at IS NULL AND m\.epoch BETWEEN mine\.joined_epoch AND g\.current_epoch`,
	)
}

func expectGroupPhotoViewer(mock sqlmock.Sqlmock, chatID, viewer uuid.UUID, joinedEpoch int) {
	mock.ExpectQuery(`SELECT .* FROM "chats"`).
		WillReturnRows(groupChatRow(chatID, uuid.New(), 3, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members" .*left_at IS NULL`).
		WillReturnRows(groupMemberRow(chatID, viewer, groupRoleMember, joinedEpoch))
}

func TestGroupPhotoSendAndDownload(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	sender, viewer, other := uuid.New(), uuid.New(), uuid.New()
	chatID, id := uuid.New(), uuid.New()
	path := groupPhotoPath(t, chatID, id)
	endpoint := "/api/groups/" + chatID.String() + "/messages"
	param := gin.Param{Key: "id", Value: chatID.String()}
	image := bytes.Repeat([]byte{0xff, 0x00, 0x80, 0xfa}, 8)
	body := groupPhotoBody(t, id, 2, image)

	var clients []*realtimeClient
	for _, user := range []uuid.UUID{sender, viewer, other} {
		client := newRealtimeClient(user, "session-"+user.String())
		handler.hub.add(client)
		clients = append(clients, client)
	}
	outsider := newRealtimeClient(uuid.New(), "outsider")
	handler.hub.add(outsider)
	expectGroupPhotoInsert(mock, chatID, sender, viewer, other)
	mock.ExpectCommit()
	sent := callGroupHandler(t, handler.sendMessage, http.MethodPost, endpoint+"?image=1", body, sender, param)
	if sent.Code != http.StatusCreated {
		t.Fatalf("send status = %d, response = %s", sent.Code, sent.Body.String())
	}
	checkEnvelope := func(raw []byte) {
		t.Helper()
		var msg chatMessageResponse
		if err := json.Unmarshal(raw, &msg); err != nil {
			t.Fatalf("decode image message: %v", err)
		}
		if msg.ID != id.String() || msg.Type != "image" || msg.SenderID != sender.String() ||
			msg.Epoch != 2 || msg.ServerSeq != 10 || msg.Ciphertext != encodeMessage(make([]byte, 40)) {
			t.Fatalf("unexpected image envelope: %+v", msg)
		}
	}
	checkNoAttachment := func(raw []byte) {
		t.Helper()
		if bytes.Contains(raw, []byte(`"encrypted_image"`)) ||
			bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(image))) {
			t.Fatal("response or event included the attachment bytes")
		}
	}
	checkEnvelope(sent.Body.Bytes())
	checkNoAttachment(sent.Body.Bytes())
	for i, client := range clients {
		if len(client.events) != 1 {
			t.Fatalf("member %d received %d events, want 1", i, len(client.events))
		}
		raw := <-client.events
		checkNoAttachment(raw)
		var event struct {
			Type    string          `json:"type"`
			ChatID  string          `json:"chat_id"`
			Message json.RawMessage `json:"message"`
		}
		if err := json.Unmarshal(raw, &event); err != nil {
			t.Fatalf("decode group event: %v", err)
		}
		if event.Type != "message" || event.ChatID != chatID.String() {
			t.Fatalf("unexpected event: %s", raw)
		}
		checkEnvelope(event.Message)
	}
	if len(outsider.events) != 0 {
		t.Fatal("a non-member received the group photo event")
	}
	if stored, err := os.ReadFile(path); err != nil || !bytes.Equal(stored, image) {
		t.Fatalf("encrypted file mismatch, read error = %v", err)
	}

	// A member who joined in the photo's epoch can still read it after rotation.
	expectGroupPhotoViewer(mock, chatID, viewer, 2)
	expectGroupPhotoLookup(mock, chatID, id, viewer).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(id))
	got := callGroupHandler(t, handler.listMessages, http.MethodGet, endpoint+"?image="+id.String(), "", viewer, param)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), image) {
		t.Fatalf("download status = %d, body = %x", got.Code, got.Body.Bytes())
	}
	for name, want := range map[string]string{
		"Content-Type":           "application/octet-stream",
		"Cache-Control":          "private, no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if value := got.Header().Get(name); value != want {
			t.Errorf("%s = %q, want %q", name, value, want)
		}
	}
}

func TestGroupPhotoDownloadRestrictions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"removed member", http.StatusNotFound},
		{"pre-join message", http.StatusNotFound},
		{"missing file", http.StatusNotFound},
		{"invalid UUID", http.StatusBadRequest},
		{"nil UUID", http.StatusBadRequest},
		{"lookup failure", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, mock := newSQLMockGroupsHandler(t)
			chatID, id, viewer := uuid.New(), uuid.New(), uuid.New()
			path := groupPhotoPath(t, chatID, id)
			image := bytes.Repeat([]byte{0xd7}, 32)
			if tc.name != "missing file" {
				// A real file must not be enough to authorize a download.
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, image, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			raw := id.String()
			if tc.name == "removed member" {
				mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, uuid.New(), 3, false))
				mock.ExpectQuery(`SELECT .* FROM "chat_members" .*left_at IS NULL`).
					WillReturnRows(sqlmock.NewRows(groupMemberColumns))
			} else {
				expectGroupPhotoViewer(mock, chatID, viewer, 3)
				switch tc.name {
				case "invalid UUID":
					raw = "bad-id"
				case "nil UUID":
					raw = uuid.Nil.String()
				case "pre-join message":
					expectGroupPhotoLookup(mock, chatID, id, viewer).
						WillReturnRows(sqlmock.NewRows([]string{"id"}))
				case "missing file":
					expectGroupPhotoLookup(mock, chatID, id, viewer).
						WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(id))
				case "lookup failure":
					expectGroupPhotoLookup(mock, chatID, id, viewer).
						WillReturnError(errors.New("lookup failed"))
				}
			}
			got := callGroupHandler(
				t, handler.listMessages, http.MethodGet,
				"/api/groups/"+chatID.String()+"/messages?image="+raw, "", viewer,
				gin.Param{Key: "id", Value: chatID.String()},
			)
			if got.Code != tc.status || bytes.Contains(got.Body.Bytes(), image) {
				t.Fatalf("download status = %d, want %d, body = %q", got.Code, tc.status, got.Body.Bytes())
			}
		})
	}
}

func TestGroupPhotoSendRejected(t *testing.T) {
	for _, tc := range []struct {
		name     string
		epoch    int
		rotation bool
		member   bool
		status   int
	}{
		{"stale epoch", 1, false, true, http.StatusConflict},
		{"pending rotation", 2, true, true, http.StatusConflict},
		{"non-member", 2, false, false, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, mock := newSQLMockGroupsHandler(t)
			sender, chatID, id := uuid.New(), uuid.New(), uuid.New()
			path := groupPhotoPath(t, chatID, id)
			client := newRealtimeClient(sender, "sender")
			handler.hub.add(client)
			mock.ExpectBegin()
			mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).
				WillReturnRows(groupChatRow(chatID, uuid.New(), 2, tc.rotation))
			member := sqlmock.NewRows(groupMemberColumns)
			if tc.member {
				member = groupMemberRow(chatID, sender, groupRoleMember, 1)
			}
			mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(member)
			mock.ExpectRollback()
			got := callGroupHandler(
				t, handler.sendMessage, http.MethodPost, "/api/groups/"+chatID.String()+"/messages?image=1",
				groupPhotoBody(t, id, tc.epoch, make([]byte, 32)), sender,
				gin.Param{Key: "id", Value: chatID.String()},
			)
			if got.Code != tc.status || len(client.events) != 0 {
				t.Fatalf("status = %d, want %d with no events, got %d events", got.Code, tc.status, len(client.events))
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("expected no attachment after rejected send, stat error = %v", err)
			}
		})
	}
}

func TestGroupPhotoFileConflictRollsBack(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	sender, chatID, id := uuid.New(), uuid.New(), uuid.New()
	path := groupPhotoPath(t, chatID, id)
	original := bytes.Repeat([]byte{0x3f}, 32)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	client := newRealtimeClient(sender, "sender")
	handler.hub.add(client)
	expectGroupPhotoInsert(mock, chatID, sender)
	mock.ExpectRollback()
	got := callGroupHandler(
		t, handler.sendMessage, http.MethodPost, "/api/groups/"+chatID.String()+"/messages?image=1",
		groupPhotoBody(t, id, 2, make([]byte, 32)), sender, gin.Param{Key: "id", Value: chatID.String()},
	)
	if got.Code != http.StatusInternalServerError || len(client.events) != 0 {
		t.Fatalf("storage failure: status = %d, events = %d", got.Code, len(client.events))
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, original) {
		t.Fatalf("existing attachment changed or disappeared: %v", err)
	}
}

func TestGroupPhotoRequestValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	id := uuid.New()
	path := "/api/groups/" + uuid.NewString() + "/messages"
	valid := groupPhotoBody(t, id, 1, make([]byte, 32))
	// Use independent limits to catch off-by-one errors in the handler.
	const maxBytes = 5*1024*1024 + 16
	for _, tc := range []struct {
		name   string
		body   string
		size   int
		status int
	}{
		{"one plaintext byte", "", 17, http.StatusOK},
		{"five MiB", "", maxBytes, http.StatusOK},
		{"tag only", "", 16, http.StatusBadRequest},
		{"too large", "", maxBytes + 1, http.StatusRequestEntityTooLarge},
		{"missing bytes", groupPhotoBody(t, id, 1, nil), 0, http.StatusBadRequest},
		{"missing image flag", valid, 0, http.StatusBadRequest},
		{"metadata only", strings.Replace(groupMessageBody(t, 1), `"type":"text"`, `"type":"image"`, 1), 0, http.StatusBadRequest},
		{"wrong message type", strings.Replace(valid, `"type":"image"`, `"type":"text"`, 1), 0, http.StatusBadRequest},
		{"invalid ID", strings.Replace(valid, id.String(), "not-a-uuid", 1), 0, http.StatusBadRequest},
		{"invalid timestamp", strings.Replace(valid, "2026-12-01T10:00:00Z", "invalid", 1), 0, http.StatusBadRequest},
		{"unknown field", `{"unexpected":1,` + valid[1:], 0, http.StatusBadRequest},
		{"trailing JSON", valid + `{}`, 0, http.StatusBadRequest},
		{"bad base64", strings.Replace(valid, `"encrypted_image":"`, `"encrypted_image":"!`, 1), 0, http.StatusBadRequest},
		{"invalid nonce", strings.Replace(valid, `"nonce":"`, `"nonce":"!`, 1), 0, http.StatusBadRequest},
		{"oversized stream", "", 0, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, url := tc.body, path+"?image=1"
			if tc.size > 0 {
				body = groupPhotoBody(t, id, 1, bytes.Repeat([]byte{0xff}, tc.size))
			}
			if tc.name == "missing image flag" || tc.name == "metadata only" {
				url = path
			}
			if tc.name == "oversized stream" {
				body = strings.Repeat(" ", maxGroupImageBody+1)
			}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, url, strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")
			if tc.name == "oversized stream" {
				c.Request.ContentLength = -1
			}
			input, messageID, _, image, ok := readGroupMessage(c)
			c.Writer.WriteHeaderNow()
			if ok != (tc.status == http.StatusOK) || w.Code != tc.status {
				t.Fatalf("ok = %v, status = %d, want %d, response = %s", ok, w.Code, tc.status, w.Body.String())
			}
			if ok && (messageID != id || input.Type != "image" || len(image) != tc.size) {
				t.Errorf("decoded ID = %v, type = %q, bytes = %d", messageID, input.Type, len(image))
			}
		})
	}
}

func TestGroupPhotoHistoryReturnsOnlyEnvelope(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	chatID, id, sender, viewer := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	expectGroupPhotoViewer(mock, chatID, viewer, 2)
	metadata := encodeMessage(make([]byte, 40))
	rows := sqlmock.NewRows([]string{
		"id", "chat_id", "sender_id", "type", "epoch", "ciphertext", "nonce",
		"signature", "client_timestamp", "server_seq",
	}).AddRow(id, chatID, sender, "image", 2, metadata, encodeMessage(make([]byte, 24)),
		encodeMessage(make([]byte, 64)), time.Now().UTC(), int64(10))
	mock.ExpectQuery(`SELECT .* FROM "messages" .*epoch >= 2`).WillReturnRows(rows)
	got := callGroupHandler(
		t, handler.listMessages, http.MethodGet, "/api/groups/"+chatID.String()+"/messages", "",
		viewer, gin.Param{Key: "id", Value: chatID.String()},
	)
	if got.Code != http.StatusOK || strings.Contains(got.Body.String(), `"encrypted_image"`) {
		t.Fatalf("unexpected history response: %d %s", got.Code, got.Body.String())
	}
	var page struct {
		Messages []chatMessageResponse `json:"messages"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	if len(page.Messages) != 1 || page.Messages[0].ID != id.String() ||
		page.Messages[0].Type != "image" || page.Messages[0].Ciphertext != metadata {
		t.Fatalf("unexpected image history: %+v", page.Messages)
	}
}

func TestListConversationsIncludesGroupsByRecentActivity(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID, peerID, directID, groupID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	older := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)

	mock.ExpectQuery(`WITH viewer AS .*SELECT c.id AS chat_id`).WillReturnRows(sqlmock.NewRows([]string{
		"chat_id", "peer_id", "peer_username", "peer_public_key", "peer_signing_public_key",
		"current_epoch", "interaction_status", "sort_time",
	}).AddRow(directID, peerID, "friend", "pk", "spk", 1, "allowed", older))
	mock.ExpectQuery(`SELECT c.id AS chat_id, c.current_epoch, c.rotation_required`).WillReturnRows(sqlmock.NewRows([]string{
		"chat_id", "current_epoch", "rotation_required", "encrypted_info", "info_nonce", "info_signature",
		"info_epoch", "info_updated_by", "role", "member_count", "sort_time",
	}).AddRow(groupID, 2, false, "cipher", "nonce", "sig", 2, userID, "admin", 3, newer))

	recorder := callChatHandler(t, handler.list, http.MethodGet, "/api/chats", "", "", userID)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Conversations []map[string]any `json:"conversations"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response.Conversations) != 2 {
		t.Fatalf("conversations = %v", response.Conversations)
	}
	group, direct := response.Conversations[0], response.Conversations[1]
	if group["type"] != "group" || group["id"] != groupID.String() || group["member_count"] != float64(3) {
		t.Fatalf("first conversation = %v, want the more recent group", group)
	}
	if info, ok := group["info"].(map[string]any); !ok || info["ciphertext"] != "cipher" || info["epoch"] != float64(2) {
		t.Fatalf("group info = %v", group["info"])
	}
	if direct["type"] != "direct" || direct["id"] != directID.String() {
		t.Fatalf("second conversation = %v", direct)
	}
}

func TestDirectEndpointsRefuseGroupChats(t *testing.T) {
	handler, mock := newSQLMockChatsHandler(t)
	userID, chatID := uuid.New(), uuid.New()
	createdAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "chat_id", "user_id", "role", "joined_at", "left_at",
	}).AddRow(1, chatID, userID, "member", createdAt, nil))
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(sqlmock.NewRows([]string{
		"id", "type", "created_by", "current_epoch", "created_at",
	}).AddRow(chatID, "group", userID, 2, createdAt))

	recorder := callChatHandler(
		t, handler.getEpochKey, http.MethodGet, "/api/chats/"+chatID.String()+"/key?epoch=1",
		chatID.String(), "", userID,
	)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}

	// The direct message history check only counts members of direct chats.
	mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members" .*JOIN chats AS direct_chat .*'direct'`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	recorder = callChatHandler(
		t, handler.listMessages, http.MethodGet, "/api/chats/"+chatID.String()+"/messages",
		chatID.String(), "", userID,
	)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}

	// Group photo support must not open the direct attachment endpoints to groups.
	for _, tc := range []struct {
		name    string
		handler gin.HandlerFunc
		method  string
		blobID  string
	}{
		{"upload", handler.uploadEncryptedImage, http.MethodPost, ""},
		{"download", handler.downloadEncryptedAttachment, http.MethodGet, uuid.NewString()},
	} {
		mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members" .*JOIN chats AS direct_chat .*'direct'`).
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
		path := "/api/chats/" + chatID.String() + "/attachments"
		if tc.blobID != "" {
			path += "/" + tc.blobID
		}
		recorder = callGroupHandler(
			t, tc.handler, tc.method, path, "", userID,
			gin.Param{Key: "id", Value: chatID.String()},
			gin.Param{Key: "blobId", Value: tc.blobID},
		)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, response = %s", tc.name, recorder.Code, recorder.Body.String())
		}
	}
}

func TestGetGroupListsMembersAndFormerMembers(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	userID, friendID, formerID, chatID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	joined := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	left := joined.Add(time.Hour)
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, userID, 2, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, userID, groupRoleAdmin, 1))
	mock.ExpectQuery(`FROM chat_members AS m\s+JOIN users AS u`).WillReturnRows(sqlmock.NewRows([]string{
		"user_id", "username", "public_key", "signing_public_key", "role", "joined_epoch", "joined_at", "left_at",
	}).
		AddRow(userID, "alice", "pk-a", "spk-a", groupRoleAdmin, 1, joined, nil).
		AddRow(formerID, "carol", "pk-c", "spk-c", groupRoleMember, 1, joined, left).
		AddRow(friendID, "bob", "pk-b", "spk-b", groupRoleMember, 2, joined, nil))

	recorder := callGroupHandler(
		t, handler.get, http.MethodGet, "/api/groups/"+chatID.String(), "",
		userID, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		CurrentEpoch  int                   `json:"current_epoch"`
		Role          string                `json:"role"`
		Info          *groupInfoResponse    `json:"info"`
		Members       []groupMemberResponse `json:"members"`
		FormerMembers []groupMemberResponse `json:"former_members"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.CurrentEpoch != 2 || response.Role != groupRoleAdmin || response.Info == nil ||
		response.Info.UpdatedBy != userID.String() {
		t.Fatalf("unexpected group state: %+v", response)
	}
	if len(response.Members) != 2 || response.Members[1].Username != "bob" ||
		response.Members[1].SigningPublicKey != "spk-b" || response.Members[1].JoinedEpoch != 2 {
		t.Fatalf("unexpected members: %+v", response.Members)
	}
	if len(response.FormerMembers) != 1 || response.FormerMembers[0].Username != "carol" {
		t.Fatalf("unexpected former members: %+v", response.FormerMembers)
	}
}

func groupInfoBody(t *testing.T, expectedEpoch int) string {
	t.Helper()
	body, err := json.Marshal(updateGroupInfoRequest{ExpectedEpoch: expectedEpoch, Info: validGroupInfo()})
	if err != nil {
		t.Fatalf("encode body: %v", err)
	}
	return string(body)
}

func TestUpdateGroupInfoByAdminNotifiesMembers(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	admin, member, chatID := uuid.New(), uuid.New(), uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).WillReturnRows(groupChatRow(chatID, admin, 2, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectExec(`UPDATE "chats" .*SET encrypted_info = .*info_epoch = 2.*info_updated_by = '` + admin.String()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id" FROM "chat_members"`).
		WillReturnRows(sqlmock.NewRows([]string{"user_id"}).AddRow(admin).AddRow(member))
	mock.ExpectCommit()
	client := newRealtimeClient(member, "session")
	handler.hub.add(client)

	recorder := callGroupHandler(
		t, handler.updateInfo, http.MethodPut, "/api/groups/"+chatID.String()+"/info",
		groupInfoBody(t, 2), admin, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"epoch":2`) {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	if events := drainGroupEvents(t, client); len(events) != 1 || events[0] != groupChangedEventTyp {
		t.Fatalf("member events = %v", events)
	}
}

func TestUpdateGroupInfoRefusesMembersAndStaleEpochs(t *testing.T) {
	cases := []struct {
		name     string
		role     string
		epoch    int
		rotation bool
		status   int
	}{
		{"member", groupRoleMember, 2, false, http.StatusForbidden},
		{"stale epoch", groupRoleAdmin, 1, false, http.StatusConflict},
		{"rotation pending", groupRoleAdmin, 2, true, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler, mock := newSQLMockGroupsHandler(t)
			userID, chatID := uuid.New(), uuid.New()
			mock.ExpectBegin()
			mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, userID, 2, tc.rotation))
			mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, userID, tc.role, 1))
			mock.ExpectRollback()

			recorder := callGroupHandler(
				t, handler.updateInfo, http.MethodPut, "/api/groups/"+chatID.String()+"/info",
				groupInfoBody(t, tc.epoch), userID, gin.Param{Key: "id", Value: chatID.String()},
			)
			if recorder.Code != tc.status {
				t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func epochChangeBody(t *testing.T, expected int, memberIDs []uuid.UUID, keyIDs ...uuid.UUID) string {
	t.Helper()
	raw := make([]string, 0, len(memberIDs))
	for _, id := range memberIDs {
		raw = append(raw, id.String())
	}
	body, err := json.Marshal(addGroupMembersRequest{
		epochChangeRequest: epochChangeRequest{
			ExpectedEpoch: expected, WrappedKeys: wrappedKeysFor(keyIDs...), Info: validGroupInfo(),
		},
		MemberIDs: raw,
	})
	if err != nil {
		t.Fatalf("encode body: %v", err)
	}
	return string(body)
}

func activeMemberRows(ids ...uuid.UUID) *sqlmock.Rows {
	rows := sqlmock.NewRows([]string{"user_id"})
	for _, id := range ids {
		rows.AddRow(id)
	}
	return rows
}

func TestAddGroupMembersRotatesKeyAndNotifies(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	admin, member, invitee, chatID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).WillReturnRows(groupChatRow(chatID, admin, 2, true))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id" FROM "chat_members"`).WillReturnRows(activeMemberRows(admin, member))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "users"`).WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery(`INSERT INTO "chat_epoch_keys"`).WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1).AddRow(2).AddRow(3))
	mock.ExpectExec(`UPDATE "chats" .*current_epoch = 3, rotation_required = FALSE.*WHERE \(id = .* AND current_epoch = 2\)`).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`INSERT INTO "chat_members" .*'member', .*, 3\)`).WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(9))
	mock.ExpectCommit()
	client := newRealtimeClient(invitee, "session")
	handler.hub.add(client)

	recorder := callGroupHandler(
		t, handler.addMembers, http.MethodPost, "/api/groups/"+chatID.String()+"/members",
		epochChangeBody(t, 2, []uuid.UUID{invitee}, admin, member, invitee), admin,
		gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"current_epoch":3`) {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	if events := drainGroupEvents(t, client); len(events) != 1 || events[0] != groupChangedEventTyp {
		t.Fatalf("invitee events = %v", events)
	}
}

func TestAddGroupMembersRejections(t *testing.T) {
	admin, member, invitee := uuid.New(), uuid.New(), uuid.New()
	cases := []struct {
		name     string
		role     string
		expected int
		ids      []uuid.UUID
		keys     []uuid.UUID
		status   int
	}{
		{"not admin", groupRoleMember, 2, []uuid.UUID{invitee}, []uuid.UUID{admin, member, invitee}, http.StatusForbidden},
		{"already member", groupRoleAdmin, 2, []uuid.UUID{member}, []uuid.UUID{admin, member}, http.StatusBadRequest},
		{"stale epoch", groupRoleAdmin, 1, []uuid.UUID{invitee}, []uuid.UUID{admin, member, invitee}, http.StatusConflict},
		{"missing key", groupRoleAdmin, 2, []uuid.UUID{invitee}, []uuid.UUID{admin, invitee}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler, mock := newSQLMockGroupsHandler(t)
			chatID := uuid.New()
			mock.ExpectBegin()
			mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, admin, 2, false))
			mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, tc.role, 1))
			if tc.role == groupRoleAdmin {
				mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(admin, member))
			}
			mock.ExpectRollback()

			recorder := callGroupHandler(
				t, handler.addMembers, http.MethodPost, "/api/groups/"+chatID.String()+"/members",
				epochChangeBody(t, tc.expected, tc.ids, tc.keys...), admin,
				gin.Param{Key: "id", Value: chatID.String()},
			)
			if recorder.Code != tc.status {
				t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestRemoveGroupMemberRotatesKeyToTheOthers(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	admin, member, removed, chatID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).WillReturnRows(groupChatRow(chatID, admin, 1, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(admin, member, removed))
	mock.ExpectExec(`UPDATE "chat_members" .*SET left_at = .*user_id = '` + removed.String()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`INSERT INTO "chat_epoch_keys"`).WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1).AddRow(2))
	mock.ExpectExec(`UPDATE "chats" .*current_epoch = 2`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	client := newRealtimeClient(removed, "session")
	handler.hub.add(client)

	path := "/api/groups/" + chatID.String() + "/members/" + removed.String()
	recorder := callGroupHandler(
		t, handler.removeMember, http.MethodDelete, path, epochChangeBody(t, 1, nil, admin, member), admin,
		gin.Param{Key: "id", Value: chatID.String()}, gin.Param{Key: "userId", Value: removed.String()},
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	// The removed member is told to reload, and then no longer sees the group.
	if events := drainGroupEvents(t, client); len(events) != 1 || events[0] != groupChangedEventTyp {
		t.Fatalf("removed member events = %v", events)
	}
}

func TestRemoveGroupMemberRefusesSelfAndKeysForTheRemovedMember(t *testing.T) {
	handler, _ := newSQLMockGroupsHandler(t)
	admin, chatID := uuid.New(), uuid.New()
	recorder := callGroupHandler(
		t, handler.removeMember, http.MethodDelete, "/", epochChangeBody(t, 1, nil, admin), admin,
		gin.Param{Key: "id", Value: chatID.String()}, gin.Param{Key: "userId", Value: admin.String()},
	)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("self removal status = %d", recorder.Code)
	}

	handler, mock := newSQLMockGroupsHandler(t)
	removed := uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, admin, 1, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(admin, removed))
	mock.ExpectRollback()
	recorder = callGroupHandler(
		t, handler.removeMember, http.MethodDelete, "/", epochChangeBody(t, 1, nil, admin, removed), admin,
		gin.Param{Key: "id", Value: chatID.String()}, gin.Param{Key: "userId", Value: removed.String()},
	)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("keys including the removed member: status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func TestLeaveGroupMarksRotationAndPromotesAnAdmin(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	admin, member, chatID := uuid.New(), uuid.New(), uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).WillReturnRows(groupChatRow(chatID, admin, 1, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(admin, member))
	mock.ExpectExec(`UPDATE "chat_members" .*SET left_at = .*WHERE \(id = 1\)`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`UPDATE "chats" .*SET rotation_required = TRUE`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "chat_members" .*role = 'admin'`).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectExec(`UPDATE chat_members SET role = 'admin'\s+WHERE id = \(\s+SELECT id FROM chat_members\s+WHERE chat_id = .* AND left_at IS NULL\s+ORDER BY joined_at ASC, id ASC`).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	client := newRealtimeClient(member, "session")
	handler.hub.add(client)

	recorder := callGroupHandler(
		t, handler.leave, http.MethodPost, "/api/groups/"+chatID.String()+"/leave", "", admin,
		gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
	if events := drainGroupEvents(t, client); len(events) != 1 || events[0] != groupChangedEventTyp {
		t.Fatalf("member events = %v", events)
	}
}

func TestLeaveGroupKeepsOtherAdminsAndSkipsRotationWhenEmpty(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	admin, otherAdmin, chatID := uuid.New(), uuid.New(), uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, admin, 1, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(admin, otherAdmin))
	mock.ExpectExec(`UPDATE "chat_members"`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`UPDATE "chats"`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT count\(\*\)`).WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectCommit()
	recorder := callGroupHandler(t, handler.leave, http.MethodPost, "/", "", admin, gin.Param{Key: "id", Value: chatID.String()})
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d", recorder.Code)
	}

	handler, mock = newSQLMockGroupsHandler(t)
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, admin, 1, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(admin))
	mock.ExpectExec(`UPDATE "chat_members"`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	recorder = callGroupHandler(t, handler.leave, http.MethodPost, "/", "", admin, gin.Param{Key: "id", Value: chatID.String()})
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("last member status = %d", recorder.Code)
	}
}

func TestRotateGroupKeyOnlyWhenRequired(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	member, other, chatID := uuid.New(), uuid.New(), uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, other, 2, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, member, groupRoleMember, 1))
	mock.ExpectRollback()
	recorder := callGroupHandler(
		t, handler.rotate, http.MethodPost, "/", epochChangeBody(t, 2, nil, member, other), member,
		gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("not required: status = %d", recorder.Code)
	}

	handler, mock = newSQLMockGroupsHandler(t)
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats" .*FOR UPDATE`).WillReturnRows(groupChatRow(chatID, other, 2, true))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, member, groupRoleMember, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(member, other))
	mock.ExpectQuery(`INSERT INTO "chat_epoch_keys"`).WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(1).AddRow(2))
	mock.ExpectExec(`UPDATE "chats" .*current_epoch = 3, rotation_required = FALSE`).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	recorder = callGroupHandler(
		t, handler.rotate, http.MethodPost, "/", epochChangeBody(t, 2, nil, member, other), member,
		gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"current_epoch":3`) {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}
