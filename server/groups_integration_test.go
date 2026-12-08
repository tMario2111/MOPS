package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// These tests run the group endpoints against a real PostgreSQL database. They
// only run when MOPS_TEST_DATABASE_URL points to a disposable database whose
// name contains "test"; every table in it is emptied first. CI skips them.
//
//	MOPS_TEST_DATABASE_URL=postgres://localhost/mops_test?sslmode=disable go test -run Integration ./...

type integrationEnv struct {
	t      *testing.T
	db     *bun.DB
	router *gin.Engine
}

func newIntegrationEnv(t *testing.T) *integrationEnv {
	t.Helper()
	dsn := os.Getenv("MOPS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("MOPS_TEST_DATABASE_URL is not set")
	}
	db, err := openDatabase(dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	var name string
	if err := db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil {
		t.Fatalf("read database name: %v", err)
	}
	if !strings.Contains(name, "test") {
		t.Fatalf("refusing to empty database %q: its name must contain \"test\"", name)
	}
	for _, setup := range []func(context.Context, *bun.DB) error{
		createTables, ensureBlockUniqueIndex, ensureGroupSchema, ensureUserSearchIndex,
	} {
		if err := setup(ctx, db); err != nil {
			t.Fatalf("prepare schema: %v", err)
		}
	}
	if _, err := db.ExecContext(ctx, `TRUNCATE messages, chat_epoch_keys, chat_members, chats,
		blocks, friendships, admin_audit_log, users CASCADE`); err != nil {
		t.Fatalf("empty tables: %v", err)
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	api := router.Group("/api")
	// Tests act as a user by naming them in a header instead of logging in.
	api.Use(func(c *gin.Context) {
		id, err := uuid.Parse(c.GetHeader("X-Test-User"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("user_id", id)
		c.Next()
	})
	hub := newRealtimeHub()
	chats := newChatsHandler(db)
	chats.hub = hub
	api.GET("/chats", chats.list)
	api.POST("/chats/direct", chats.openDirect)
	api.GET("/chats/:id/key", chats.getEpochKey)
	api.GET("/chats/:id/messages", chats.listMessages)
	api.POST("/chats/:id/messages", chats.sendMessage)
	registerGroupRoutes(api, newGroupsHandler(db, hub))
	users := newUsersHandler(db)
	api.GET("/users/search", users.search)

	return &integrationEnv{t: t, db: db, router: router}
}

func (env *integrationEnv) createUser(username string) uuid.UUID {
	env.t.Helper()
	user := &User{
		ID:                       uuid.New(),
		Username:                 username,
		Email:                    username + "@example.test",
		PublicKey:                "public-" + username,
		SigningPublicKey:         "signing-" + username,
		OpaqueRecord:             "record",
		WrappedX25519PrivateKey:  "wrapped",
		WrappedEd25519PrivateKey: "wrapped",
		KeyWrapNonce:             "nonce",
		KeyWrapSalt:              "salt",
		KeyWrapParams:            map[string]any{"v": 1},
		CreatedAt:                time.Now().UTC(),
	}
	if _, err := env.db.NewInsert().Model(user).Exec(context.Background()); err != nil {
		env.t.Fatalf("create user %s: %v", username, err)
	}
	return user.ID
}

func (env *integrationEnv) befriend(a, b uuid.UUID) {
	env.t.Helper()
	userA, userB := sortUUIDs(a, b)
	now := time.Now().UTC()
	friendship := &Friendship{
		UserAID: userA, UserBID: userB, Status: "accepted", InitiatedBy: a, CreatedAt: now, RespondedAt: &now,
	}
	if _, err := env.db.NewInsert().Model(friendship).Exec(context.Background()); err != nil {
		env.t.Fatalf("befriend: %v", err)
	}
}

// call sends a request as the given user and decodes a JSON response.
func (env *integrationEnv) call(user uuid.UUID, method, path string, body any) (int, map[string]any) {
	env.t.Helper()
	var reader *strings.Reader
	if body == nil {
		reader = strings.NewReader("")
	} else {
		encoded, err := json.Marshal(body)
		if err != nil {
			env.t.Fatalf("encode body: %v", err)
		}
		reader = strings.NewReader(string(encoded))
	}
	request := httptest.NewRequest(method, path, reader)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Test-User", user.String())
	recorder := httptest.NewRecorder()
	env.router.ServeHTTP(recorder, request)
	result := map[string]any{}
	if recorder.Body.Len() > 0 {
		_ = json.Unmarshal(recorder.Body.Bytes(), &result)
	}
	return recorder.Code, result
}

func (env *integrationEnv) expect(user uuid.UUID, method, path string, body any, status int) map[string]any {
	env.t.Helper()
	code, result := env.call(user, method, path, body)
	if code != status {
		env.t.Fatalf("%s %s: status = %d, want %d (%v)", method, path, code, status, result)
	}
	return result
}

func randomEncoded(size int) string {
	value := make([]byte, size)
	_, _ = rand.Read(value)
	return encodeMessage(value)
}

func testWrappedKeys(ids ...uuid.UUID) []wrappedEpochKeyInput {
	keys := make([]wrappedEpochKeyInput, 0, len(ids))
	for _, id := range ids {
		keys = append(keys, wrappedEpochKeyInput{UserID: id.String(), WrappedKey: randomEncoded(80)})
	}
	return keys
}

func testGroupInfo() groupInfoInput {
	return groupInfoInput{Ciphertext: randomEncoded(48), Nonce: randomEncoded(24), Signature: randomEncoded(64)}
}

func testMessage(epoch int) encryptedMessageInput {
	return encryptedMessageInput{
		ID:              uuid.NewString(),
		Epoch:           epoch,
		Type:            "text",
		Ciphertext:      randomEncoded(32),
		Nonce:           randomEncoded(24),
		Signature:       randomEncoded(64),
		ClientTimestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func messageCount(result map[string]any) int {
	messages, _ := result["messages"].([]any)
	return len(messages)
}

func conversationTypes(result map[string]any) map[string]string {
	types := map[string]string{}
	conversations, _ := result["conversations"].([]any)
	for _, raw := range conversations {
		item := raw.(map[string]any)
		types[item["id"].(string)] = item["type"].(string)
	}
	return types
}

func TestIntegrationGroupCreationAndMessaging(t *testing.T) {
	env := newIntegrationEnv(t)
	alice, bob, carol, mallory := env.createUser("alice"), env.createUser("bob"),
		env.createUser("carol"), env.createUser("mallory")
	env.befriend(alice, bob)
	env.befriend(alice, carol)

	// Only friends can be added.
	env.expect(alice, http.MethodPost, "/api/groups", createGroupRequest{
		ChatID:      uuid.NewString(),
		MemberIDs:   []string{bob.String(), mallory.String()},
		WrappedKeys: testWrappedKeys(alice, bob, mallory),
		Info:        testGroupInfo(),
	}, http.StatusForbidden)

	groupID := uuid.New()
	env.expect(alice, http.MethodPost, "/api/groups", createGroupRequest{
		ChatID:      groupID.String(),
		MemberIDs:   []string{bob.String(), carol.String()},
		WrappedKeys: testWrappedKeys(alice, bob, carol),
		Info:        testGroupInfo(),
	}, http.StatusCreated)

	// A second group must not collide on the unique direct-chat pair key.
	secondGroup := uuid.New()
	env.expect(bob, http.MethodPost, "/api/groups", createGroupRequest{
		ChatID:      secondGroup.String(),
		MemberIDs:   []string{alice.String()},
		WrappedKeys: testWrappedKeys(alice, bob),
		Info:        testGroupInfo(),
	}, http.StatusCreated)

	base := "/api/groups/" + groupID.String()
	env.expect(bob, http.MethodPost, base+"/messages", testMessage(1), http.StatusCreated)
	env.expect(carol, http.MethodPost, base+"/messages", testMessage(1), http.StatusCreated)
	if got := messageCount(env.expect(alice, http.MethodGet, base+"/messages", nil, http.StatusOK)); got != 2 {
		t.Fatalf("alice sees %d messages, want 2", got)
	}
	key := env.expect(carol, http.MethodGet, base+"/key", nil, http.StatusOK)
	if key["epoch"] != float64(1) || key["wrapped_key"] == "" {
		t.Fatalf("carol's key = %v", key)
	}

	detail := env.expect(bob, http.MethodGet, base, nil, http.StatusOK)
	members, _ := detail["members"].([]any)
	if len(members) != 3 || detail["role"] != groupRoleMember || detail["info"] == nil {
		t.Fatalf("bob's view of the group = %v", detail)
	}
	if first := members[0].(map[string]any); first["id"] != alice.String() || first["role"] != groupRoleAdmin ||
		first["signing_public_key"] == "" {
		t.Fatalf("first member = %v", first)
	}

	// Outsiders and the direct-message endpoints cannot reach the group.
	env.expect(mallory, http.MethodGet, base, nil, http.StatusNotFound)
	env.expect(mallory, http.MethodGet, base+"/messages", nil, http.StatusNotFound)
	env.expect(mallory, http.MethodPost, base+"/messages", testMessage(1), http.StatusNotFound)
	env.expect(bob, http.MethodGet, "/api/chats/"+groupID.String()+"/messages", nil, http.StatusNotFound)
	env.expect(bob, http.MethodGet, "/api/chats/"+groupID.String()+"/key", nil, http.StatusNotFound)
	env.expect(bob, http.MethodPost, "/api/chats/"+groupID.String()+"/messages", testMessage(1), http.StatusNotFound)

	types := conversationTypes(env.expect(alice, http.MethodGet, "/api/chats", nil, http.StatusOK))
	if types[groupID.String()] != "group" || types[secondGroup.String()] != "group" {
		t.Fatalf("alice's conversations = %v", types)
	}
	if len(conversationTypes(env.expect(mallory, http.MethodGet, "/api/chats", nil, http.StatusOK))) != 0 {
		t.Fatal("mallory sees a group she is not in")
	}
}

func TestIntegrationDirectChatsStillWorkNextToGroups(t *testing.T) {
	env := newIntegrationEnv(t)
	alice, bob := env.createUser("alice"), env.createUser("bob")
	env.befriend(alice, bob)

	directID := uuid.New()
	env.expect(alice, http.MethodPost, "/api/chats/direct", createDirectChatRequest{
		PeerID: bob.String(), ChatID: directID.String(), WrappedKeys: testWrappedKeys(alice, bob),
	}, http.StatusCreated)
	env.expect(bob, http.MethodPost, "/api/chats/"+directID.String()+"/messages", testMessage(1), http.StatusCreated)
	if got := messageCount(env.expect(alice, http.MethodGet, "/api/chats/"+directID.String()+"/messages", nil, http.StatusOK)); got != 1 {
		t.Fatalf("direct messages = %d, want 1", got)
	}
	// Group endpoints refuse direct chats.
	env.expect(alice, http.MethodGet, "/api/groups/"+directID.String()+"/messages", nil, http.StatusNotFound)

	groupID := uuid.New()
	env.expect(alice, http.MethodPost, "/api/groups", createGroupRequest{
		ChatID: groupID.String(), MemberIDs: []string{bob.String()},
		WrappedKeys: testWrappedKeys(alice, bob), Info: testGroupInfo(),
	}, http.StatusCreated)
	types := conversationTypes(env.expect(bob, http.MethodGet, "/api/chats", nil, http.StatusOK))
	if types[directID.String()] != "direct" || types[groupID.String()] != "group" || len(types) != 2 {
		t.Fatalf("bob's conversations = %v", types)
	}
}

// createTestGroup creates a group owned by admin and returns its ID.
func (env *integrationEnv) createTestGroup(admin uuid.UUID, members ...uuid.UUID) uuid.UUID {
	env.t.Helper()
	groupID := uuid.New()
	ids := make([]string, 0, len(members))
	for _, id := range members {
		ids = append(ids, id.String())
	}
	env.expect(admin, http.MethodPost, "/api/groups", createGroupRequest{
		ChatID:      groupID.String(),
		MemberIDs:   ids,
		WrappedKeys: testWrappedKeys(append([]uuid.UUID{admin}, members...)...),
		Info:        testGroupInfo(),
	}, http.StatusCreated)
	return groupID
}

func TestIntegrationGroupInfoEditing(t *testing.T) {
	env := newIntegrationEnv(t)
	alice, bob, mallory := env.createUser("alice"), env.createUser("bob"), env.createUser("mallory")
	env.befriend(alice, bob)
	groupID := env.createTestGroup(alice, bob)
	base := "/api/groups/" + groupID.String()

	info := testGroupInfo()
	env.expect(bob, http.MethodPut, base+"/info", updateGroupInfoRequest{ExpectedEpoch: 1, Info: info}, http.StatusForbidden)
	env.expect(mallory, http.MethodPut, base+"/info", updateGroupInfoRequest{ExpectedEpoch: 1, Info: info}, http.StatusNotFound)
	env.expect(alice, http.MethodPut, base+"/info", updateGroupInfoRequest{ExpectedEpoch: 2, Info: info}, http.StatusConflict)
	env.expect(alice, http.MethodPut, base+"/info", updateGroupInfoRequest{ExpectedEpoch: 1, Info: info}, http.StatusOK)

	stored := env.expect(bob, http.MethodGet, base, nil, http.StatusOK)["info"].(map[string]any)
	if stored["ciphertext"] != info.Ciphertext || stored["updated_by"] != alice.String() || stored["epoch"] != float64(1) {
		t.Fatalf("stored info = %v", stored)
	}
}
