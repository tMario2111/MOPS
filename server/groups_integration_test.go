package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		createTables, ensureBlockUniqueIndex, ensureGroupSchema, ensureEmailDiscoverySchema,
		ensureUserSearchIndex,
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
	api.PUT("/users/me/discoverability", users.setDiscoverability)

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

func testEpochChange(expected int, members ...uuid.UUID) epochChangeRequest {
	return epochChangeRequest{ExpectedEpoch: expected, WrappedKeys: testWrappedKeys(members...), Info: testGroupInfo()}
}

func TestIntegrationGroupMemberManagement(t *testing.T) {
	env := newIntegrationEnv(t)
	alice, bob, carol := env.createUser("alice"), env.createUser("bob"), env.createUser("carol")
	dave, mallory := env.createUser("dave"), env.createUser("mallory")
	for _, friend := range []uuid.UUID{bob, carol, dave} {
		env.befriend(alice, friend)
	}
	env.befriend(bob, mallory)
	groupID := env.createTestGroup(alice, bob, carol)
	base := "/api/groups/" + groupID.String()
	env.expect(bob, http.MethodPost, base+"/messages", testMessage(1), http.StatusCreated)

	add := func(user uuid.UUID, expected int, ids []uuid.UUID, keys ...uuid.UUID) addGroupMembersRequest {
		raw := make([]string, 0, len(ids))
		for _, id := range ids {
			raw = append(raw, id.String())
		}
		return addGroupMembersRequest{epochChangeRequest: testEpochChange(expected, keys...), MemberIDs: raw}
	}

	// Only admins add, only their friends, with a key for every resulting member.
	env.expect(bob, http.MethodPost, base+"/members", add(bob, 1, []uuid.UUID{mallory}, alice, bob, carol, mallory), http.StatusForbidden)
	env.expect(alice, http.MethodPost, base+"/members", add(alice, 1, []uuid.UUID{mallory}, alice, bob, carol, mallory), http.StatusForbidden)
	env.expect(alice, http.MethodPost, base+"/members", add(alice, 1, []uuid.UUID{dave}, alice, bob, carol), http.StatusBadRequest)
	env.expect(alice, http.MethodPost, base+"/members", add(alice, 2, []uuid.UUID{dave}, alice, bob, carol, dave), http.StatusConflict)
	env.expect(alice, http.MethodPost, base+"/members", add(alice, 1, []uuid.UUID{bob}, alice, bob, carol), http.StatusBadRequest)
	added := env.expect(alice, http.MethodPost, base+"/members", add(alice, 1, []uuid.UUID{dave}, alice, bob, carol, dave), http.StatusOK)
	if added["current_epoch"] != float64(2) {
		t.Fatalf("epoch after adding = %v", added)
	}

	// The new member cannot read what was sent before they joined.
	if got := messageCount(env.expect(dave, http.MethodGet, base+"/messages", nil, http.StatusOK)); got != 0 {
		t.Fatalf("dave sees %d earlier messages", got)
	}
	env.expect(dave, http.MethodGet, base+"/key?epoch=1", nil, http.StatusForbidden)
	env.expect(dave, http.MethodGet, base+"/key?epoch=2", nil, http.StatusOK)
	env.expect(carol, http.MethodPost, base+"/messages", testMessage(1), http.StatusConflict)
	env.expect(carol, http.MethodPost, base+"/messages", testMessage(2), http.StatusCreated)

	// Removing a member rotates the key to the others only.
	env.expect(carol, http.MethodDelete, base+"/members/"+bob.String(), testEpochChange(2, alice, carol, dave), http.StatusForbidden)
	env.expect(alice, http.MethodDelete, base+"/members/"+bob.String(), testEpochChange(2, alice, bob, carol, dave), http.StatusBadRequest)
	env.expect(alice, http.MethodDelete, base+"/members/"+alice.String(), testEpochChange(2, bob, carol, dave), http.StatusBadRequest)
	env.expect(alice, http.MethodDelete, base+"/members/"+mallory.String(), testEpochChange(2, alice, bob, carol, dave), http.StatusNotFound)
	env.expect(alice, http.MethodDelete, base+"/members/"+bob.String(), testEpochChange(2, alice, carol, dave), http.StatusOK)

	env.expect(bob, http.MethodGet, base, nil, http.StatusNotFound)
	env.expect(bob, http.MethodGet, base+"/messages", nil, http.StatusNotFound)
	env.expect(bob, http.MethodGet, base+"/key?epoch=3", nil, http.StatusNotFound)
	env.expect(bob, http.MethodPost, base+"/messages", testMessage(3), http.StatusNotFound)
	if _, ok := conversationTypes(env.expect(bob, http.MethodGet, "/api/chats", nil, http.StatusOK))[groupID.String()]; ok {
		t.Fatal("bob still lists the group he was removed from")
	}
	env.expect(dave, http.MethodPost, base+"/messages", testMessage(3), http.StatusCreated)
	if got := messageCount(env.expect(dave, http.MethodGet, base+"/messages", nil, http.StatusOK)); got != 2 {
		t.Fatalf("dave sees %d messages, want 2", got)
	}
	detail := env.expect(alice, http.MethodGet, base, nil, http.StatusOK)
	if members, _ := detail["members"].([]any); len(members) != 3 {
		t.Fatalf("members after removal = %v", detail["members"])
	}
	if former, _ := detail["former_members"].([]any); len(former) != 1 {
		t.Fatalf("former members = %v", detail["former_members"])
	}

	// A removed member can be added again and starts from the new epoch.
	env.expect(alice, http.MethodPost, base+"/members", add(alice, 3, []uuid.UUID{bob}, alice, carol, dave, bob), http.StatusOK)
	if got := messageCount(env.expect(bob, http.MethodGet, base+"/messages", nil, http.StatusOK)); got != 0 {
		t.Fatalf("re-added bob sees %d messages", got)
	}
	if former, _ := env.expect(alice, http.MethodGet, base, nil, http.StatusOK)["former_members"].([]any); len(former) != 0 {
		t.Fatalf("former members after re-adding = %v", former)
	}
}

func memberRoles(result map[string]any) map[string]string {
	roles := map[string]string{}
	members, _ := result["members"].([]any)
	for _, raw := range members {
		item := raw.(map[string]any)
		roles[item["username"].(string)] = item["role"].(string)
	}
	return roles
}

func TestIntegrationLeavingAGroup(t *testing.T) {
	env := newIntegrationEnv(t)
	alice, bob, carol, dave := env.createUser("alice"), env.createUser("bob"),
		env.createUser("carol"), env.createUser("dave")
	for _, friend := range []uuid.UUID{bob, carol, dave} {
		env.befriend(alice, friend)
	}
	groupID := env.createTestGroup(alice, bob, carol)
	base := "/api/groups/" + groupID.String()
	env.expect(alice, http.MethodPost, base+"/members", addGroupMembersRequest{
		epochChangeRequest: testEpochChange(1, alice, bob, carol, dave), MemberIDs: []string{dave.String()},
	}, http.StatusOK)

	// Nothing needs rotating yet.
	env.expect(bob, http.MethodPost, base+"/rotate", testEpochChange(2, alice, bob, carol, dave), http.StatusConflict)

	// After a member leaves, sending waits for a remaining member to rotate.
	env.expect(carol, http.MethodPost, base+"/leave", nil, http.StatusNoContent)
	env.expect(carol, http.MethodGet, base, nil, http.StatusNotFound)
	env.expect(carol, http.MethodPost, base+"/leave", nil, http.StatusNotFound)
	if detail := env.expect(bob, http.MethodGet, base, nil, http.StatusOK); detail["rotation_required"] != true {
		t.Fatalf("rotation not required after leaving: %v", detail)
	}
	env.expect(bob, http.MethodPost, base+"/messages", testMessage(2), http.StatusConflict)
	env.expect(bob, http.MethodPost, base+"/rotate", testEpochChange(2, alice, bob, carol, dave), http.StatusBadRequest)
	env.expect(bob, http.MethodPost, base+"/rotate", testEpochChange(1, alice, bob, dave), http.StatusConflict)
	env.expect(carol, http.MethodPost, base+"/rotate", testEpochChange(2, alice, bob, dave), http.StatusNotFound)
	env.expect(bob, http.MethodPost, base+"/rotate", testEpochChange(2, alice, bob, dave), http.StatusOK)
	env.expect(dave, http.MethodPost, base+"/rotate", testEpochChange(3, alice, bob, dave), http.StatusConflict)
	env.expect(dave, http.MethodPost, base+"/messages", testMessage(3), http.StatusCreated)
	env.expect(carol, http.MethodGet, base+"/key?epoch=3", nil, http.StatusNotFound)

	// The last admin leaving promotes the longest-standing member.
	env.expect(alice, http.MethodPost, base+"/leave", nil, http.StatusNoContent)
	roles := memberRoles(env.expect(dave, http.MethodGet, base, nil, http.StatusOK))
	if len(roles) != 2 || roles["bob"] != groupRoleAdmin || roles["dave"] != groupRoleMember {
		t.Fatalf("roles after the admin left = %v", roles)
	}
	env.expect(dave, http.MethodPost, base+"/rotate", testEpochChange(3, bob, dave), http.StatusOK)
	env.expect(bob, http.MethodDelete, base+"/members/"+dave.String(), testEpochChange(4, bob), http.StatusOK)

	// The last member can leave too.
	env.expect(bob, http.MethodPost, base+"/leave", nil, http.StatusNoContent)
	env.expect(bob, http.MethodGet, base, nil, http.StatusNotFound)
}

func searchUsernames(result map[string]any) []string {
	var names []string
	users, _ := result["users"].([]any)
	for _, raw := range users {
		item := raw.(map[string]any)
		if _, leaked := item["email"]; leaked {
			panic("search results must not include emails")
		}
		names = append(names, item["username"].(string))
	}
	return names
}

func TestIntegrationEmailDiscoverability(t *testing.T) {
	env := newIntegrationEnv(t)
	alice, dave, erin := env.createUser("alice"), env.createUser("dave"), env.createUser("erin")
	search := func(query string) []string {
		return searchUsernames(env.expect(alice, http.MethodGet, "/api/users/search?q="+url.QueryEscape(query), nil, http.StatusOK))
	}

	// Accounts are hidden until their owner opts in.
	if got := search("dave@example.test"); len(got) != 0 {
		t.Fatalf("hidden account found: %v", got)
	}
	env.expect(dave, http.MethodPut, "/api/users/me/discoverability", map[string]any{}, http.StatusBadRequest)
	env.expect(dave, http.MethodPut, "/api/users/me/discoverability", map[string]any{"email_discoverable": true}, http.StatusOK)
	if got := search("  Dave@Example.TEST "); len(got) != 1 || got[0] != "dave" {
		t.Fatalf("exact email search = %v", got)
	}
	// Only exact addresses match, never parts of one.
	for _, partial := range []string{"dave@example", "ave@example.test", "@example.test"} {
		code, result := env.call(alice, http.MethodGet, "/api/users/search?q="+url.QueryEscape(partial), nil)
		if code == http.StatusOK && len(searchUsernames(result)) != 0 {
			t.Fatalf("partial email %q matched %v", partial, result)
		}
	}
	if got := search("erin@example.test"); len(got) != 0 {
		t.Fatalf("erin did not opt in but was found: %v", got)
	}
	// People cannot find themselves, and blocks hide accounts both ways.
	env.expect(erin, http.MethodPut, "/api/users/me/discoverability", map[string]any{"email_discoverable": true}, http.StatusOK)
	if got := searchUsernames(env.expect(erin, http.MethodGet, "/api/users/search?q=erin%40example.test", nil, http.StatusOK)); len(got) != 0 {
		t.Fatalf("self search = %v", got)
	}
	if _, err := env.db.NewInsert().Model(&Block{BlockerID: dave, BlockedID: alice, CreatedAt: time.Now().UTC()}).
		Exec(context.Background()); err != nil {
		t.Fatalf("block: %v", err)
	}
	if got := search("dave@example.test"); len(got) != 0 {
		t.Fatalf("blocked account found: %v", got)
	}
	// Turning it off hides the account again.
	env.expect(erin, http.MethodPut, "/api/users/me/discoverability", map[string]any{"email_discoverable": false}, http.StatusOK)
	if got := search("erin@example.test"); len(got) != 0 {
		t.Fatalf("account found after opting out: %v", got)
	}
}
