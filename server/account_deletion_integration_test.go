package main

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

func (env *integrationEnv) count(query string, args ...any) int {
	env.t.Helper()
	var count int
	if err := env.db.NewRaw(query, args...).Scan(context.Background(), &count); err != nil {
		env.t.Fatalf("count %q: %v", query, err)
	}
	return count
}

func (env *integrationEnv) loadUser(id uuid.UUID) User {
	env.t.Helper()
	var user User
	if err := env.db.NewSelect().Model(&user).Where("id = ?", id).Scan(context.Background()); err != nil {
		env.t.Fatalf("load user: %v", err)
	}
	return user
}

func TestIntegrationAccountDeletion(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	alice, bob, carol, dave := env.createUser("alice"), env.createUser("bob"),
		env.createUser("carol"), env.createUser("dave")
	for _, friend := range []uuid.UUID{bob, carol} {
		env.befriend(alice, friend)
	}
	env.befriend(bob, carol)

	// A direct conversation with messages from both sides.
	directID := uuid.New()
	direct := "/api/chats/" + directID.String()
	env.expect(alice, http.MethodPost, "/api/chats/direct", createDirectChatRequest{
		PeerID: bob.String(), ChatID: directID.String(), WrappedKeys: testWrappedKeys(alice, bob),
	}, http.StatusCreated)
	env.expect(alice, http.MethodPost, direct+"/messages", testMessage(1), http.StatusCreated)
	env.expect(bob, http.MethodPost, direct+"/messages", testMessage(1), http.StatusCreated)

	// A group Alice created and administers, with messages from her and Bob.
	shared := env.createTestGroup(alice, bob, carol)
	sharedPath := "/api/groups/" + shared.String()
	env.expect(alice, http.MethodPost, sharedPath+"/messages", testMessage(1), http.StatusCreated)
	env.expect(bob, http.MethodPost, sharedPath+"/messages", testMessage(1), http.StatusCreated)
	// A group Bob administers and Alice is a member of.
	bobsGroup := env.createTestGroup(bob, alice, carol)
	// A group only Alice is left in.
	lonely := env.createTestGroup(alice, bob)
	env.expect(bob, http.MethodPost, "/api/groups/"+lonely.String()+"/messages", testMessage(1), http.StatusCreated)
	env.expect(bob, http.MethodPost, "/api/groups/"+lonely.String()+"/leave", nil, http.StatusNoContent)

	// A block, a pending friend request and an audit log entry.
	now := time.Now().UTC()
	if _, err := env.db.NewInsert().Model(&Block{BlockerID: alice, BlockedID: dave, CreatedAt: now}).Exec(ctx); err != nil {
		t.Fatalf("block: %v", err)
	}
	first, second := sortUUIDs(alice, dave)
	if _, err := env.db.NewInsert().Model(&Friendship{
		UserAID: first, UserBID: second, Status: "pending", InitiatedBy: dave, CreatedAt: now,
	}).Exec(ctx); err != nil {
		t.Fatalf("friend request: %v", err)
	}
	if _, err := env.db.NewInsert().Model(&AdminAuditLog{AdminID: &alice, Action: "test", CreatedAt: now}).Exec(ctx); err != nil {
		t.Fatalf("audit log: %v", err)
	}

	// A password change after the proof makes the deletion fail.
	user := env.loadUser(alice)
	stale := user
	stale.OpaqueRecord = "an older record"
	if _, err := deleteAccount(ctx, env.db, stale); !errors.Is(err, errAccountChanged) {
		t.Fatalf("deletion with a stale record = %v, want errAccountChanged", err)
	}

	deletion, err := deleteAccount(ctx, env.db, user)
	if err != nil {
		t.Fatalf("delete account: %v", err)
	}
	if len(deletion.directChats) != 1 || deletion.directChats[0] != directID {
		t.Fatalf("deleted direct chats = %v", deletion.directChats)
	}
	if got := deletion.notify[directID]; len(got) != 1 || got[0] != bob {
		t.Fatalf("direct chat notifications = %v", got)
	}
	if got := deletion.notify[shared]; len(got) != 2 {
		t.Fatalf("shared group notifications = %v", got)
	}
	if _, notified := deletion.notify[lonely]; notified {
		t.Fatal("the deleted group was notified")
	}

	// Nothing that refers to Alice is left.
	for _, query := range []string{
		`SELECT count(*) FROM users WHERE id = ?0`,
		`SELECT count(*) FROM messages WHERE sender_id = ?0`,
		`SELECT count(*) FROM chat_members WHERE user_id = ?0`,
		`SELECT count(*) FROM chat_epoch_keys WHERE user_id = ?0`,
		`SELECT count(*) FROM friendships WHERE user_a_id = ?0 OR user_b_id = ?0`,
		`SELECT count(*) FROM blocks WHERE blocker_id = ?0 OR blocked_id = ?0`,
		`SELECT count(*) FROM chats WHERE created_by = ?0 OR info_updated_by = ?0`,
		`SELECT count(*) FROM admin_audit_log WHERE admin_id = ?0`,
	} {
		if got := env.count(query, alice); got != 0 {
			t.Fatalf("%s = %d, want 0", query, got)
		}
	}
	if got := env.count(`SELECT count(*) FROM admin_audit_log`); got != 1 {
		t.Fatalf("audit log entries = %d, want 1", got)
	}

	// The direct conversation is gone with Bob's messages, and so is the
	// group only Alice was left in.
	for _, chatID := range []uuid.UUID{directID, lonely} {
		if got := env.count(`SELECT count(*) FROM chats WHERE id = ?`, chatID); got != 0 {
			t.Fatalf("chat %s was kept", chatID)
		}
		if got := env.count(`SELECT count(*) FROM messages WHERE chat_id = ?`, chatID); got != 0 {
			t.Fatalf("messages of chat %s were kept", chatID)
		}
	}
	env.expect(bob, http.MethodGet, direct+"/messages", nil, http.StatusNotFound)

	// The shared group keeps Bob's message, has an admin again, and waits for
	// a new key. Its info lost its signer until the rotation signs it again.
	detail := env.expect(bob, http.MethodGet, sharedPath, nil, http.StatusOK)
	if detail["rotation_required"] != true || detail["info"].(map[string]any)["updated_by"] != nil {
		t.Fatalf("shared group after the deletion = %v", detail)
	}
	if got := messageCount(env.expect(bob, http.MethodGet, sharedPath+"/messages", nil, http.StatusOK)); got != 1 {
		t.Fatalf("shared group messages = %d, want 1", got)
	}
	if roles := memberRoles(detail); len(roles) != 2 || roles["bob"] != groupRoleAdmin || roles["carol"] != groupRoleMember {
		t.Fatalf("shared group roles = %v", roles)
	}
	env.expect(carol, http.MethodPost, sharedPath+"/rotate", testEpochChange(1, bob, carol), http.StatusOK)
	info := env.expect(bob, http.MethodGet, sharedPath, nil, http.StatusOK)["info"].(map[string]any)
	if info["updated_by"] != carol.String() {
		t.Fatalf("info after the rotation = %v", info)
	}

	// Bob's group keeps its signed info and admin, and also needs a new key.
	bobs := env.expect(carol, http.MethodGet, "/api/groups/"+bobsGroup.String(), nil, http.StatusOK)
	if bobs["rotation_required"] != true || bobs["info"].(map[string]any)["updated_by"] != bob.String() {
		t.Fatalf("Bob's group after the deletion = %v", bobs)
	}
	if roles := memberRoles(bobs); len(roles) != 2 || roles["bob"] != groupRoleAdmin {
		t.Fatalf("Bob's group roles = %v", roles)
	}

	// Other accounts are untouched, and the username can be used again.
	if got := env.count(`SELECT count(*) FROM friendships WHERE status = 'accepted'`); got != 1 {
		t.Fatalf("remaining friendships = %d, want 1", got)
	}
	env.createUser("alice")
}
