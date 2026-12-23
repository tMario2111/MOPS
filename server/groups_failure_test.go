package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type mockStepKind int

const (
	stepBegin mockStepKind = iota
	stepQuery
	stepExec
	stepCommit
)

// mockStep is one database call on a handler's success path.
type mockStep struct {
	kind    mockStepKind
	pattern string
	rows    func() *sqlmock.Rows
	// failStatus is the response status when this call fails. It defaults to 500.
	failStatus int
}

func beginStep() mockStep  { return mockStep{kind: stepBegin} }
func commitStep() mockStep { return mockStep{kind: stepCommit} }

func queryStep(pattern string, rows func() *sqlmock.Rows) mockStep {
	return mockStep{kind: stepQuery, pattern: pattern, rows: rows}
}

func execStep(pattern string) mockStep { return mockStep{kind: stepExec, pattern: pattern} }

var errInjected = errors.New("injected database failure")

func (s mockStep) expect(mock sqlmock.Sqlmock, fail bool) {
	switch s.kind {
	case stepBegin:
		if fail {
			mock.ExpectBegin().WillReturnError(errInjected)
		} else {
			mock.ExpectBegin()
		}
	case stepCommit:
		if fail {
			mock.ExpectCommit().WillReturnError(errInjected)
		} else {
			mock.ExpectCommit()
		}
	case stepQuery:
		if fail {
			mock.ExpectQuery(s.pattern).WillReturnError(errInjected)
		} else {
			mock.ExpectQuery(s.pattern).WillReturnRows(s.rows())
		}
	case stepExec:
		if fail {
			mock.ExpectExec(s.pattern).WillReturnError(errInjected)
		} else {
			mock.ExpectExec(s.pattern).WillReturnResult(sqlmock.NewResult(0, 1))
		}
	}
}

type groupFailureScenario struct {
	name    string
	handler func(*groupsHandler) gin.HandlerFunc
	method  string
	path    string
	body    string
	user    uuid.UUID
	params  []gin.Param
	steps   []mockStep
}

// runFailureScenario fails each database call of the scenario in turn and
// checks that the handler reports the failure and rolls back.
func runFailureScenario(t *testing.T, scenario groupFailureScenario) {
	t.Helper()
	for failAt := range scenario.steps {
		t.Run(fmt.Sprintf("%s/step %d", scenario.name, failAt), func(t *testing.T) {
			handler, mock := newSQLMockGroupsHandler(t)
			inTransaction := false
			for i, step := range scenario.steps[:failAt+1] {
				step.expect(mock, i == failAt)
				if step.kind == stepBegin && i != failAt {
					inTransaction = true
				}
			}
			failed := scenario.steps[failAt]
			// A failed commit already ends the transaction.
			if inTransaction && failed.kind != stepCommit {
				mock.ExpectRollback()
			}
			want := failed.failStatus
			if want == 0 {
				want = http.StatusInternalServerError
			}
			recorder := callGroupHandler(
				t, scenario.handler(handler), scenario.method, scenario.path, scenario.body,
				scenario.user, scenario.params...,
			)
			if recorder.Code != want {
				t.Fatalf("status = %d, want %d, response = %s", recorder.Code, want, recorder.Body.String())
			}
		})
	}
}

func countRows(n int) func() *sqlmock.Rows {
	return func() *sqlmock.Rows { return sqlmock.NewRows([]string{"count"}).AddRow(n) }
}

func idRows(n int) func() *sqlmock.Rows {
	return func() *sqlmock.Rows {
		rows := sqlmock.NewRows([]string{"id"})
		for i := 1; i <= n; i++ {
			rows.AddRow(i)
		}
		return rows
	}
}

func TestGroupHandlersReportDatabaseFailures(t *testing.T) {
	admin, member, invitee, chatID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	chatParam := gin.Param{Key: "id", Value: chatID.String()}
	chat := func(epoch int, rotation bool) func() *sqlmock.Rows {
		return func() *sqlmock.Rows { return groupChatRow(chatID, admin, epoch, rotation) }
	}
	membership := func(userID uuid.UUID, role string) func() *sqlmock.Rows {
		return func() *sqlmock.Rows { return groupMemberRow(chatID, userID, role, 1) }
	}
	active := func(ids ...uuid.UUID) func() *sqlmock.Rows {
		return func() *sqlmock.Rows { return activeMemberRows(ids...) }
	}
	lockChat := func(epoch int, rotation bool) mockStep {
		return queryStep(`SELECT .* FROM "chats"`, chat(epoch, rotation))
	}
	memberOf := func(userID uuid.UUID, role string) mockStep {
		return queryStep(`SELECT .* FROM "chat_members"`, membership(userID, role))
	}
	activeMembers := func(ids ...uuid.UUID) mockStep {
		return queryStep(`SELECT "chat_member"."user_id"`, active(ids...))
	}

	createBody := mustJSON(t, createGroupRequest{
		ChatID:      chatID.String(),
		MemberIDs:   []string{member.String()},
		WrappedKeys: wrappedKeysFor(admin, member),
		Info:        validGroupInfo(),
	})
	insertChat := queryStep(`INSERT INTO "chats"`, func() *sqlmock.Rows {
		return sqlmock.NewRows([]string{"rotation_required"}).AddRow(false)
	})
	insertChat.failStatus = http.StatusConflict

	scenarios := []groupFailureScenario{
		{
			name: "create", handler: func(h *groupsHandler) gin.HandlerFunc { return h.create },
			method: http.MethodPost, path: "/api/groups", body: createBody, user: admin,
			steps: []mockStep{
				beginStep(),
				queryStep(`SELECT count\(\*\) FROM "users"`, countRows(1)),
				insertChat,
				queryStep(`INSERT INTO "chat_members"`, idRows(2)),
				queryStep(`INSERT INTO "chat_epoch_keys"`, idRows(2)),
				commitStep(),
			},
		},
		{
			name: "get", handler: func(h *groupsHandler) gin.HandlerFunc { return h.get },
			method: http.MethodGet, path: "/", user: admin, params: []gin.Param{chatParam},
			steps: []mockStep{
				lockChat(1, false),
				memberOf(admin, groupRoleAdmin),
				queryStep(`FROM chat_members AS m`, nil),
			},
		},
		{
			name: "update info", handler: func(h *groupsHandler) gin.HandlerFunc { return h.updateInfo },
			method: http.MethodPut, path: "/", body: groupInfoBody(t, 2), user: admin, params: []gin.Param{chatParam},
			steps: []mockStep{
				beginStep(),
				lockChat(2, false),
				memberOf(admin, groupRoleAdmin),
				execStep(`UPDATE "chats"`),
				activeMembers(admin, member),
				commitStep(),
			},
		},
		{
			name: "add members", handler: func(h *groupsHandler) gin.HandlerFunc { return h.addMembers },
			method: http.MethodPost, path: "/", user: admin, params: []gin.Param{chatParam},
			body: epochChangeBody(t, 2, []uuid.UUID{invitee}, admin, member, invitee),
			steps: []mockStep{
				beginStep(),
				lockChat(2, false),
				memberOf(admin, groupRoleAdmin),
				activeMembers(admin, member),
				queryStep(`SELECT count\(\*\) FROM "users"`, countRows(1)),
				queryStep(`INSERT INTO "chat_epoch_keys"`, idRows(3)),
				execStep(`UPDATE "chats"`),
				queryStep(`INSERT INTO "chat_members"`, idRows(1)),
				commitStep(),
			},
		},
		{
			name: "remove member", handler: func(h *groupsHandler) gin.HandlerFunc { return h.removeMember },
			method: http.MethodDelete, path: "/", user: admin, body: epochChangeBody(t, 1, nil, admin, member),
			params: []gin.Param{chatParam, {Key: "userId", Value: invitee.String()}},
			steps: []mockStep{
				beginStep(),
				lockChat(1, false),
				memberOf(admin, groupRoleAdmin),
				activeMembers(admin, member, invitee),
				execStep(`UPDATE "chat_members"`),
				queryStep(`INSERT INTO "chat_epoch_keys"`, idRows(2)),
				execStep(`UPDATE "chats"`),
				commitStep(),
			},
		},
		{
			name: "leave", handler: func(h *groupsHandler) gin.HandlerFunc { return h.leave },
			method: http.MethodPost, path: "/", user: admin, params: []gin.Param{chatParam},
			steps: []mockStep{
				beginStep(),
				lockChat(1, false),
				memberOf(admin, groupRoleAdmin),
				activeMembers(admin, member),
				execStep(`UPDATE "chat_members"`),
				execStep(`UPDATE "chats"`),
				queryStep(`SELECT count\(\*\) FROM "chat_members"`, countRows(0)),
				execStep(`UPDATE chat_members SET role = 'admin'`),
				commitStep(),
			},
		},
		{
			name: "rotate", handler: func(h *groupsHandler) gin.HandlerFunc { return h.rotate },
			method: http.MethodPost, path: "/", user: member, params: []gin.Param{chatParam},
			body: epochChangeBody(t, 2, nil, admin, member),
			steps: []mockStep{
				beginStep(),
				lockChat(2, true),
				memberOf(member, groupRoleMember),
				activeMembers(admin, member),
				queryStep(`INSERT INTO "chat_epoch_keys"`, idRows(2)),
				execStep(`UPDATE "chats"`),
				commitStep(),
			},
		},
		{
			name: "key", handler: func(h *groupsHandler) gin.HandlerFunc { return h.getEpochKey },
			method: http.MethodGet, path: "/", user: admin, params: []gin.Param{chatParam},
			steps: []mockStep{
				lockChat(1, false),
				memberOf(admin, groupRoleAdmin),
				queryStep(`SELECT .* FROM "chat_epoch_keys"`, nil),
			},
		},
		{
			name: "messages", handler: func(h *groupsHandler) gin.HandlerFunc { return h.listMessages },
			method: http.MethodGet, path: "/", user: admin, params: []gin.Param{chatParam},
			steps: []mockStep{
				lockChat(1, false),
				memberOf(admin, groupRoleAdmin),
				queryStep(`SELECT .* FROM "messages"`, nil),
			},
		},
		{
			name: "send", handler: func(h *groupsHandler) gin.HandlerFunc { return h.sendMessage },
			method: http.MethodPost, path: "/", body: groupMessageBody(t, 2), user: admin, params: []gin.Param{chatParam},
			steps: []mockStep{
				beginStep(),
				lockChat(2, false),
				memberOf(admin, groupRoleAdmin),
				activeMembers(admin, member),
				queryStep(`SELECT COALESCE\(MAX\(server_seq\), 0\)`, func() *sqlmock.Rows {
					return sqlmock.NewRows([]string{"coalesce"}).AddRow(int64(0))
				}),
				execStep(`INSERT INTO "messages"`),
				commitStep(),
			},
		},
	}
	for _, scenario := range scenarios {
		runFailureScenario(t, scenario)
	}
}

func TestGroupHandlersRejectMalformedRequests(t *testing.T) {
	user, other, chatID := uuid.New(), uuid.New(), uuid.New()
	chatParam := gin.Param{Key: "id", Value: chatID.String()}
	badChat := gin.Param{Key: "id", Value: "not-a-uuid"}
	badInfo := validGroupInfo()
	badInfo.Nonce = "short"

	cases := []struct {
		name    string
		handler func(*groupsHandler) gin.HandlerFunc
		body    string
		params  []gin.Param
	}{
		{"create: body", func(h *groupsHandler) gin.HandlerFunc { return h.create }, "{", nil},
		{"create: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.create },
			mustJSON(t, createGroupRequest{ChatID: uuid.Nil.String()}), nil},
		{"create: invitees", func(h *groupsHandler) gin.HandlerFunc { return h.create },
			mustJSON(t, createGroupRequest{ChatID: chatID.String(), MemberIDs: []string{user.String()}}), nil},
		{"create: keys", func(h *groupsHandler) gin.HandlerFunc { return h.create },
			mustJSON(t, createGroupRequest{
				ChatID: chatID.String(), MemberIDs: []string{other.String()}, WrappedKeys: wrappedKeysFor(user),
			}), nil},
		{"create: info", func(h *groupsHandler) gin.HandlerFunc { return h.create },
			mustJSON(t, createGroupRequest{
				ChatID: chatID.String(), MemberIDs: []string{other.String()},
				WrappedKeys: wrappedKeysFor(user, other), Info: badInfo,
			}), nil},
		{"get: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.get }, "", []gin.Param{badChat}},
		{"update info: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.updateInfo }, "{}", []gin.Param{badChat}},
		{"update info: body", func(h *groupsHandler) gin.HandlerFunc { return h.updateInfo }, "{", []gin.Param{chatParam}},
		{"update info: info", func(h *groupsHandler) gin.HandlerFunc { return h.updateInfo },
			mustJSON(t, updateGroupInfoRequest{ExpectedEpoch: 1, Info: badInfo}), []gin.Param{chatParam}},
		{"add members: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.addMembers }, "{}", []gin.Param{badChat}},
		{"add members: body", func(h *groupsHandler) gin.HandlerFunc { return h.addMembers }, "{", []gin.Param{chatParam}},
		{"add members: invitees", func(h *groupsHandler) gin.HandlerFunc { return h.addMembers },
			epochChangeBody(t, 1, nil, user), []gin.Param{chatParam}},
		{"remove: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.removeMember }, "{}",
			[]gin.Param{badChat, {Key: "userId", Value: other.String()}}},
		{"remove: member id", func(h *groupsHandler) gin.HandlerFunc { return h.removeMember }, "{}",
			[]gin.Param{chatParam, {Key: "userId", Value: "nobody"}}},
		{"remove: body", func(h *groupsHandler) gin.HandlerFunc { return h.removeMember }, "{",
			[]gin.Param{chatParam, {Key: "userId", Value: other.String()}}},
		{"leave: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.leave }, "", []gin.Param{badChat}},
		{"rotate: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.rotate }, "{}", []gin.Param{badChat}},
		{"rotate: body", func(h *groupsHandler) gin.HandlerFunc { return h.rotate }, "{", []gin.Param{chatParam}},
		{"key: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.getEpochKey }, "", []gin.Param{badChat}},
		{"messages: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.listMessages }, "", []gin.Param{badChat}},
		{"send: chat id", func(h *groupsHandler) gin.HandlerFunc { return h.sendMessage }, "{}", []gin.Param{badChat}},
		{"send: body", func(h *groupsHandler) gin.HandlerFunc { return h.sendMessage }, "{", []gin.Param{chatParam}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// No database calls are expected: the request is refused first.
			handler, _ := newSQLMockGroupsHandler(t)
			recorder := callGroupHandler(t, tc.handler(handler), http.MethodPost, "/", tc.body, user, tc.params...)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestGroupKeyRejectsInvalidAndMissingEpochs(t *testing.T) {
	userID, chatID := uuid.New(), uuid.New()
	for _, epoch := range []string{"abc", "0", "4"} {
		t.Run("epoch "+epoch, func(t *testing.T) {
			handler, mock := newSQLMockGroupsHandler(t)
			mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, userID, 3, false))
			mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, userID, groupRoleAdmin, 1))
			recorder := callGroupHandler(
				t, handler.getEpochKey, http.MethodGet, "/?epoch="+epoch, "", userID,
				gin.Param{Key: "id", Value: chatID.String()},
			)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d", recorder.Code)
			}
		})
	}

	handler, mock := newSQLMockGroupsHandler(t)
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, userID, 3, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, userID, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT .* FROM "chat_epoch_keys"`).WillReturnError(sql.ErrNoRows)
	recorder := callGroupHandler(
		t, handler.getEpochKey, http.MethodGet, "/", "", userID, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("missing key status = %d", recorder.Code)
	}
}

func TestGroupEndpointsHideUnknownGroups(t *testing.T) {
	userID, chatID := uuid.New(), uuid.New()
	handler, mock := newSQLMockGroupsHandler(t)
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(sqlmock.NewRows(groupChatColumns))
	recorder := callGroupHandler(
		t, handler.get, http.MethodGet, "/", "", userID, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d", recorder.Code)
	}
}

func TestRemoveGroupMemberRequiresAnActiveMember(t *testing.T) {
	handler, mock := newSQLMockGroupsHandler(t)
	admin, member, stranger, chatID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, admin, 1, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(admin, member))
	mock.ExpectRollback()
	recorder := callGroupHandler(
		t, handler.removeMember, http.MethodDelete, "/", epochChangeBody(t, 1, nil, admin, member), admin,
		gin.Param{Key: "id", Value: chatID.String()}, gin.Param{Key: "userId", Value: stranger.String()},
	)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func TestAddGroupMembersRejectsNonFriendsAndFullGroups(t *testing.T) {
	admin, member, invitee := uuid.New(), uuid.New(), uuid.New()
	handler, mock := newSQLMockGroupsHandler(t)
	chatID := uuid.New()
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, admin, 2, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(admin, member))
	mock.ExpectQuery(`SELECT count\(\*\) FROM "users"`).WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
	mock.ExpectRollback()
	recorder := callGroupHandler(
		t, handler.addMembers, http.MethodPost, "/", epochChangeBody(t, 2, []uuid.UUID{invitee}, admin, member, invitee),
		admin, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("non-friend status = %d, response = %s", recorder.Code, recorder.Body.String())
	}

	handler, mock = newSQLMockGroupsHandler(t)
	full := make([]uuid.UUID, maxGroupMembers)
	full[0] = admin
	for i := 1; i < len(full); i++ {
		full[i] = uuid.New()
	}
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT .* FROM "chats"`).WillReturnRows(groupChatRow(chatID, admin, 2, false))
	mock.ExpectQuery(`SELECT .* FROM "chat_members"`).WillReturnRows(groupMemberRow(chatID, admin, groupRoleAdmin, 1))
	mock.ExpectQuery(`SELECT "chat_member"."user_id"`).WillReturnRows(activeMemberRows(full...))
	mock.ExpectRollback()
	recorder = callGroupHandler(
		t, handler.addMembers, http.MethodPost, "/", epochChangeBody(t, 2, []uuid.UUID{invitee}, admin, invitee),
		admin, gin.Param{Key: "id", Value: chatID.String()},
	)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("full group status = %d, response = %s", recorder.Code, recorder.Body.String())
	}
}

func TestGroupInfoFromColumnsNeedsEveryColumn(t *testing.T) {
	text, epoch, updatedBy := "x", 1, uuid.New()
	if info := groupInfoFromColumns(&text, &text, &text, &epoch, &updatedBy); info == nil {
		t.Fatal("complete info dropped")
	}
	if info := groupInfoFromColumns(&text, nil, &text, &epoch, &updatedBy); info != nil {
		t.Fatalf("partial info returned: %+v", info)
	}
	// Info whose signer is gone is still returned, without a signer.
	if info := groupInfoFromColumns(&text, &text, &text, &epoch, nil); info == nil || info.UpdatedBy != nil {
		t.Fatalf("info without a signer = %+v", info)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode body: %v", err)
	}
	return string(body)
}
