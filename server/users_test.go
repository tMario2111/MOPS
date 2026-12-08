package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"strings"
)

func TestNormalizeSearchQuery(t *testing.T) {
	valid := map[string]string{
		"  Mario ":  "mario",
		"ab":        "ab",
		"user_name": "user_name",
		"_a":        "_a",
		"abc123":    "abc123",
	}
	for raw, expected := range valid {
		got, err := normalizeSearchQuery(raw)
		if err != nil {
			t.Fatalf("normalizeSearchQuery(%q) returned error: %v", raw, err)
		}
		if got != expected {
			t.Fatalf("normalizeSearchQuery(%q) = %q, want %q", raw, got, expected)
		}
	}

	invalid := []string{
		"",
		"   ",
		"a",
		"bad name",
		"bad%",
		"bad-name",
		"name@example.com",
		string(make([]byte, maxSearchQueryLength+1)),
	}
	for _, raw := range invalid {
		if _, err := normalizeSearchQuery(raw); err == nil {
			t.Fatalf("normalizeSearchQuery(%q) succeeded, want error", raw)
		}
	}
}

func TestEscapeLikePattern(t *testing.T) {
	cases := map[string]string{
		"mario":    "mario",
		"a_b":      `a\_b`,
		"100%":     `100\%`,
		`back\sl`:  `back\\sl`,
		"__init__": `\_\_init\_\_`,
	}
	for input, expected := range cases {
		if got := escapeLikePattern(input); got != expected {
			t.Fatalf("escapeLikePattern(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestSearchRejectsInvalidQuery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := newUsersHandler(nil)

	for _, query := range []string{"", "a", "bad%25"} {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/users/search?q="+query, nil)
		c.Set("user_id", uuid.New())

		handler.search(c)

		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("query %q: status = %d, want %d", query, recorder.Code, http.StatusBadRequest)
		}
	}
}

func TestNormalizeEmailQuery(t *testing.T) {
	if got, err := normalizeEmailQuery("  Dave@Example.TEST "); err != nil || got != "dave@example.test" {
		t.Fatalf("normalizeEmailQuery = %q, %v", got, err)
	}
	for _, query := range []string{"@example.test", "dave@", "a@b@c", "da ve@example.test", strings.Repeat("a", 250) + "@x.io"} {
		if _, err := normalizeEmailQuery(query); err == nil {
			t.Errorf("%q accepted", query)
		}
	}
}

func newSQLMockUsersHandler(t *testing.T) (*usersHandler, sqlmock.Sqlmock) {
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
	return newUsersHandler(db), mock
}

func TestSearchByEmailOnlyMatchesOptedInExactAddresses(t *testing.T) {
	handler, mock := newSQLMockUsersHandler(t)
	searcher, found := uuid.New(), uuid.New()
	mock.ExpectQuery(`SELECT u.id, u.username FROM users AS u WHERE \(u.email = 'dave@example.test'\) AND \(u.email_discoverable\) AND \(u.deleted_at IS NULL\) .*NOT EXISTS .*LIMIT 1`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "username"}).AddRow(found, "dave"))

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/users/search?q=Dave%40Example.test", nil)
	c.Set("user_id", searcher)
	handler.search(c)

	body := recorder.Body.String()
	if recorder.Code != http.StatusOK || !strings.Contains(body, `"username":"dave"`) || strings.Contains(body, "example.test") {
		t.Fatalf("status = %d, body = %s", recorder.Code, body)
	}
}

func TestSearchByEmailRejectsIncompleteAddresses(t *testing.T) {
	handler := newUsersHandler(nil)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/users/search?q=%40example.test", nil)
	c.Set("user_id", uuid.New())
	handler.search(c)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", recorder.Code)
	}
}

func TestSetDiscoverability(t *testing.T) {
	handler, mock := newSQLMockUsersHandler(t)
	userID := uuid.New()
	mock.ExpectExec(`UPDATE "users" AS "user" SET email_discoverable = TRUE WHERE \(id = '` + userID.String() + `' AND deleted_at IS NULL\)`).
		WillReturnResult(sqlmock.NewResult(0, 1))

	for _, tc := range []struct {
		body   string
		status int
	}{{`{}`, http.StatusBadRequest}, {`{"email_discoverable":"yes"}`, http.StatusBadRequest}, {`{"email_discoverable":true}`, http.StatusOK}} {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPut, "/api/users/me/discoverability", strings.NewReader(tc.body))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Set("user_id", userID)
		handler.setDiscoverability(c)
		if recorder.Code != tc.status {
			t.Fatalf("%s: status = %d, body = %s", tc.body, recorder.Code, recorder.Body.String())
		}
	}
}
