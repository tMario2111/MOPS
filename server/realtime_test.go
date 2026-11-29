package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const testClientOrigin = "http://localhost:5173"

func newRealtimeTestServer(t *testing.T) (*realtimeHub, *badgerStore, *httptest.Server) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	hub := newRealtimeHub()
	store := newTestBadgerStore(t)
	auth := &authHandler{state: store, hub: hub}

	router := gin.New()
	protected := router.Group("/api", requireSession(store))
	protected.GET("/ws", serveRealtime(hub, store, testClientOrigin))
	protected.POST("/auth/logout", auth.logout)
	protected.POST("/auth/logout-all", auth.logoutAll)

	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return hub, store, server
}

func dialRealtime(server *httptest.Server, token, origin string) (*websocket.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	header := http.Header{}
	if token != "" {
		header.Set("Cookie", sessionCookieName+"="+token)
	}
	header.Set("Origin", origin)
	return websocket.Dial(ctx, server.URL+"/api/ws", &websocket.DialOptions{HTTPHeader: header})
}

// connectRealtimeClient signs a user in and returns once the hub knows the connection.
func connectRealtimeClient(
	t *testing.T,
	hub *realtimeHub,
	store *badgerStore,
	server *httptest.Server,
	userID uuid.UUID,
) (*websocket.Conn, string) {
	t.Helper()
	token, _, err := newSession(store, userID)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	before := connectionCount(hub, userID)
	conn, _, err := dialRealtime(server, token, testClientOrigin)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })

	deadline := time.Now().Add(5 * time.Second)
	for connectionCount(hub, userID) <= before {
		if time.Now().After(deadline) {
			t.Fatal("connection was not registered")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return conn, token
}

func connectionCount(hub *realtimeHub, userID uuid.UUID) int {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	return len(hub.clients[userID])
}

func readRealtime(conn *websocket.Conn) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, payload, err := conn.Read(ctx)
	return payload, err
}

func postWithSession(t *testing.T, server *httptest.Server, path, token string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, server.URL+path, nil)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("post %s: %v", path, err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("post %s: status = %d", path, response.StatusCode)
	}
}

func TestRealtimeRejectsMissingSessionAndForeignOrigin(t *testing.T) {
	_, store, server := newRealtimeTestServer(t)
	token, _, err := newSession(store, uuid.New())
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	tests := []struct {
		name, token, origin string
		status              int
	}{
		{name: "no session", origin: testClientOrigin, status: http.StatusUnauthorized},
		{name: "unknown session", token: "unknown", origin: testClientOrigin, status: http.StatusUnauthorized},
		{name: "foreign origin", token: token, origin: "http://evil.example", status: http.StatusForbidden},
		{name: "wrong scheme", token: token, origin: "https://localhost:5173", status: http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn, response, err := dialRealtime(server, test.token, test.origin)
			if err == nil {
				_ = conn.CloseNow()
				t.Fatal("handshake was accepted")
			}
			if response == nil || response.StatusCode != test.status {
				t.Fatalf("response = %v, want status %d (%v)", response, test.status, err)
			}
		})
	}
}

func TestRealtimeDeliversOnlyToAddressedUsers(t *testing.T) {
	hub, store, server := newRealtimeTestServer(t)
	recipient, other := uuid.New(), uuid.New()
	first, _ := connectRealtimeClient(t, hub, store, server, recipient)
	second, _ := connectRealtimeClient(t, hub, store, server, recipient)
	bystander, _ := connectRealtimeClient(t, hub, store, server, other)

	hub.publish(realtimeMessageEvent{Type: "message", ChatID: "for-recipient"}, recipient)
	hub.publish(realtimeMessageEvent{Type: "message", ChatID: "for-other"}, other)

	expect := func(conn *websocket.Conn, chatID string) {
		t.Helper()
		payload, err := readRealtime(conn)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var event realtimeMessageEvent
		if err := json.Unmarshal(payload, &event); err != nil || event.ChatID != chatID {
			t.Fatalf("event = %s (%v), want chat %s", payload, err, chatID)
		}
	}
	expect(first, "for-recipient")
	expect(second, "for-recipient")
	expect(bystander, "for-other")
}

func TestLogoutClosesOnlyThatSessionsConnections(t *testing.T) {
	hub, store, server := newRealtimeTestServer(t)
	userID := uuid.New()
	loggedOut, token := connectRealtimeClient(t, hub, store, server, userID)
	remaining, otherToken := connectRealtimeClient(t, hub, store, server, userID)

	postWithSession(t, server, "/api/auth/logout", token)
	if _, err := readRealtime(loggedOut); websocket.CloseStatus(err) != realtimeStatusSessionEnded {
		t.Fatalf("close error = %v", err)
	}

	hub.publish(realtimeMessageEvent{Type: "message", ChatID: "still-here"}, userID)
	if payload, err := readRealtime(remaining); err != nil || !strings.Contains(string(payload), "still-here") {
		t.Fatalf("other session: %s %v", payload, err)
	}

	postWithSession(t, server, "/api/auth/logout-all", otherToken)
	if _, err := readRealtime(remaining); websocket.CloseStatus(err) != realtimeStatusSessionEnded {
		t.Fatalf("close error = %v", err)
	}
}

func TestRealtimeDoesNotDeliverAfterSessionEnds(t *testing.T) {
	hub, store, server := newRealtimeTestServer(t)
	userID := uuid.New()
	conn, token := connectRealtimeClient(t, hub, store, server, userID)
	if err := store.revokeSession(token); err != nil {
		t.Fatalf("revoke session: %v", err)
	}

	hub.publish(realtimeMessageEvent{Type: "message", ChatID: "secret"}, userID)

	payload, err := readRealtime(conn)
	var closeError websocket.CloseError
	if !errors.As(err, &closeError) || closeError.Code != realtimeStatusSessionEnded {
		t.Fatalf("payload = %s, error = %v", payload, err)
	}
}

func TestRealtimeHubLimitsConnectionsAndDropsSlowClients(t *testing.T) {
	hub := newRealtimeHub()
	userID := uuid.New()
	clients := make([]*realtimeClient, realtimeMaxConnectionsPerUser)
	for index := range clients {
		clients[index] = newRealtimeClient(userID, "session")
		if !hub.add(clients[index]) {
			t.Fatalf("connection %d was rejected", index)
		}
	}
	if hub.add(newRealtimeClient(userID, "session")) {
		t.Fatal("connection over the limit was accepted")
	}

	for range realtimeSendBuffer + 1 {
		hub.publish(gin.H{"type": "message"}, userID)
	}
	select {
	case <-clients[0].stopped:
	default:
		t.Fatal("slow client was not stopped")
	}
	if clients[0].stopCode != websocket.StatusTryAgainLater || connectionCount(hub, userID) != 0 {
		t.Fatalf("code = %v, connections = %d", clients[0].stopCode, connectionCount(hub, userID))
	}
}

func TestRealtimeHubIgnoresUnencodableEvents(t *testing.T) {
	hub := newRealtimeHub()
	client := newRealtimeClient(uuid.New(), "session")
	hub.add(client)

	hub.publish(make(chan int), client.userID)

	if len(client.events) != 0 {
		t.Fatalf("queued events = %d, want 0", len(client.events))
	}
}

func TestRealtimeHandlerRechecksTheSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newTestBadgerStore(t)
	router := gin.New()
	// Without requireSession, this stands for a session that ended after the
	// middleware had accepted it.
	router.GET("/api/ws", func(c *gin.Context) { c.Set("user_id", uuid.New()) },
		serveRealtime(newRealtimeHub(), store, testClientOrigin))
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	_, response, err := dialRealtime(server, "", testClientOrigin)
	if err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without a cookie: response = %v, error = %v", response, err)
	}

	conn, _, err := dialRealtime(server, "revoked", testClientOrigin)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.CloseNow() }()
	if _, err := readRealtime(conn); websocket.CloseStatus(err) != realtimeStatusSessionEnded {
		t.Fatalf("close error = %v", err)
	}
}

func TestRealtimeClosesConnectionsOverTheLimit(t *testing.T) {
	hub, store, server := newRealtimeTestServer(t)
	userID := uuid.New()
	for range realtimeMaxConnectionsPerUser {
		hub.add(newRealtimeClient(userID, "session"))
	}
	token, _, err := newSession(store, userID)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	conn, _, err := dialRealtime(server, token, testClientOrigin)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.CloseNow() }()

	if _, err := readRealtime(conn); websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Fatalf("close error = %v", err)
	}
}

func TestRealtimeClosesStoppedClients(t *testing.T) {
	hub, store, server := newRealtimeTestServer(t)
	userID := uuid.New()
	conn, _ := connectRealtimeClient(t, hub, store, server, userID)

	hub.mu.Lock()
	for client := range hub.clients[userID] {
		client.stop(websocket.StatusTryAgainLater, "client too slow")
	}
	hub.mu.Unlock()

	if _, err := readRealtime(conn); websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Fatalf("close error = %v", err)
	}
}

func TestRealtimePingsAndEndsExpiredSessions(t *testing.T) {
	interval := realtimePingInterval
	realtimePingInterval = 10 * time.Millisecond
	t.Cleanup(func() { realtimePingInterval = interval })
	hub, store, server := newRealtimeTestServer(t)
	userID := uuid.New()
	conn, token := connectRealtimeClient(t, hub, store, server, userID)

	// Reading is what answers the server's pings.
	closed := make(chan error, 1)
	go func() {
		_, err := readRealtime(conn)
		closed <- err
	}()

	select {
	case err := <-closed:
		t.Fatalf("connection closed while the session was valid: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := store.revokeSession(token); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if err := <-closed; websocket.CloseStatus(err) != realtimeStatusSessionEnded {
		t.Fatalf("close error = %v", err)
	}
}

func TestCORSAllowsTheConfiguredClientOrigin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tests := []struct{ name, configured, want string }{
		{name: "default", want: testClientOrigin},
		{name: "configured", configured: "https://chat.example", want: "https://chat.example"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("CLIENT_ORIGIN", test.configured)
			router := gin.New()
			router.Use(corsMiddleware())
			router.GET("/ping", func(c *gin.Context) { c.Status(http.StatusOK) })

			for method, status := range map[string]int{
				http.MethodGet:     http.StatusOK,
				http.MethodOptions: http.StatusNoContent,
			} {
				recorder := httptest.NewRecorder()
				router.ServeHTTP(recorder, httptest.NewRequest(method, "/ping", nil))
				if recorder.Code != status ||
					recorder.Header().Get("Access-Control-Allow-Origin") != test.want {
					t.Fatalf("%s: response = %d %v", method, recorder.Code, recorder.Header())
				}
			}
		})
	}
}

func TestNilRealtimeHubIgnoresCalls(t *testing.T) {
	var hub *realtimeHub
	hub.publish(gin.H{}, uuid.New())
	hub.endSession(uuid.New(), "session")
	hub.endUser(uuid.New())
}
