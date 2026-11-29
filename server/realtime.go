package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	// realtimeStatusSessionEnded tells the client not to reconnect.
	// Codes 4000-4999 are reserved for applications by RFC 6455.
	realtimeStatusSessionEnded websocket.StatusCode = 4001

	realtimeMaxConnectionsPerUser = 10
	realtimeSendBuffer            = 32
	realtimeWriteTimeout          = 10 * time.Second
)

// realtimePingInterval is a variable so that tests can shorten it.
var realtimePingInterval = 30 * time.Second

type realtimeMessageEvent struct {
	Type    string              `json:"type"`
	ChatID  string              `json:"chat_id"`
	Message chatMessageResponse `json:"message"`
}

type realtimeClient struct {
	userID     uuid.UUID
	sessionKey string
	events     chan []byte

	stopOnce   sync.Once
	stopped    chan struct{}
	stopCode   websocket.StatusCode
	stopReason string
}

func newRealtimeClient(userID uuid.UUID, sessionKey string) *realtimeClient {
	return &realtimeClient{
		userID:     userID,
		sessionKey: sessionKey,
		events:     make(chan []byte, realtimeSendBuffer),
		stopped:    make(chan struct{}),
	}
}

// stop asks the connection goroutine to close. It never blocks.
func (c *realtimeClient) stop(code websocket.StatusCode, reason string) {
	c.stopOnce.Do(func() {
		c.stopCode = code
		c.stopReason = reason
		close(c.stopped)
	})
}

// realtimeHub tracks the live connections of this server process. It holds no
// message history: the messages table is the queue for offline users. All
// methods are safe to call on a nil hub.
type realtimeHub struct {
	mu      sync.Mutex
	clients map[uuid.UUID]map[*realtimeClient]struct{}
}

func newRealtimeHub() *realtimeHub {
	return &realtimeHub{clients: make(map[uuid.UUID]map[*realtimeClient]struct{})}
}

func (h *realtimeHub) add(client *realtimeClient) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	connections := h.clients[client.userID]
	if len(connections) >= realtimeMaxConnectionsPerUser {
		return false
	}
	if connections == nil {
		connections = make(map[*realtimeClient]struct{})
		h.clients[client.userID] = connections
	}
	connections[client] = struct{}{}
	return true
}

func (h *realtimeHub) remove(client *realtimeClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.removeLocked(client)
}

func (h *realtimeHub) removeLocked(client *realtimeClient) {
	delete(h.clients[client.userID], client)
	if len(h.clients[client.userID]) == 0 {
		delete(h.clients, client.userID)
	}
}

// publish queues an event for every connection of the given users. A client
// that cannot keep up is disconnected so that it reconnects and catches up.
func (h *realtimeHub) publish(event any, userIDs ...uuid.UUID) {
	if h == nil {
		return
	}
	payload, err := json.Marshal(event)
	if err != nil {
		log.Print("could not encode realtime event: ", err)
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	for _, userID := range userIDs {
		for client := range h.clients[userID] {
			select {
			case client.events <- payload:
			default:
				h.removeLocked(client)
				client.stop(websocket.StatusTryAgainLater, "client too slow")
			}
		}
	}
}

// endSession disconnects every connection opened with one session.
func (h *realtimeHub) endSession(userID uuid.UUID, sessionKey string) {
	h.end(userID, func(client *realtimeClient) bool { return client.sessionKey == sessionKey })
}

// endUser disconnects every connection of a user.
func (h *realtimeHub) endUser(userID uuid.UUID) {
	h.end(userID, func(*realtimeClient) bool { return true })
}

func (h *realtimeHub) end(userID uuid.UUID, matches func(*realtimeClient) bool) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for client := range h.clients[userID] {
		if matches(client) {
			h.removeLocked(client)
			client.stop(realtimeStatusSessionEnded, "session ended")
		}
	}
}

// GET /api/ws
//
// The connection is server-to-client only; messages are still sent over HTTP.
// It must run behind requireSession.
func serveRealtime(hub *realtimeHub, store *badgerStore, allowedOrigin string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID := c.MustGet("user_id").(uuid.UUID)
		rawToken, err := c.Cookie(sessionCookieName)
		if err != nil || rawToken == "" {
			respondError(c, http.StatusUnauthorized, "authentication required")
			return
		}

		// CORS does not apply to WebSocket handshakes, so the Origin header is
		// checked here to block cross-site connections that carry the cookie.
		conn, err := websocket.Accept(c.Writer, c.Request, &websocket.AcceptOptions{
			OriginPatterns: []string{strings.TrimSuffix(allowedOrigin, "/")},
		})
		if err != nil {
			return // Accept has already written the error response.
		}
		defer func() { _ = conn.CloseNow() }()

		client := newRealtimeClient(userID, sessionKey(rawToken))
		if !hub.add(client) {
			_ = conn.Close(websocket.StatusTryAgainLater, "too many connections")
			return
		}
		defer hub.remove(client)

		// Being connected does not count as activity: the session is read but
		// never touched, so the idle and absolute timeouts still apply.
		sessionActive := func() bool {
			_, err := store.getSession(rawToken)
			return err == nil
		}
		endSession := func() {
			_ = conn.Close(realtimeStatusSessionEnded, "session ended")
		}
		// A logout may have happened before the client was registered.
		if !sessionActive() {
			endSession()
			return
		}

		// CloseRead handles control frames and rejects any data from the client.
		ctx := conn.CloseRead(c.Request.Context())
		ticker := time.NewTicker(realtimePingInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-client.stopped:
				_ = conn.Close(client.stopCode, client.stopReason)
				return
			case payload := <-client.events:
				if !sessionActive() {
					endSession()
					return
				}
				writeCtx, cancel := context.WithTimeout(ctx, realtimeWriteTimeout)
				err := conn.Write(writeCtx, websocket.MessageText, payload)
				cancel()
				if err != nil {
					return
				}
			case <-ticker.C:
				if !sessionActive() {
					endSession()
					return
				}
				pingCtx, cancel := context.WithTimeout(ctx, realtimeWriteTimeout)
				err := conn.Ping(pingCtx)
				cancel()
				if err != nil {
					return
				}
			}
		}
	}
}
