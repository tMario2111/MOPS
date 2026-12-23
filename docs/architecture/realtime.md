# Real-time message delivery

Covers `FR-NOT-01` (persistent connection) and `FR-NOT-02` (offline delivery).

## Connection

`GET /api/ws` upgrades to a WebSocket (`github.com/coder/websocket`).

- Authentication uses the `mops_session` cookie, checked by the same middleware
  as the other protected endpoints.
- CORS does not apply to WebSocket handshakes, so the `Origin` header must match
  `CLIENT_ORIGIN` (or the API's own host). This blocks cross-site connections
  that would carry the cookie.
- The connection is server-to-client only. Messages are still sent with
  `POST /api/chats/:id/messages`; a data frame from the client closes the
  connection.
- A user may hold at most 10 connections. A client that cannot keep up is
  disconnected and catches up after reconnecting.

## Events

After a message is stored, it is pushed to every connection of every
conversation member, so the sender's other tabs and devices stay in sync. Clients
deduplicate by message ID and order by `server_seq`.

```json
{ "type": "message", "chat_id": "<uuid>", "message": { "...": "..." } }
```

`message` has the same shape as in `GET /api/chats/:id/messages`. It carries
only ciphertext, nonce, and signature; the recipient verifies and decrypts it
exactly as it does for history.

Group changes are announced with
`{ "type": "group_changed", "chat_id": "<uuid>" }`; see
[groups](groups.md#real-time-events). The same event tells the members of a
direct conversation that it needs, or has, a new key after a password reset,
or that it was deleted because the other member deleted their account. Clients
reload their conversations on it and drop a direct conversation the server no
longer lists.

## Offline delivery

The `messages` table is the queue: there is no separate delivery queue and the
server does not track what a client has received. On every connection the client
reloads the conversation list and, for the open conversation, requests what it is
missing:

```text
GET /api/chats/:id/messages?after=<server_seq>
```

`after` returns messages in ascending order and cannot be combined with
`before`. Other conversations load their history when opened.

## Session lifetime

- `logout` closes the connections of that session and `logout-all` closes every
  connection of the user, with close code `4001`. The client then returns to
  login instead of reconnecting.
- The session is checked again before each delivery and every 30 seconds.
- An open connection does not refresh the idle timeout.

## Limitations

- Connections are tracked in memory, so delivery is live only with a single
  server process. Running several requires a shared publish/subscribe layer
  (`NFR-SCAL-02`).
- The client connects only while the chat page is open.
- There are no delivery or read receipts (`FR-DM-05`) and no push notifications
  (`FR-NOT-03`).
