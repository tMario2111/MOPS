# Observability event catalogue (planned)

This document identifies backend areas where structured OpenTelemetry log
events would support Grafana dashboards without querying the database. It lists
candidate events; only `chat.message.sent` is implemented today.

All events are OTel log records sent to Loki. They automatically inherit the
resource attributes `service.name` and `entrypoint` (default `dev-local`,
configurable with `ENTRYPOINT=staging` or `ENTRYPOINT=prod`). Use the shared
`emitEvent(ctx, name, body, attrs...)` helper in `server/telemetry.go` and pass
the request context so records carry the active trace/span IDs.

## Event conventions

- Emit after the state change commits (or at the terminal error path for a
  failure event), so counts reflect stored results rather than attempts.
- Use a fixed event name (`<area>.<object>.<action>`) and typed attributes.
  UUIDs (`chat.id`, `user.id`, `message.id`, etc.) are acceptable identifiers.
- Never include verification codes, passwords, OPAQUE messages, session tokens,
  cookies, keys, message plaintext, ciphertext, nonces, signatures, file
  content, request bodies, or headers.
- For message "length", the server can only measure the decoded ciphertext
  payload size in bytes. The plaintext length is not available server-side.
- Avoid turning per-request events into very high-cardinality labels in
  Grafana; in Loki they are record attributes/structured metadata.

## Implemented

### Message sent

`chat.message.sent` — emitted in `chatsHandler.sendMessage` (`server/chats.go`)
and `groupsHandler.sendMessage` (`server/groups.go`) after the message
transaction commits.

| Attribute | Meaning |
|---|---|
| `chat.type` | `direct` or `group` |
| `chat.id` | Chat UUID |
| `sender.id` | Sender user UUID |
| `message.id` | Message UUID |
| `message.type` | `text` or `image` |
| `message.length_bytes` | Decoded ciphertext payload size in bytes |

Supports: messages sent over time by chat type and message type, message size
distribution, activity per chat/sender, and trace-correlated debugging.

## Candidate areas

### 1. Message send failures — `chatsHandler.sendMessage` / `groupsHandler.sendMessage`

The handlers return validation, membership/friend, block, epoch/rotation, and
storage errors without structured events.

Suggested event: `chat.message.send_failed`

| Attribute | Meaning |
|---|---|
| `chat.type` | `direct` or `group` when known |
| `message.type` | When the body was already parsed and valid |
| `reason` | Bounded enum: `invalid_request`, `invalid_message`, `not_member`, `not_friend`, `blocked`, `epoch_conflict`, `rotation_required`, `storage_error` |

Emit at each error return that has a meaningful outcome (after `readEncryptedMessage`,
membership checks, `insertEncryptedMessage`, and `tx.Commit`). Do not log the
request body. Companion to the existing success event.

Dashboards: success rate = `chat.message.sent` vs
`chat.message.send_failed`; failures by reason; client version/epoch breakage
from `epoch_conflict`; storage error alerts.

### 2. Conversation creation — `chatsHandler.openDirect`, `groupsHandler.create`

Direct conversations are created only on the `created: true` branch of
`openDirect`; an existing DM returns `created: false` and is not a new
conversation. Groups are always created in `groupsHandler.create`.

Suggested event: `chat.conversation.created`

| Attribute | Meaning |
|---|---|
| `chat.type` | `direct` or `group` |
| `chat.id` | Chat UUID |
| `created_by` | Creator user UUID |
| `member.count` | Members at creation (2 for direct, N for group) |

Emit after `tx.Commit()` succeeds. Exclude failed inserts.

Dashboards: new direct vs group conversations per day; group size distribution;
conversation creation vs message activity.

### 3. Group lifecycle — `groupsHandler` (`server/groups.go`)

Areas: `addMembers`, `removeMember`, `leave`, `rotate`, `updateInfo`, and the
key-rotation paths in those handlers.

Suggested events:

| Event | Attributes |
|---|---|
| `chat.group.member_added` | `group.id`, `actor.id`, `member.count`, `member.added_count` |
| `chat.group.member_removed` | `group.id`, `actor.id`, `member.id`, `member.count`, `epoch` |
| `chat.group.left` | `group.id`, `user.id`, `member.count`, `admin_transferred` (bool) |
| `chat.group.key_rotated` | `group.id`, `actor.id`, `epoch` |
| `chat.group.info_updated` | `group.id`, `actor.id` |

Emit after the transaction commits; do not log encrypted group info, wrapped
keys, signatures, or nonces. Dashboards: group growth/churn, rotation pending
and completion, members per group, admin transfers.

### 4. Attachments — `chatsHandler.uploadEncryptedImage`

After the temporary file is renamed to the final path, the handler knows the
stored encrypted blob id and byte length.

Suggested event: `chat.attachment.uploaded`

| Attribute | Meaning |
|---|---|
| `chat.id` | Direct chat UUID |
| `sender.id` | Uploading user UUID |
| `attachment.id` | Generated blob UUID |
| `attachment.size_bytes` | Length of the stored encrypted blob |

Emit after successful rename; do not log blob contents or file path.
Download requests are already counted by `http.server.request` with route
`/api/chats/:id/attachments/:blobId`.

Dashboards: attachment upload volume, size distribution, uploads vs failures
(add a failure event if needed), attachment activity by chat type (direct only
today).

### 5. Realtime connections and delivery — `server/realtime.go`

Areas: `serveRealtime` connection setup/teardown, `realtimeHub.add/remove`,
`realtimeHub.publish`, and the end-session helpers (`endSession`, `endUser`).

Suggested events:

| Event | When | Attributes |
|---|---|---|
| `realtime.connection.opened` | After `hub.add` succeeds | `user.id`, `connection.count` |
| `realtime.connection.closed` | When a connection leaves the hub/read loop exits | `user.id`, `reason` (enum: `normal_close`, `read_error`, `write_error`, `ping_failed`, `session_ended`, `slow_client`, `too_many_connections`) |
| `realtime.delivery.dropped` | In `publish` when a slow client's buffer is full and it is removed | `user.id`, `event.type` |
| `realtime.event.published` (optional, higher volume) | After enqueueing to at least one connection | `event.type`, `recipient.count` |

Do not log event payloads, JWTs/session keys, or WebSocket frames. The read-loop
and ping/write error paths return different error reasons; classify them into a
small enum.

Dashboards: active WebSocket connections, connects/disconnects over time,
disconnect reasons, slow-client drops, fan-out per message event.

### 6. Friends and blocks — `friendsHandler`, `blocksHandler`

Areas: `friendsHandler.sendRequest`, `respondRequest`, `removeFriend`;
`blocksHandler.block`, `unblock` (`server/friends.go`, `server/blocks.go`).

Suggested events:

| Event | Key attributes |
|---|---|
| `friend.request.sent` | `actor.id`, `target.id`, `outcome` (`created` or `reinitiated`) |
| `friend.request.responded` | `actor.id`, `target.id`, `action` (`accept` or `decline`) |
| `friend.removed` | `actor.id`, `target.id` |
| `user.blocked` / `user.unblocked` | `actor.id`, `target.id` |

Emit after the successful database update/delete, not on conflict/error paths
(add failure events with a `reason` enum if rejection rates are wanted).
Dashboards: requests per day, acceptance rate, friendships removed, block
volume.

### 7. Authentication and account — `authHandler`, TOTP handlers, `usersHandler`

Areas: `authHandler.registerStart/registerVerify/registerFinish`,
`loginStart/loginFinish/loginTOTP/logout/logoutAll`
(`server/auth.go`), `totpSetup/totpEnable/totpDisable` (`server/totp_auth.go`),
and `usersHandler.setDiscoverability` (`server/users.go`).

Suggested events:

| Event | Key attributes |
|---|---|
| `auth.registration.started` | optional `registration.id` UUID; reason on failure |
| `auth.registration.verified` | `verified` bool / reason (`invalid_code`, `expired`, `attempts_exceeded`) |
| `auth.registration.finished` | `user.id` on success |
| `auth.login.succeeded` / `auth.login.failed` | `user.id` when known; `reason` enum (`invalid_credentials`, `expired_state`, `totp_required`, `locked`, `storage_error`); `method` (`password`, `totp`) |
| `auth.logout` | `user.id`, `scope` (`session` or `all_sessions`) |
| `auth.totp.enabled` / `auth.totp.disabled` | `user.id` |
| `user.discoverability.changed` | `user.id`, `enabled` bool |

Never log passwords, OPAQUE requests/responses/records, verification codes,
TOTP secrets/codes, session tokens/cookies, email verification codes, or
private key material. Under the current code the mock verification code log
has been removed. Use existing session `user.id` UUIDs only after the
corresponding flow identifies the account.

Dashboards: registration funnel, login success/failure rate by reason, TOTP
adoption/challenge outcomes, logout volume. Because auth failures can contain
attack traffic, separate internal error reasons from credential failures.

### 8. Search and message reads (optional, lower priority)

- `usersHandler.search` and `searchByEmail`: `http.server.request` already
  counts search requests by route; a structured event could add
  `result.count` (never raw email/query text if not wanted).
- `chatsHandler.listMessages`, `groupsHandler.listMessages`, `getEpochKey`,
  and attachment downloads: HTTP request logs already provide route, status,
  and duration counts. Add events only if page size/cursor or per-chat read
  activity is needed (do not log message bodies).

### 9. Operation latency

`http.server.request` and the Tempo HTTP span cover end-to-end latency per
route. If per-stage latency is needed (e.g. message transaction vs broadcast,
attachment write, OPAQUE steps), either add `duration_ms` to the domain event
or add custom spans around the specific operation. Message send currently has
no event-level duration; the parent HTTP span covers the whole request.

## Suggested implementation order

1. `chat.message.send_failed` + `chat.conversation.created` (complete the
   messaging funnel alongside `chat.message.sent`).
2. Group membership lifecycle and attachment upload events.
3. Realtime connection/drop events.
4. Friend/block events.
5. Auth outcome events (with the sensitive-data restrictions above).
6. Search/read/latency extras as dashboard needs arise.
