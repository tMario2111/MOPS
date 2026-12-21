# Grafana / OpenTelemetry telemetry

Reference for the telemetry the Go server sends to Grafana through
OpenTelemetry. It describes current behaviour in `server/telemetry.go`,
`server/server.go`, and the instrumented call sites.

Versions in use: OpenTelemetry Go `v1.48.0`, OTel Gin instrumentation `v0.73.0`,
OTLP log HTTP exporter `v0.24.0`.

## 1. Export pipelines

Telemetry is configured by `setupTelemetry` after `.env` is loaded and before
the database is opened (`server/server.go`).

| Signal | SDK pipeline | Exporter | Grafana backend |
|---|---|---|---|
| Logs | `sdk/log` `LoggerProvider` + `BatchProcessor` | `otlploghttp` (OTLP/HTTP protobuf) | Loki |
| Traces | `sdk/trace` `TracerProvider` + batcher | `otlptracehttp` (OTLP/HTTP protobuf) | Tempo |
| Metrics | Not configured | None | None |

Configuration uses standard `OTEL_*` environment variables:

- `OTEL_EXPORTER_OTLP_ENDPOINT` is the base endpoint. Logs are posted to
  `<endpoint>/v1/logs`, traces to `<endpoint>/v1/traces`. Signal-specific
  variables (`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`,
  `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) override the base endpoint.
- `OTEL_EXPORTER_OTLP_HEADERS` supplies request headers (including the Grafana
  Cloud Basic authorization header). Headers are transport configuration and
  are not written to log records.
- `OTEL_SERVICE_NAME` sets the service name (see section 2).
- `OTEL_EXPORTER_OTLP_PROTOCOL` is set to `http/protobuf`; the HTTP exporters
  are always used.

Behaviour:

- If neither the base endpoint nor a signal-specific endpoint is set, no OTel
  providers are created and logs go to stdout/stderr only.
- If creating the log exporter fails, OTel is disabled and the server continues
  with stdout logging. The warning is printed before the log bridge is
  installed, so it is not exported.
- If creating the trace exporter fails, tracing is disabled and the log
  pipeline keeps running.
- On SIGINT/SIGTERM the HTTP server shuts down, then `telemetry.shutdown`
  flushes and shuts down the log and trace providers with a 10-second timeout.
  Records still in a batcher can be lost if the process does not shut down
  gracefully.
- `log.Fatal` calls `os.Exit` immediately, so deferred telemetry shutdown does
  not run and those messages are not reliably delivered to Grafana.

`otelgin` also invokes its internal HTTP metric-recording code, but no SDK
`MeterProvider` or OTLP metric exporter is configured. The global meter
provider is a no-op and no metrics are exported. No custom spans, metrics, or
log events exist beyond those listed in this document.

## 2. Resource and instrumentation scope

Every log record and span carries the same resource, built by merging
`resource.Default()` with explicit `service.name` and `entrypoint` attributes.

| Field | Value / source |
|---|---|
| `service.name` | `OTEL_SERVICE_NAME` when non-empty and not starting with `<`; otherwise `chatapp-server`. This explicit value overrides `service.name` from `OTEL_RESOURCE_ATTRIBUTES`. |
| `entrypoint` | Deployment identifier. `ENTRYPOINT` environment variable when its trimmed value is `dev-local`, `staging`, or `prod`; otherwise `dev-local`. Attached to every log record and span through the shared resource. |
| `telemetry.sdk.name` | `opentelemetry` |
| `telemetry.sdk.language` | `go` |
| `telemetry.sdk.version` | `1.48.0` |
| Other resource attributes | Any key/value pairs in `OTEL_RESOURCE_ATTRIBUTES` (none are configured in the current `.env`). |
| `service.instance.id` | Only when the experimental `OTEL_GO_X_RESOURCE` feature flag is enabled; off by default. |

The resource schema URL is `https://opentelemetry.io/schemas/1.45.0`. The default
resource detectors in this SDK version add no host, process, container, or OS
attributes.

Instrumentation scope:

- **Logs:** logger name `chatapp/server`, no version or scope attributes.
- **Traces:** scope name
  `go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin`,
  version `0.73.0`.

## 3. Log records (Loki)

### 3.1 Structured events

`emitEvent` in `server/telemetry.go` writes a structured OTel log record:

- Timestamp: time the event is emitted.
- Observed timestamp: set by the logs SDK.
- Severity / severity text: `INFO` / `INFO`.
- Event name: the event identifier.
- Body: a short text string.
- Attributes: the event fields listed below.
- Trace / span IDs: taken from the context passed to `Emit`; events emitted with
  the request context carry the active `otelgin` span IDs.
- Scope: `chatapp/server`.
- Resource: the common resource in section 2, including `entrypoint`.

#### `chat.message.sent`

Emitted once for each successfully committed direct or group message, after
the database transaction commits:

- Direct chat: `chatsHandler.sendMessage` (`server/chats.go`, after `tx.Commit`).
- Group chat: `groupsHandler.sendMessage` (`server/groups.go`, after
  `tx.Commit`).

The event is emitted before the realtime event is published and is only for a
stored message; it does not mean the recipient has received or read it. Failed
sends do not emit it.

| Field | Value |
|---|---|
| Event name | `chat.message.sent` |
| Body | `message sent` |
| `chat.type` | `direct` or `group` |
| `chat.id` | Chat UUID. |
| `sender.id` | Sending user UUID. |
| `message.id` | Message UUID. |
| `message.type` | `text` or `image` (validated message type). |
| `message.length_bytes` | Integer size in bytes of the decoded ciphertext payload (`decodeMessage(message.Ciphertext, maxMessageCiphertext)`). It is the encrypted payload size, not the plaintext character or byte length. |

The event contains no ciphertext, nonce, signature, plaintext, conversation
key, or attachment bytes. When no OTel log pipeline is configured, `emitEvent`
is a no-op.

### 3.2 HTTP request log

`telemetry.requestLogger()` is Gin middleware that emits one OTel log record
after the handler chain finishes. It runs for every request passing through the
router: all auth, user, block, friend, chat, group, attachment, and WebSocket
routes registered in `server/server.go`, including 401/403/404/409/5xx responses
and unknown routes.

| Field | Value |
|---|---|
| Timestamp | Time the record is created after the handler finishes. |
| Observed timestamp | Set by the logs SDK when the record is emitted. |
| Severity / severity text | `INFO` for status < 400, `WARN` for 400–499, `ERROR` for >= 500. |
| Event name | `http.server.request` |
| Body | `<METHOD> <url.path> <status>`, for example `POST /api/chats/<uuid>/messages 201`. |
| Trace / span ID | Attached by the SDK from the active `otelgin` span in the request context, when tracing is enabled. |

Attributes:

| Attribute | Value |
|---|---|
| `http.request.method` | Request method, e.g. `GET`. |
| `url.path` | Raw request path including path parameters such as user, chat, group, or attachment UUIDs. The query string is not included. |
| `http.route` | Gin route template, e.g. `/api/chats/:id/messages`; empty when no route matched. |
| `http.response.status_code` | Final HTTP status code. |
| `http.server.request.duration_ms` | Whole-request duration in milliseconds, measured from the start of `requestLogger` until after the handlers finish. |
| `client.address` | `c.ClientIP()`. Depending on Gin's trusted-proxy configuration this can come from forwarding headers; the application does not call `SetTrustedProxies`. |

The record does not include the query string, headers, cookies, request or
response body, authenticated user ID, a chat ID attribute, or a route name for
unmatched requests. UUIDs appear inside `url.path` for routes that use them.
Attachment upload/download records contain method, path, route, status,
duration, and client address only; they contain no file content or size.

### 3.3 Standard-library logger bridge

After telemetry setup, `installLogOutput()` runs:

```go
log.SetOutput(io.MultiWriter(os.Stdout, t.logWriter))
```

Any `log.Print`, `log.Printf`, `log.Println` or `log.Fatal` call after that
point writes the rendered line to stdout and emits one OTLP log record. Only
the standard global logger is bridged; `fmt.Print*`, `gin.DefaultWriter`, and
third-party loggers are not.

Bridged record shape:

| Field | Value |
|---|---|
| Timestamp | Time of the write. |
| Observed timestamp | Set by the logs SDK at emit. |
| Severity / severity text | Always `INFO` / `INFO`, regardless of the message text or whether it came from `log.Fatal`. |
| Body | The rendered log line with trailing CR/LF removed. Go's default logger flags add a `YYYY/MM/DD HH:MM:SS ` prefix. |
| Event name | Empty. |
| Attributes | None. |
| Trace / span ID | None — the bridge emits with `context.Background()`. |
| Scope | `chatapp/server`. |

Non-test standard-library log calls in the server and whether they reach
Grafana:

| Call site | Message written | Sent via OTel? |
|---|---|---|
| `server/server.go:25` | `observability setup failed, continuing with stdout logging: <error>` | No — printed before the log bridge is installed. |
| `server/server.go:32` | `DATABASE_URL is not set. Make sure .env file exists and is populated.` (`log.Fatal`) | Written to the bridge, then the process exits immediately; the batched record is normally lost. |
| `server/server.go:40` | `database connection failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/server.go:45` | `database schema initialization failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/server.go:49` | `block index initialization failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/server.go:53` | `group schema initialization failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/server.go:57` | `email discoverability initialization failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/server.go:61` | `user search index initialization failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/server.go:64` | `connected to database and initialized schema` | Yes — startup log. |
| `server/server.go:68` | `Badger initialization failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/server.go:74` | `authentication initialization failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/server.go:135` | `HTTP server listening on <addr>` | Yes — startup log. |
| `server/server.go:137` | `HTTP server failed: <error>` (`log.Fatal`) | Same immediate-exit caveat. |
| `server/realtime.go:113` | `could not encode realtime event: <error>` when realtime JSON marshalling fails | Yes. |
| `server/telemetry.go:87` | `trace exporter disabled: <error>` | No — runs during telemetry setup, before the bridge; stdout only. |
| `server/telemetry.go:143` | `log telemetry shutdown failed: <error>` | No — the log provider is already shut down. |
| `server/telemetry.go:148` | `trace telemetry shutdown failed: <error>` | No — logged after the log provider is shut down; OTel Emit is a no-op. |

Previously the mock verification log in `server/auth.go` printed the user's
email and verification code; it has been removed. Verification codes are not
logged. No other standard-library log calls exist in the server outside tests.

### 3.4 Gin panic recovery logs

`installLogOutput()` sets:

```go
gin.DefaultErrorWriter = io.MultiWriter(os.Stderr, t.logWriter)
```

`gin.Recovery()` writes panic reports to `gin.DefaultErrorWriter`, so panic
reports become OTel log records with the bridge shape above (severity `INFO`,
no attributes, no trace/span ID; the body includes Gin's ANSI colour prefix and
timestamp).

A panic record contains:

- The recovered panic value.
- A full goroutine stack trace with function names, source file paths, and line
  numbers.
- In Gin debug mode, a dump of the HTTP request (request line, host, query
  string, and request headers). Gin masks only the `Authorization` header; the
  `Cookie` header is not masked, so the `mops_session` session cookie can be
  included. The application does not call `gin.SetMode(gin.ReleaseMode)` and no
  `GIN_MODE` is configured, so Gin's default debug mode is active.
- For broken-pipe style panics (`EPIPE`, `ECONNRESET`,
  `http.ErrAbortHandler`) the request dump is logged regardless of Gin mode.
- Request bodies are not included in the dump.

In Gin release mode, panic records contain only the panic value and stack
trace.

### 3.5 What is not in logs

- Verification codes, passwords, OPAQUE messages, message plaintext, ciphertext,
  nonces, signatures, conversation keys, user private keys, and request or
  response bodies are not logged by the telemetry code.
- `gin.Logger()` access logs go to `gin.DefaultWriter` (stdout) only and are not
  captured by the OTel bridge.
- `fmt.Printf` is not captured. The debug line in `server/friends.go:48`
  (`DEBUG INPUT -> Raw JSON bind result ...`) stays on stdout.
- OTel SDK diagnostic errors use the SDK's error handler on stderr, not the
  standard logger bridge.
- No database query logs or spans exist.
- The only structured domain event is `chat.message.sent` (section 3.1). There
  are no events for failed sends, conversation creation, group membership,
  friend requests, blocks, attachments, auth flows, or realtime delivery.
- There are no message-delivery, read-receipt, attachment-size, or reply/thread
  attributes in logs.

## 4. Traces (Tempo)

`otelgin.Middleware(serviceName())` creates one server span per HTTP request.
There are no custom spans in handlers (no DB, crypto, message, WebSocket, or
outbound-call spans).

| Field | Value |
|---|---|
| Span name | `<METHOD> <route>` for matched routes with standard methods, e.g. `POST /api/chats/:id/messages`; just `<METHOD>` when no route matched. Non-standard methods use `HTTP <route>` / `HTTP`. |
| Span kind | `SERVER` |
| Parent | Extracted from the incoming request's W3C `traceparent`/`tracestate` and `baggage` headers, when present. |
| Status | Derived from the HTTP status code, Gin `c.Errors`, or request-context cancellation; error descriptions can include those error strings. |

Attributes set when the span starts (OpenTelemetry HTTP semantic conventions
v1.45.0, as implemented by otelgin):

| Attribute | Source / notes |
|---|---|
| `http.request.method` | Request method. |
| `http.request.method_original` | Present for non-standard methods. |
| `url.scheme` | `http` or `https`, from whether the request uses TLS. |
| `url.path` | Raw path including UUIDs. |
| `url.query` | Present when the raw query string is non-empty. Only the sensitive keys `sig`, `X-Amz-Signature`, `X-Amz-Credential`, `X-Amz-Security-Token`, and `X-Goog-Signature` are redacted by otelgin. Application query parameters such as user search `q`, pagination `limit`, and `before`/`after` cursors are included. |
| `http.route` | Gin route template, e.g. `/api/chats/:id/messages`. |
| `server.address` | The service name passed to `otelgin.Middleware` (resolved service name, e.g. `chatapp-server`), not the request Host. |
| `server.port` | When a port is known from the service string or request Host. |
| `client.address` | `c.ClientIP()` (same source as the request log). |
| `network.peer.address`, `network.peer.port` | Remote peer from `RemoteAddr`. |
| `user_agent.original` | Request `User-Agent` header, when non-empty. |
| `network.protocol.version` | E.g. `1.1` or `2`. |
| `network.protocol.name` | Only for non-`http` protocol names. |

Attributes added when the span ends:

| Attribute | Source |
|---|---|
| `http.response.status_code` | Final status code. |
| `http.response.body.size` | Number of response bytes written, when > 0. |
| `error.type` | When Gin recorded errors or the request context was canceled. |

Spans do not record request/response headers, cookies, bodies, request body
size, message content, message type, or message size. `requestLogger` emits
with the request context, so the request log's trace/span IDs point at this
span (Grafana Cloud Loki exposes `trace_id` for Tempo correlation); bridged
stdout/recovery logs do not carry trace context.

## 5. Instrumented surface summary

- **HTTP:** one request log record and one server span per request.
- **Messaging:** one `chat.message.sent` structured log event for each
  successfully committed direct or group message.
- **Startup/runtime logs:** the standard-library log calls listed in section
  3.3 and Gin panic recovery output in section 3.4.
- **Not yet instrumented:** OTel metrics of any kind; custom spans; structured
  events for message failures, conversation creation, groups, attachments,
  friends, blocks, auth/account flows, user search, and realtime connections or
  delivery.

A catalogue of candidate backend events for future dashboards is in
[`docs/planning/observability-events.md`](../planning/observability-events.md).
