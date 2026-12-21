package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	otelgin "go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const (
	defaultServiceName = "chatapp-server"
	defaultEntrypoint  = "dev-local"
)

// eventLogger is the OTel logger used by emitEvent. It is nil when no OTel log
// pipeline is configured.
var eventLogger otellog.Logger

// telemetry owns the OpenTelemetry log and trace pipelines. A nil *telemetry is
// valid: every method handles a nil receiver so the server can run without an
// OTLP endpoint configured.
type telemetry struct {
	loggerProvider *sdklog.LoggerProvider
	tracerProvider *sdktrace.TracerProvider
	logger         otellog.Logger
	logWriter      io.Writer
}

// setupTelemetry configures OTLP/HTTP export from the standard OTEL_*
// environment variables (endpoint, headers, protocol, ...). It returns
// (nil, nil) when no OTLP endpoint is configured, keeping local development
// limited to stdout logging.
func setupTelemetry(ctx context.Context) (*telemetry, error) {
	if !logsConfigured() && !tracesConfigured() {
		return nil, nil
	}

	// resource.Default() already picks up OTEL_SERVICE_NAME and
	// OTEL_RESOURCE_ATTRIBUTES; the extra resource guarantees a usable service
	// name when the environment still contains the template placeholder.
	res, err := resource.Merge(
		resource.Default(),
		resource.NewSchemaless(
			attribute.String("service.name", serviceName()),
			attribute.String("entrypoint", entrypoint()),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("build telemetry resource: %w", err)
	}

	t := &telemetry{}

	if logsConfigured() {
		exporter, err := otlploghttp.New(ctx)
		if err != nil {
			return nil, fmt.Errorf("create OTLP log exporter: %w", err)
		}
		t.loggerProvider = sdklog.NewLoggerProvider(
			sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter)),
			sdklog.WithResource(res),
		)
		t.logger = t.loggerProvider.Logger("chatapp/server")
		eventLogger = t.logger
		t.logWriter = &otelLogWriter{logger: t.logger}
	}

	if tracesConfigured() {
		exporter, err := otlptracehttp.New(ctx)
		if err != nil {
			// Tracing is optional; keep the log pipeline working.
			log.Printf("trace exporter disabled: %v", err)
		} else {
			t.tracerProvider = sdktrace.NewTracerProvider(
				sdktrace.WithBatcher(exporter),
				sdktrace.WithResource(res),
			)
			otel.SetTracerProvider(t.tracerProvider)
			otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
				propagation.TraceContext{},
				propagation.Baggage{},
			))
		}
	}

	return t, nil
}

// installLogOutput mirrors the standard logger and Gin's error writer to OTLP
// while keeping console output, so existing log.Printf calls reach Grafana.
func (t *telemetry) installLogOutput() {
	if t == nil || t.logWriter == nil {
		return
	}
	log.SetOutput(io.MultiWriter(os.Stdout, t.logWriter))
	gin.DefaultErrorWriter = io.MultiWriter(os.Stderr, t.logWriter)
}

// middleware returns the Gin middleware for tracing and trace-correlated
// request logs. It is empty when telemetry is disabled.
func (t *telemetry) middleware() []gin.HandlerFunc {
	if t == nil {
		return nil
	}

	var handlers []gin.HandlerFunc
	if t.tracerProvider != nil {
		handlers = append(handlers, otelgin.Middleware(serviceName()))
	}
	if t.logger != nil {
		handlers = append(handlers, t.requestLogger())
	}
	return handlers
}

// shutdown flushes and stops the providers. The caller should give it a fresh
// context because the request context may already be canceled.
func (t *telemetry) shutdown(ctx context.Context) {
	if t == nil {
		return
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if t.loggerProvider != nil {
		if err := t.loggerProvider.Shutdown(ctx); err != nil {
			log.Printf("log telemetry shutdown failed: %v", err)
		}
	}
	if t.tracerProvider != nil {
		if err := t.tracerProvider.Shutdown(ctx); err != nil {
			log.Printf("trace telemetry shutdown failed: %v", err)
		}
	}
}

func (t *telemetry) requestLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()

		status := c.Writer.Status()
		severity := otellog.SeverityInfo
		severityText := "INFO"
		switch {
		case status >= 500:
			severity = otellog.SeverityError
			severityText = "ERROR"
		case status >= 400:
			severity = otellog.SeverityWarn
			severityText = "WARN"
		}

		var record otellog.Record
		record.SetTimestamp(time.Now())
		record.SetSeverity(severity)
		record.SetSeverityText(severityText)
		record.SetEventName("http.server.request")
		record.SetBody(attribute.StringValue(fmt.Sprintf(
			"%s %s %d",
			c.Request.Method,
			c.Request.URL.Path,
			status,
		)))
		record.AddAttributes(
			attribute.String("http.request.method", c.Request.Method),
			attribute.String("url.path", c.Request.URL.Path),
			attribute.String("http.route", c.FullPath()),
			attribute.Int("http.response.status_code", status),
			attribute.Int64("http.server.request.duration_ms", time.Since(start).Milliseconds()),
			attribute.String("client.address", c.ClientIP()),
		)

		// Emitting with the request context lets the logs SDK attach the active
		// trace and span IDs created by otelgin.
		t.logger.Emit(c.Request.Context(), record)
	}
}

// otelLogWriter turns each line written by the standard logger into an OTLP log
// record.
type otelLogWriter struct {
	logger otellog.Logger
}

func (w *otelLogWriter) Write(p []byte) (int, error) {
	message := strings.TrimRight(string(p), "\r\n")
	if message != "" {
		var record otellog.Record
		record.SetTimestamp(time.Now())
		record.SetSeverity(otellog.SeverityInfo)
		record.SetSeverityText("INFO")
		record.SetBody(attribute.StringValue(message))
		w.logger.Emit(context.Background(), record)
	}
	return len(p), nil
}

func serviceName() string {
	name := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	if name == "" || strings.HasPrefix(name, "<") {
		return defaultServiceName
	}
	return name
}

// entrypoint identifies the deployment that produced the telemetry. Set
// ENTRYPOINT to staging or prod; anything else (or unset) is dev-local.
func entrypoint() string {
	switch value := strings.TrimSpace(os.Getenv("ENTRYPOINT")); value {
	case "dev-local", "staging", "prod":
		return value
	default:
		return defaultEntrypoint
	}
}

// emitEvent records a structured event on the application's OTel logger. It is
// a no-op when no OTel log pipeline is configured.
func emitEvent(ctx context.Context, name, body string, attrs ...attribute.KeyValue) {
	if eventLogger == nil {
		return
	}

	var record otellog.Record
	record.SetTimestamp(time.Now())
	record.SetSeverity(otellog.SeverityInfo)
	record.SetSeverityText("INFO")
	record.SetEventName(name)
	record.SetBody(attribute.StringValue(body))
	record.AddAttributes(attrs...)
	eventLogger.Emit(ctx, record)
}

// emitMessageSentEvent records non-sensitive metadata about a message that has
// been committed. length_bytes is the decoded ciphertext size, not the
// plaintext length (the server never sees plaintext).
func emitMessageSentEvent(ctx context.Context, chatType string, message *Message) {
	lengthBytes := 0
	if decoded, err := decodeMessage(message.Ciphertext, maxMessageCiphertext); err == nil {
		lengthBytes = len(decoded)
	}

	emitEvent(ctx, "chat.message.sent", "message sent",
		attribute.String("chat.type", chatType),
		attribute.String("chat.id", message.ChatID.String()),
		attribute.String("sender.id", message.SenderID.String()),
		attribute.String("message.id", message.ID.String()),
		attribute.String("message.type", message.Type),
		attribute.Int("message.length_bytes", lengthBytes),
	)
}

func logsConfigured() bool {
	return endpointConfigured("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")
}

func tracesConfigured() bool {
	return endpointConfigured("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
}

func endpointConfigured(signalEndpoint string) bool {
	return strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) != "" ||
		strings.TrimSpace(os.Getenv(signalEndpoint)) != ""
}
