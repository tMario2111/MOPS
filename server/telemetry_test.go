package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func TestServiceName(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "")
	if got := serviceName(); got != defaultServiceName {
		t.Fatalf("serviceName() = %q, want %q", got, defaultServiceName)
	}

	t.Setenv("OTEL_SERVICE_NAME", " <your-service-name> ")
	if got := serviceName(); got != defaultServiceName {
		t.Fatalf("serviceName() with placeholder = %q, want %q", got, defaultServiceName)
	}

	t.Setenv("OTEL_SERVICE_NAME", "mops-server")
	if got := serviceName(); got != "mops-server" {
		t.Fatalf("serviceName() = %q, want %q", got, "mops-server")
	}
}

func TestEndpointConfigured(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	if logsConfigured() || tracesConfigured() {
		t.Fatal("endpoints reported as configured with an empty environment")
	}

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://otlp.example.com/otlp")
	if !logsConfigured() {
		t.Fatal("logsConfigured() = false with a base endpoint")
	}
	if !tracesConfigured() {
		t.Fatal("tracesConfigured() = false with a base endpoint")
	}

	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://otlp.example.com/otlp/v1/logs")
	if !logsConfigured() {
		t.Fatal("logsConfigured() = false with a signal-specific endpoint")
	}
	if tracesConfigured() {
		t.Fatal("tracesConfigured() = true with only a logs endpoint")
	}
}

func TestSetupTelemetryWithoutEndpoint(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")

	tel, err := setupTelemetry(context.Background())
	if err != nil {
		t.Fatalf("setupTelemetry() error = %v", err)
	}
	if tel != nil {
		t.Fatal("setupTelemetry() returned telemetry without an endpoint")
	}
}

func TestEntrypoint(t *testing.T) {
	t.Setenv("ENTRYPOINT", "")
	if got := entrypoint(); got != defaultEntrypoint {
		t.Fatalf("entrypoint() = %q, want %q", got, defaultEntrypoint)
	}

	for _, value := range []string{"dev-local", "staging", "prod"} {
		t.Setenv("ENTRYPOINT", " "+value+" ")
		if got := entrypoint(); got != value {
			t.Fatalf("entrypoint() = %q, want %q", got, value)
		}
	}

	t.Setenv("ENTRYPOINT", "production")
	if got := entrypoint(); got != defaultEntrypoint {
		t.Fatalf("entrypoint() with unknown value = %q, want %q", got, defaultEntrypoint)
	}
}

type captureLogExporter struct {
	records []sdklog.Record
}

func (e *captureLogExporter) Export(_ context.Context, records []sdklog.Record) error {
	e.records = append(e.records, records...)
	return nil
}

func (*captureLogExporter) Shutdown(context.Context) error   { return nil }
func (*captureLogExporter) ForceFlush(context.Context) error { return nil }

func TestEmitMessageSentEvent(t *testing.T) {
	exporter := &captureLogExporter{}
	provider := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewSimpleProcessor(exporter)),
	)
	previousLogger := eventLogger
	eventLogger = provider.Logger("test")
	t.Cleanup(func() {
		eventLogger = previousLogger
		_ = provider.Shutdown(context.Background())
	})

	message := &Message{
		ID:         uuid.New(),
		ChatID:     uuid.New(),
		SenderID:   uuid.New(),
		Type:       "image",
		Ciphertext: encodeMessage([]byte("0123456789abcdef")),
	}
	emitMessageSentEvent(context.Background(), "direct", message)

	if len(exporter.records) != 1 {
		t.Fatalf("exported %d records, want 1", len(exporter.records))
	}
	record := exporter.records[0]
	if got := record.EventName(); got != "chat.message.sent" {
		t.Fatalf("event name = %q, want %q", got, "chat.message.sent")
	}
	if got := record.Severity(); got != otellog.SeverityInfo {
		t.Fatalf("severity = %v, want %v", got, otellog.SeverityInfo)
	}
	if got := record.Body().AsString(); got != "message sent" {
		t.Fatalf("body = %q, want %q", got, "message sent")
	}

	attrs := make(map[string]attribute.Value, record.AttributesLen())
	record.WalkAttributes(func(kv attribute.KeyValue) bool {
		attrs[string(kv.Key)] = kv.Value
		return true
	})
	wantStrings := map[string]string{
		"chat.type":    "direct",
		"chat.id":      message.ChatID.String(),
		"sender.id":    message.SenderID.String(),
		"message.id":   message.ID.String(),
		"message.type": "image",
	}
	for key, want := range wantStrings {
		got, ok := attrs[key]
		if !ok || got.AsString() != want {
			t.Fatalf("attribute %q = %v, want %q", key, got, want)
		}
	}
	if got := attrs["message.length_bytes"].AsInt64(); got != 16 {
		t.Fatalf("message.length_bytes = %d, want 16", got)
	}
	if len(attrs) != 6 {
		t.Fatalf("attribute count = %d, want 6", len(attrs))
	}
}

func clearTelemetryEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_HEADERS",
		"OTEL_EXPORTER_OTLP_LOGS_HEADERS",
		"OTEL_EXPORTER_OTLP_TRACES_HEADERS",
		"OTEL_RESOURCE_ATTRIBUTES",
		"OTEL_SERVICE_NAME",
		"ENTRYPOINT",
	} {
		t.Setenv(key, "")
	}
}

func newCaptureLogger(t *testing.T) (otellog.Logger, *captureLogExporter) {
	t.Helper()
	exporter := &captureLogExporter{}
	provider := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewSimpleProcessor(exporter)),
	)
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	return provider.Logger("chatapp/server"), exporter
}

func TestSetupTelemetryConfiguresProviders(t *testing.T) {
	clearTelemetryEnv(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")

	previousLogger := eventLogger
	previousTracerProvider := otel.GetTracerProvider()
	previousPropagator := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		eventLogger = previousLogger
		otel.SetTracerProvider(previousTracerProvider)
		otel.SetTextMapPropagator(previousPropagator)
	})

	tel, err := setupTelemetry(context.Background())
	if err != nil {
		t.Fatalf("setupTelemetry() error = %v", err)
	}
	if tel == nil {
		t.Fatal("setupTelemetry() returned nil telemetry")
	}
	if tel.loggerProvider == nil || tel.logger == nil || tel.logWriter == nil {
		t.Fatal("setupTelemetry() did not configure the log pipeline")
	}
	if tel.tracerProvider == nil {
		t.Fatal("setupTelemetry() did not configure the trace pipeline")
	}
	if eventLogger == nil {
		t.Fatal("setupTelemetry() did not configure the event logger")
	}

	tel.shutdown(context.Background())
}

func TestRequestLoggerRecordsStatusAndAttributes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger, exporter := newCaptureLogger(t)
	tel := &telemetry{logger: logger}

	router := gin.New()
	router.Use(tel.requestLogger())
	router.GET("/ok", func(c *gin.Context) { c.Status(http.StatusOK) })
	router.GET("/bad", func(c *gin.Context) { c.Status(http.StatusBadRequest) })
	router.GET("/fail", func(c *gin.Context) { c.Status(http.StatusInternalServerError) })

	cases := []struct {
		path     string
		status   int
		severity otellog.Severity
		text     string
	}{
		{"/ok", http.StatusOK, otellog.SeverityInfo, "INFO"},
		{"/bad", http.StatusBadRequest, otellog.SeverityWarn, "WARN"},
		{"/fail", http.StatusInternalServerError, otellog.SeverityError, "ERROR"},
	}

	for _, tc := range cases {
		before := len(exporter.records)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, tc.path, nil))

		if recorder.Code != tc.status {
			t.Fatalf("%s status = %d, want %d", tc.path, recorder.Code, tc.status)
		}
		if len(exporter.records) != before+1 {
			t.Fatalf("%s exported %d records, want 1", tc.path, len(exporter.records)-before)
		}
		record := exporter.records[before]
		if got := record.EventName(); got != "http.server.request" {
			t.Fatalf("%s event name = %q", tc.path, got)
		}
		if got := record.Severity(); got != tc.severity {
			t.Fatalf("%s severity = %v, want %v", tc.path, got, tc.severity)
		}
		if got := record.SeverityText(); got != tc.text {
			t.Fatalf("%s severity text = %q, want %q", tc.path, got, tc.text)
		}
		wantBody := fmt.Sprintf("GET %s %d", tc.path, tc.status)
		if got := record.Body().AsString(); got != wantBody {
			t.Fatalf("%s body = %q, want %q", tc.path, got, wantBody)
		}

		attrs := make(map[string]attribute.Value, record.AttributesLen())
		record.WalkAttributes(func(kv attribute.KeyValue) bool {
			attrs[string(kv.Key)] = kv.Value
			return true
		})
		if got := attrs["http.request.method"].AsString(); got != http.MethodGet {
			t.Fatalf("%s method = %q", tc.path, got)
		}
		if got := attrs["url.path"].AsString(); got != tc.path {
			t.Fatalf("%s url.path = %q", tc.path, got)
		}
		if got := attrs["http.route"].AsString(); got != tc.path {
			t.Fatalf("%s http.route = %q", tc.path, got)
		}
		if got := attrs["http.response.status_code"].AsInt64(); got != int64(tc.status) {
			t.Fatalf("%s status attribute = %d, want %d", tc.path, got, tc.status)
		}
		if _, ok := attrs["http.server.request.duration_ms"]; !ok {
			t.Fatalf("%s missing duration attribute", tc.path)
		}
		if got := attrs["client.address"].AsString(); got == "" {
			t.Fatalf("%s missing client.address", tc.path)
		}
	}
}

func TestOtelLogWriter(t *testing.T) {
	logger, exporter := newCaptureLogger(t)
	writer := &otelLogWriter{logger: logger}

	input := []byte("hello world\n")
	n, err := writer.Write(input)
	if err != nil || n != len(input) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(input))
	}
	if n, err := writer.Write([]byte("\r\n")); err != nil || n != 2 {
		t.Fatalf("Write(blank) = (%d, %v), want (2, nil)", n, err)
	}

	if len(exporter.records) != 1 {
		t.Fatalf("exported %d records, want 1", len(exporter.records))
	}
	record := exporter.records[0]
	if got := record.Body().AsString(); got != "hello world" {
		t.Fatalf("body = %q, want %q", got, "hello world")
	}
	if got := record.Severity(); got != otellog.SeverityInfo {
		t.Fatalf("severity = %v, want %v", got, otellog.SeverityInfo)
	}
	if got := record.SeverityText(); got != "INFO" {
		t.Fatalf("severity text = %q, want INFO", got)
	}
	if got := record.EventName(); got != "" {
		t.Fatalf("event name = %q, want empty", got)
	}
}

func TestInstallLogOutput(t *testing.T) {
	oldLogWriter := log.Writer()
	oldGinErrorWriter := gin.DefaultErrorWriter
	t.Cleanup(func() {
		log.SetOutput(oldLogWriter)
		gin.DefaultErrorWriter = oldGinErrorWriter
	})

	var nilTel *telemetry
	nilTel.installLogOutput()
	(&telemetry{}).installLogOutput()
	if log.Writer() != oldLogWriter || gin.DefaultErrorWriter != oldGinErrorWriter {
		t.Fatal("installLogOutput changed writers without a log writer")
	}

	tel := &telemetry{logWriter: &bytes.Buffer{}}
	tel.installLogOutput()
	if log.Writer() == oldLogWriter {
		t.Fatal("installLogOutput did not replace the standard log writer")
	}
	if gin.DefaultErrorWriter == oldGinErrorWriter {
		t.Fatal("installLogOutput did not replace gin.DefaultErrorWriter")
	}
}

func TestMiddlewareComposition(t *testing.T) {
	var nilTel *telemetry
	if got := nilTel.middleware(); got != nil {
		t.Fatalf("nil telemetry middleware = %v, want nil", got)
	}

	logger, _ := newCaptureLogger(t)
	tracerProvider := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tracerProvider.Shutdown(context.Background()) })

	cases := []struct {
		name string
		tel  *telemetry
		want int
	}{
		{"logger", &telemetry{logger: logger}, 1},
		{"tracer", &telemetry{tracerProvider: tracerProvider}, 1},
		{"both", &telemetry{logger: logger, tracerProvider: tracerProvider}, 2},
	}
	for _, tc := range cases {
		if got := len(tc.tel.middleware()); got != tc.want {
			t.Fatalf("%s middleware count = %d, want %d", tc.name, got, tc.want)
		}
	}
}

type failingLogExporter struct{}

func (failingLogExporter) Export(context.Context, []sdklog.Record) error { return nil }
func (failingLogExporter) Shutdown(context.Context) error {
	return errors.New("log shutdown failed")
}
func (failingLogExporter) ForceFlush(context.Context) error { return nil }

type failingSpanExporter struct{}

func (failingSpanExporter) ExportSpans(context.Context, []sdktrace.ReadOnlySpan) error {
	return nil
}
func (failingSpanExporter) Shutdown(context.Context) error {
	return errors.New("trace shutdown failed")
}

func TestShutdownHandlesNilAndProviderErrors(t *testing.T) {
	var nilTel *telemetry
	nilTel.shutdown(context.Background())

	(&telemetry{}).shutdown(context.Background())

	loggerProvider := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewSimpleProcessor(failingLogExporter{})),
	)
	tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(failingSpanExporter{}))
	tel := &telemetry{loggerProvider: loggerProvider, tracerProvider: tracerProvider}
	tel.shutdown(context.Background())
}
