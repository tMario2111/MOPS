package main

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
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
