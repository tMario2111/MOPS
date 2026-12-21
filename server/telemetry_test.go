package main

import (
	"context"
	"testing"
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
