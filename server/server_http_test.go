package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestRunHTTPReturnsListenError(t *testing.T) {
	err := runHTTP(http.NewServeMux(), "invalid-address")
	if err == nil {
		t.Fatal("runHTTP() error = nil, want listen error")
	}
}

func TestServeHTTPShutsDownWhenContextCanceled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("listener.Close() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &http.Server{Addr: addr, Handler: http.NewServeMux()}
	result := make(chan error, 1)
	go func() {
		result <- serveHTTP(ctx, server)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not start listening")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("serveHTTP() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serveHTTP() did not return after context cancellation")
	}
}
