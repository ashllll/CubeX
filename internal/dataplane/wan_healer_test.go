package dataplane

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWANHealer_FlushStaleConnections(t *testing.T) {
	deleteCalled := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/connections" {
			deleteCalled = true
			if r.Header.Get("Authorization") != "Bearer test-secret" {
				t.Errorf("unexpected auth header: %s", r.Header.Get("Authorization"))
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	healedReason := ""
	healer := NewWANHealer(server.URL, "test-secret", func(reason string) {
		healedReason = reason
	})

	err := healer.FlushStaleConnections(context.Background(), "PPPoE Redial")
	if err != nil {
		t.Fatalf("FlushStaleConnections failed: %v", err)
	}
	if !deleteCalled {
		t.Error("expected DELETE /connections to be called")
	}
	if healedReason != "PPPoE Redial" {
		t.Errorf("expected reason 'PPPoE Redial', got %s", healedReason)
	}
}

func TestWANHealer_WatchGatewayTransition(t *testing.T) {
	for _, tc := range []struct {
		name   string
		probes [][2]bool
		want   int32
	}{
		{"confirmed recovery", [][2]bool{{true, true}, {false, true}, {true, true}}, 1},
		{"unknown is not down", [][2]bool{{true, true}, {false, false}, {true, true}}, 0},
		{"unknown is not recovery", [][2]bool{{false, true}, {true, false}, {false, true}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var flushCount atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete && r.URL.Path == "/connections" {
					flushCount.Add(1)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			callIdx := 0
			probeFn := func() (bool, bool) {
				if callIdx == len(tc.probes) {
					cancel()
					return false, false
				}
				result := tc.probes[callIdx]
				callIdx++
				return result[0], result[1]
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				NewWANHealer(server.URL, "", nil).WatchGatewayTransition(ctx, time.Millisecond, probeFn)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("watcher did not stop")
			}
			if got := flushCount.Load(); got != tc.want {
				t.Fatalf("flushes=%d want %d", got, tc.want)
			}
		})
	}
}

func TestWANHealer_BareHostPortAndErrorPropagation(t *testing.T) {
	var shouldFail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if shouldFail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	bare := strings.TrimPrefix(srv.URL, "http://")
	h := NewWANHealer(bare, "", nil)
	if err := h.FlushStaleConnections(context.Background(), "bare-host-test"); err != nil {
		t.Fatalf("expected bare host:port to normalize and succeed, got: %v", err)
	}

	shouldFail.Store(true)
	if err := h.FlushStaleConnections(context.Background(), "fail-test"); err == nil {
		t.Fatalf("expected explicit error when Clash API returns 500")
	}
}
