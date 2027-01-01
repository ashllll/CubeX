package clashapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewClientNormalizesBaseURLAndAuth(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/connections" && r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(ConnectionsResponse{
				Connections: []ConnectionEntry{{ID: "c1"}},
			})
			return
		}
		if r.URL.Path == "/connections" && r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/cache/fakeip/flush" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	// 故意剥掉 http:// 前缀与追加斜杠，验证构造器能自动规范化
	bareHost := strings.TrimPrefix(srv.URL, "http://") + "/"
	c := NewClient(bareHost, "sec-123", nil)
	if !strings.HasPrefix(c.BaseURL, "http://") {
		t.Fatalf("expected http:// prefix, got %q", c.BaseURL)
	}
	conns, err := c.GetConnections(context.Background())
	if err != nil || len(conns.Connections) != 1 {
		t.Fatalf("GetConnections failed: %v, %+v", err, conns)
	}
	if gotAuth != "Bearer sec-123" {
		t.Fatalf("expected Bearer auth header, got %q", gotAuth)
	}
	if err := c.DeleteAllConnections(context.Background()); err != nil {
		t.Fatalf("DeleteAllConnections failed: %v", err)
	}
	if err := c.FlushFakeIPCache(context.Background()); err != nil {
		t.Fatalf("FlushFakeIPCache failed: %v", err)
	}
}

func TestClientEndpointProviderHotRebindAndEmptyBoundary(t *testing.T) {
	type reqRec struct {
		method string
		path   string
		auth   string
	}
	var oldMu, newMu sync.Mutex
	var oldReqs, newReqs []reqRec

	makeHandler := func(mu *sync.Mutex, dst *[]reqRec, connID string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			*dst = append(*dst, reqRec{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization")})
			mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/connections":
				_ = json.NewEncoder(w).Encode(ConnectionsResponse{Connections: []ConnectionEntry{{ID: connID}}})
			case r.Method == http.MethodGet && r.URL.Path == "/proxies":
				_ = json.NewEncoder(w).Encode(ProxiesResponse{Proxies: map[string]ProxyEntry{"NodeA": {Name: "NodeA", Type: "Shadowsocks"}}})
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/delay"):
				_ = json.NewEncoder(w).Encode(map[string]int{"delay": 42})
			case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
	}

	oldSrv := httptest.NewServer(makeHandler(&oldMu, &oldReqs, "old-conn"))
	defer oldSrv.Close()
	newSrv := httptest.NewServer(makeHandler(&newMu, &newReqs, "new-conn"))
	defer newSrv.Close()

	var curMu sync.RWMutex
	curBase := oldSrv.URL
	curSecret := "secret-v1"
	provider := func() (string, string) {
		curMu.RLock()
		defer curMu.RUnlock()
		return curBase, curSecret
	}

	c := NewClient(oldSrv.URL, "stale-static-secret", nil)
	c.SecretProvider = func() string { return "stale-secret-provider" }
	c.EndpointProvider = provider

	conns, err := c.GetConnections(context.Background())
	if err != nil || len(conns.Connections) != 1 || conns.Connections[0].ID != "old-conn" {
		t.Fatalf("phase1 GetConnections failed: err=%v conns=%+v", err, conns)
	}

	// Hot-rebind to bare host:port + trailing slash with rotated secret.
	curMu.Lock()
	curBase = strings.TrimPrefix(newSrv.URL, "http://") + "/"
	curSecret = "secret-v2"
	curMu.Unlock()

	oldMu.Lock()
	oldReqs = nil
	oldMu.Unlock()

	conns, err = c.GetConnections(context.Background())
	if err != nil || len(conns.Connections) != 1 || conns.Connections[0].ID != "new-conn" {
		t.Fatalf("phase2 GetConnections failed: err=%v conns=%+v", err, conns)
	}

	// Rotate to cleared secret on newSrv: must omit Authorization header (no fallback to stale secret).
	curMu.Lock()
	curBase = newSrv.URL
	curSecret = ""
	curMu.Unlock()

	if _, err := c.GetConnections(context.Background()); err != nil {
		t.Fatalf("phase3 GetConnections failed: %v", err)
	}

	// Rotate to empty base with new secret: must fail cleanly without falling back to stale static BaseURL.
	curMu.Lock()
	curBase = ""
	curSecret = "secret-v3"
	curMu.Unlock()

	if _, err := c.GetConnections(context.Background()); err == nil {
		t.Fatal("expected error when EndpointProvider returns empty base URL")
	}

	oldMu.Lock()
	leakedOld := append([]reqRec(nil), oldReqs...)
	oldMu.Unlock()
	if len(leakedOld) != 0 {
		t.Fatalf("oldSrv received %d requests after rebind: %+v", len(leakedOld), leakedOld)
	}

	newMu.Lock()
	gotNew := append([]reqRec(nil), newReqs...)
	newMu.Unlock()
	if len(gotNew) != 2 || gotNew[0].auth != "Bearer secret-v2" || gotNew[1].auth != "" {
		t.Fatalf("unexpected newSrv requests: %+v", gotNew)
	}

	// Client constructed with empty static BaseURL + EndpointProvider works for all operations including ProbeNodeDelay.
	curMu.Lock()
	curBase = newSrv.URL
	curSecret = "secret-v4"
	curMu.Unlock()

	dynamicOnly := NewClient("", "", nil)
	dynamicOnly.EndpointProvider = provider
	if !dynamicOnly.HasEndpoint() {
		t.Fatal("expected HasEndpoint() true when EndpointProvider is set")
	}
	if _, err := dynamicOnly.GetProxies(context.Background()); err != nil {
		t.Fatalf("dynamicOnly GetProxies failed: %v", err)
	}
	if err := dynamicOnly.SwitchProxy(context.Background(), "GroupA", "NodeA"); err != nil {
		t.Fatalf("dynamicOnly SwitchProxy failed: %v", err)
	}
	if delay, ok := dynamicOnly.ProbeNodeDelay(context.Background(), "NodeA", "http://example.invalid/204", time.Second); !ok || delay != 42 {
		t.Fatalf("dynamicOnly ProbeNodeDelay = (%d, %v), want (42, true)", delay, ok)
	}
}
