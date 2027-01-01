package clashapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestOneShotClientGetVersionAndReloadConfig(t *testing.T) {
	var reloadCalls atomic.Int32
	var gotForce, gotPath, gotAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_ = json.NewEncoder(w).Encode(VersionResponse{
				Meta:    true,
				Version: "v1.19.35",
			})
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			reloadCalls.Add(1)
			gotForce = r.URL.Query().Get("force")
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			gotPath = body["path"]
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli := NewOneShotClient(srv.URL, "test-secret", 2*time.Second)
	tr, ok := cli.HTTPClient.Transport.(*http.Transport)
	if !ok || !tr.DisableKeepAlives {
		t.Fatalf("expected DisableKeepAlives=true on NewOneShotClient transport")
	}

	ctx := context.Background()
	ver, err := cli.GetVersion(ctx)
	if err != nil {
		t.Fatalf("GetVersion failed: %v", err)
	}
	if !ver.Meta || ver.Version != "v1.19.35" {
		t.Fatalf("unexpected version payload: %+v", ver)
	}
	if gotAuth != "Bearer test-secret" {
		t.Fatalf("expected Bearer auth header, got %q", gotAuth)
	}

	if err := cli.ReloadConfig(ctx, "/etc/cubex/config.yaml", false); err != nil {
		t.Fatalf("ReloadConfig(force=false) failed: %v", err)
	}
	if reloadCalls.Load() != 1 || gotForce != "false" || gotPath != "/etc/cubex/config.yaml" {
		t.Fatalf("unexpected reload request: calls=%d force=%q path=%q", reloadCalls.Load(), gotForce, gotPath)
	}
	if err := cli.ReloadConfig(ctx, "", true); err == nil {
		t.Fatalf("expected empty configPath to fail")
	}
}

func TestOneShotClientGetConnectionsRejectsOversizedPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("oversize") == "1" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"connections":[{"id":"`))
			chunk := make([]byte, 64<<10)
			for i := range chunk {
				chunk[i] = 'a'
			}
			written := 0
			const limit = (32 << 20) + (128 << 10)
			for written < limit {
				n, err := w.Write(chunk)
				if err != nil {
					return
				}
				written += n
			}
			_, _ = w.Write([]byte(`"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"connections":[{"id":"c1"},{"id":"c2"}]}`))
	}))
	defer srv.Close()

	cli := NewOneShotClient(srv.URL, "sec", 5*time.Second)
	okResp, err := cli.GetConnections(context.Background())
	if err != nil || okResp == nil || len(okResp.Connections) != 2 {
		t.Fatalf("expected normal GetConnections to return 2 entries, err=%v resp=%+v", err, okResp)
	}

	overCli := NewOneShotClient(srv.URL+"?oversize=1", "sec", 5*time.Second)
	// Query /connections via dedicated server below so path matches exact "/connections".
	_ = overCli
	overSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"connections":[{"id":"`))
		chunk := make([]byte, 64<<10)
		for i := range chunk {
			chunk[i] = 'x'
		}
		for total := 0; total <= (32<<20)+(64<<10); total += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		_, _ = w.Write([]byte(`"}]}`))
	}))
	defer overSrv.Close()

	cli2 := NewOneShotClient(overSrv.URL, "sec", 5*time.Second)
	if resp, err := cli2.GetConnections(context.Background()); err == nil {
		t.Fatalf("expected oversized >32MiB /connections payload to fail rather than truncate silently, got %+v", resp)
	}
}
