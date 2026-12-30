package adblock

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRuleSourceSSRFAndSizeGuard(t *testing.T) {
	mgr := NewManager("http://127.0.0.1:9090")
	mgr.InitStorage(t.TempDir())

	for _, bad := range []string{
		"file:///etc/passwd",
		"http://127.0.0.1:9090/configs",
		"http://localhost:2026/api/health",
		"http://169.254.169.254/latest/meta-data/",
	} {
		if err := mgr.AddRuleSource(RuleSource{ID: "bad", Name: "bad", URL: bad}); err == nil {
			t.Fatalf("expected AddRuleSource to block SSRF URL %q", bad)
		}
	}

	// DNS rebinding to loopback on RefreshRuleSource must also be rejected.
	mgr.lookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	if err := mgr.AddRuleSource(RuleSource{
		ID:         "rebind",
		Name:       "rebind",
		URL:        "http://rules.example.com/adblock.txt",
		RulesCount: 77,
	}); err != nil {
		t.Fatalf("unexpected error adding public URL: %v", err)
	}
	if cnt, err := mgr.RefreshRuleSource("rebind"); err == nil || cnt != 77 {
		t.Fatalf("expected RefreshRuleSource to block resolved loopback IP and keep old count 77, got cnt=%d err=%v", cnt, err)
	}

	// Valid rule source with test private-target opt-in succeeds and ReloadFromDisk restores persisted config.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("! comment\n||ads.example.com^\n||track.example.com^\n"))
	}))
	defer srv.Close()

	mgr.lookupIP = nil
	mgr.SetAllowPrivateTargetsForTest(true)
	if err := mgr.AddRuleSource(RuleSource{ID: "ok-src", Name: "ok", URL: srv.URL}); err != nil {
		t.Fatalf("AddRuleSource with test opt-in failed: %v", err)
	}
	cnt, err := mgr.RefreshRuleSource("ok-src")
	if err != nil || cnt != 2 {
		t.Fatalf("expected 2 rules refreshed, got cnt=%d err=%v", cnt, err)
	}

	// Oversized response (> 16 MiB) must be rejected without crashing or exhausting memory.
	hugeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("||oversized.example.com^\n", 4096))
		written := 0
		for written <= maxRuleSourceResponseBytes+1024 {
			n, wErr := w.Write(chunk)
			if wErr != nil {
				return
			}
			written += n
		}
	}))
	defer hugeSrv.Close()
	if err := mgr.UpdateRuleSource(RuleSource{ID: "ok-src", Name: "ok", URL: hugeSrv.URL, RulesCount: 2}); err != nil {
		t.Fatalf("UpdateRuleSource failed: %v", err)
	}
	if cnt2, err := mgr.RefreshRuleSource("ok-src"); err == nil || cnt2 != 2 {
		t.Fatalf("expected >16MiB rule source to fail and preserve count=2, got cnt=%d err=%v", cnt2, err)
	}

	// Per-target proxy exemption: allowing proxy 127.0.0.1:7890 must still block direct dial to any other loopback port or rebound host.
	dialer := createSafeRuleSourceDialer(false, func(addr string) bool { return addr == "127.0.0.1:7890" }, func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	})
	if _, err := dialer(context.Background(), "tcp", "127.0.0.1:9090"); err == nil {
		t.Fatalf("expected non-proxy loopback port 127.0.0.1:9090 to remain blocked")
	}
	if _, err := dialer(context.Background(), "tcp", "rebind.example.com:80"); err == nil {
		t.Fatalf("expected NO_PROXY rebound hostname resolving to 127.0.0.1:80 to remain blocked")
	}
}
