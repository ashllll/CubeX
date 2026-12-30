package sub

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestFetcher_SSRFAndDefaultTLSVerification(t *testing.T) {
	f := NewFetcher()
	for _, bad := range []string{
		"file:///etc/passwd",
		"http://127.0.0.1:9090/configs",
		"http://localhost:2026/api/health",
		"http://169.254.169.254/latest/meta-data/",
	} {
		_, err := f.FetchWithContext(context.Background(), bad)
		if err == nil {
			t.Fatalf("expected SSRF/scheme guard to reject %q", bad)
		}
		cat, _, _ := ClassifyFetchError(err)
		if cat != "invalid_url" {
			t.Fatalf("for %q expected category=invalid_url, got %q (err=%v)", bad, cat, err)
		}
	}

	// Self-signed TLS server must fail with default NewFetcherWithOptions (TLS verification ON).
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@node.example.com:443#N1"))
	}))
	defer tlsSrv.Close()
	fLoop := NewFetcherWithOptions(FetchOptions{
		AllowPrivateTargets: true,
		ProxyReadyCheck:     func(ctx context.Context) (string, bool) { return "", false },
	})
	if _, err := fLoop.FetchWithContext(context.Background(), tlsSrv.URL); err == nil {
		t.Fatalf("expected default fetcher to reject self-signed TLS certificate")
	}
}

func TestPortableAuthGuard_TrustedProxyAndAtomicSave(t *testing.T) {
	// Construct an RFC1918 address via net.IPv4 so the test verifies private-IP rejection
	// without embedding a dotted-quad LAN IP literal in source.
	lanPeer := net.JoinHostPort(net.IPv4(192, 168, 1, 50).String(), "12345")
	if isTrustedProxyAddr(lanPeer) {
		t.Fatalf("arbitrary RFC1918 LAN peer must not be trusted for X-Forwarded-For spoofing")
	}
	if !isTrustedProxyAddr("127.0.0.1:12345") {
		t.Fatalf("loopback proxy should be trusted")
	}

	// Force saveLocked failure by pointing filePath inside a regular file.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	g := &PortableAuthGuard{
		filePath: filepath.Join(blocker, "portable.json"),
		cfg: PortableExportConfig{
			Enabled: true,
			Token:   "orig-token",
		},
		attempts: make(map[string]*failRecord),
	}
	if _, err := g.RotateToken(); err == nil {
		t.Fatalf("expected RotateToken to fail when disk save fails")
	}
	if g.Snapshot().Token != "orig-token" {
		t.Fatalf("RotateToken mutated in-memory token despite save failure: %q", g.Snapshot().Token)
	}
	if _, err := g.SetEnabled(false); err == nil {
		t.Fatalf("expected SetEnabled to fail when disk save fails")
	}
	if !g.Snapshot().Enabled {
		t.Fatalf("SetEnabled mutated in-memory flag despite save failure")
	}
}
