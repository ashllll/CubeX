package netutil

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsTrustedOriginAndSameOriginRequest(t *testing.T) {
	t.Setenv("CUBEX_ALLOWED_ORIGINS", "")

	rfc1918C := "http://" + net.JoinHostPort(net.IPv4(192, 168, 1, 10).String(), "2026")
	rfc1918A := "http://" + net.JoinHostPort(net.IPv4(10, 0, 0, 5).String(), "2026")
	cgnat := "http://" + net.JoinHostPort(net.IPv4(100, 88, 1, 2).String(), "2026")

	trustedCases := []struct {
		origin string
		want   bool
	}{
		{"", true},
		{"http://localhost:2026", true},
		{"http://127.0.0.1:2026", true},
		{"http://[::1]:2026", true},
		{rfc1918C, true},
		{rfc1918A, true},
		{cgnat, true},
		{"http://nas:2026", true}, // bare single-label LAN hostname
		{"https://cubex.lan", true},
		{"http://gateway.local:2026", true},
		{"http://router.home.arpa", true},
		{"https://attacker.tailnet.ts.net", false},
		{"https://evil.example.com", false},
		{"ftp://localhost:2026", false},
		{"null", false},
	}
	for _, tc := range trustedCases {
		if got := IsTrustedOrigin(tc.origin); got != tc.want {
			t.Errorf("IsTrustedOrigin(%q) = %v, want %v", tc.origin, got, tc.want)
		}
	}

	// Same-origin HTTPS custom FQDN accepted from remote client.
	httpsReq := httptest.NewRequest(http.MethodPost, "/api/v1/config/ir", nil)
	httpsReq.RemoteAddr = "198.51.100.20:54321"
	httpsReq.Host = "router.example.com"
	if !IsSameOriginRequest("https://router.example.com", httpsReq) {
		t.Fatalf("expected same-origin HTTPS custom FQDN accepted")
	}

	// Sec-Fetch-Site: cross-site rejected even if Host matches Origin.
	crossSiteReq := httptest.NewRequest(http.MethodPost, "/api/v1/config/ir", nil)
	crossSiteReq.Host = "router.example.com"
	crossSiteReq.Header.Set("Sec-Fetch-Site", "cross-site")
	if IsSameOriginRequest("https://router.example.com", crossSiteReq) {
		t.Fatalf("expected Sec-Fetch-Site: cross-site rejected")
	}

	// Same-origin plain-HTTP custom FQDN rejected from non-loopback LAN peer AND from plain-HTTP
	// loopback peer without proxy trust opt-in (browser DNS-rebinding defense).
	httpLANReq := httptest.NewRequest(http.MethodPost, "/api/v1/config/ir", nil)
	httpLANReq.RemoteAddr = "192.0.2.50:54321"
	httpLANReq.Host = "rebind.example.com:2026"
	if IsSameOriginRequest("http://rebind.example.com:2026", httpLANReq) {
		t.Fatalf("expected plain-HTTP public FQDN from non-loopback peer rejected")
	}

	httpLoopReq := httptest.NewRequest(http.MethodPost, "/api/v1/config/ir", nil)
	httpLoopReq.RemoteAddr = "127.0.0.1:54321"
	httpLoopReq.Host = "rebind.example.com:2026"
	if IsSameOriginRequest("http://rebind.example.com:2026", httpLoopReq) {
		t.Fatalf("expected untrusted plain-HTTP public FQDN from loopback peer rejected (DNS rebinding)")
	}

	// Accepted via loopback reverse proxy when X-Forwarded-Proto: https is set.
	httpLoopHTTPS := httptest.NewRequest(http.MethodPost, "/api/v1/config/ir", nil)
	httpLoopHTTPS.RemoteAddr = "127.0.0.1:54321"
	httpLoopHTTPS.Host = "proxy.example.com:2026"
	httpLoopHTTPS.Header.Set("X-Forwarded-Proto", "https")
	if !IsSameOriginRequest("http://proxy.example.com:2026", httpLoopHTTPS) {
		t.Fatalf("expected plain-HTTP public FQDN via loopback HTTPS reverse proxy accepted")
	}

	// Accepted via loopback reverse proxy when explicitly opted in with CUBEX_TRUST_LOOPBACK_PROXY=1.
	t.Setenv("CUBEX_TRUST_LOOPBACK_PROXY", "1")
	if !IsSameOriginRequest("http://rebind.example.com:2026", httpLoopReq) {
		t.Fatalf("expected plain-HTTP public FQDN via loopback proxy accepted when CUBEX_TRUST_LOOPBACK_PROXY=1")
	}
	t.Setenv("CUBEX_TRUST_LOOPBACK_PROXY", "")

	t.Setenv("CUBEX_ALLOWED_ORIGINS", "http://node.tailnet.ts.net:2026")
	if !IsTrustedOrigin("http://node.tailnet.ts.net:2026") {
		t.Fatalf("expected CUBEX_ALLOWED_ORIGINS entry to be trusted")
	}
}
