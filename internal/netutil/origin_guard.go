package netutil

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

func isLoopbackPeer(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func splitNormalizedHostPort(hostPort, defaultPort string) (string, string) {
	raw := strings.TrimSpace(hostPort)
	if raw == "" {
		return "", ""
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if p == "" {
			p = defaultPort
		}
		return strings.ToLower(strings.Trim(h, "[]")), p
	}
	return strings.ToLower(strings.Trim(raw, "[]")), defaultPort
}

// IsTrustedOrigin reports whether an Origin header belongs to a non-publicly-registerable
// local/LAN address (localhost, loopback, RFC1918 private, link-local, RFC6598 CGNAT 100.64.0.0/10,
// single-label bare LAN hostname, or .lan/.local/.home.arpa) or matches CUBEX_ALLOWED_ORIGINS.
// Publicly registerable suffixes (including *.ts.net) are intentionally NOT trusted for cross-origin
// credentialed CORS unless explicitly listed in CUBEX_ALLOWED_ORIGINS.
func IsTrustedOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Hostname() == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	originNorm := strings.ToLower(u.Scheme + "://" + u.Host)
	if raw := strings.TrimSpace(os.Getenv("CUBEX_ALLOWED_ORIGINS")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			cand := strings.ToLower(strings.TrimRight(strings.TrimSpace(item), "/"))
			if cand != "" && (cand == originNorm || cand == host) {
				return true
			}
		}
	}
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	// Bare single-label LAN hostnames (e.g. http://cubex:2026, http://nas:2026, http://openwrt)
	// cannot be registered on public DNS.
	if !strings.Contains(host, ".") {
		return true
	}
	return strings.HasSuffix(host, ".lan") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".home.arpa")
}

// IsSameOriginRequest reports whether an Origin header matches the request's own Host:port
// without emitting cross-origin CORS headers. To block plain-HTTP LAN DNS-rebinding attacks
// (where http://attacker.example:2026 resolves to a LAN CubeX IP and sends matching Origin+Host),
// multi-label domains outside IsTrustedOrigin are only accepted over HTTPS or via a local loopback
// reverse proxy (127.0.0.1 / ::1).
func IsSameOriginRequest(origin string, r *http.Request) bool {
	if origin == "" || r == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Hostname() == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	defPort := "80"
	if scheme == "https" {
		defPort = "443"
	}
	origHost, origPort := splitNormalizedHostPort(u.Host, defPort)
	reqHost, reqPort := splitNormalizedHostPort(r.Host, defPort)
	if origHost == "" || origHost != reqHost || origPort != reqPort {
		return false
	}
	if scheme == "http" && !IsTrustedOrigin(origin) {
		trustedLoopbackProxy := isLoopbackPeer(r.RemoteAddr) &&
			(strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") ||
				strings.TrimSpace(os.Getenv("CUBEX_TRUST_LOOPBACK_PROXY")) == "1")
		if !trustedLoopbackProxy {
			return false
		}
	}
	return true
}
