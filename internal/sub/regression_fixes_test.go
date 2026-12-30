package sub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestParseURILinkShadowsocksBase64AndLegacyRawConfig(t *testing.T) {
	cipherPass := []byte("aes-256-gcm:p@ss:word")
	newLink := fmt.Sprintf("ss://%s@198.51.100.10:8388#NewSS", base64.RawURLEncoding.EncodeToString(cipherPass))
	n1, err := ParseURILink(newLink)
	if err != nil {
		t.Fatalf("parse new ss link: %v", err)
	}
	if n1.Type != "shadowsocks" || n1.Server != "198.51.100.10" || n1.Port != 8388 || n1.Cipher != "aes-256-gcm" || n1.Password != "p@ss:word" {
		t.Fatalf("unexpected new ss node: %+v", n1)
	}
	if n1.RawConfig == nil || n1.RawConfig["cipher"] != "aes-256-gcm" || n1.RawConfig["password"] != "p@ss:word" || n1.RawConfig["server"] != "198.51.100.10" {
		t.Fatalf("missing ss RawConfig: %+v", n1.RawConfig)
	}
	legacyPayload := base64.RawStdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:legacy-pass@198.51.100.11:9443"))
	n2, err := ParseURILink("ss://" + legacyPayload + "#LegacySS")
	if err != nil {
		t.Fatalf("parse legacy ss link: %v", err)
	}
	if n2.Type != "shadowsocks" || n2.Server != "198.51.100.11" || n2.Port != 9443 || n2.Cipher != "chacha20-ietf-poly1305" || n2.Password != "legacy-pass" {
		t.Fatalf("unexpected legacy ss node: %+v", n2)
	}
	if n2.RawConfig == nil || n2.RawConfig["cipher"] != "chacha20-ietf-poly1305" || n2.RawConfig["password"] != "legacy-pass" {
		t.Fatalf("legacy ss missing RawConfig: %+v", n2.RawConfig)
	}
	n3, err := ParseURILink("ss://aes-256-gcm:plain-pass@198.51.100.12:8388#PlainSS")
	if err != nil {
		t.Fatalf("parse plain ss link: %v", err)
	}
	if n3.Cipher != "aes-256-gcm" || n3.Password != "plain-pass" || n3.Port != 8388 {
		t.Fatalf("plain ss credentials broken: %+v", n3)
	}
}

func TestParseURILinkRecognizesAllowInsecureAliases(t *testing.T) {
	links := []string{
		"vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&allowInsecure=1#v1",
		"vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&allow_insecure=true#v2",
		"trojan://pass@198.51.100.10:443?sni=example.test&allowInsecure=true#t1",
		"hysteria2://pass@198.51.100.10:443?sni=example.test&allow_insecure=1#h1",
		"anytls://pass@198.51.100.10:443?sni=example.test&allowInsecure=1#a1",
		"https://user:pass@198.51.100.10:8443?sni=example.test&allow_insecure=true#p1",
	}
	for _, link := range links {
		node, err := ParseURILink(link)
		if err != nil {
			t.Fatalf("parse %q: %v", link, err)
		}
		if !node.SkipCertVerify {
			t.Fatalf("expected SkipCertVerify for %q", link)
		}
	}
}

func TestHandleShadowrocketRealityHostPortAndEscapedCredentials(t *testing.T) {
	ir := &schema.ConfigIR{
		Meta: schema.MetaConfig{ActiveEngine: "mihomo", ProxyMode: "rule"},
		Proxies: []schema.ProxyNode{
			{
				Name: "Reality Node", Type: "vless", Server: "198.51.100.10", Port: 443, UUID: "11111111-1111-1111-1111-111111111111",
				Flow: "xtls-rprx-vision", TLS: true, SNI: "example.test",
				RawConfig: map[string]any{
					"reality-opts":       map[string]any{"public-key": "pubkey123", "short-id": "abcd", "spider-x": "/spx"},
					"client-fingerprint": "chrome",
				},
			},
			{
				Name: "Socks IPv6", Type: "socks5", Server: "2001:db8::10", Port: 1080,
				RawConfig: map[string]any{"username": "user@x", "password": "p a:ss"},
			},
			{
				Name: "HTTP Creds", Type: "http", Server: "198.51.100.11", Port: 8080,
				RawConfig: map[string]any{"username": "user@x", "password": "p a:ss"},
			},
		},
	}
	center := NewCenterWithWorkDir(t.TempDir(), func() *schema.ConfigIR { return ir })
	tok := center.AuthGuard().Snapshot().Token
	req := httptest.NewRequest(http.MethodGet, "/?token="+url.QueryEscape(tok), nil)
	rec := httptest.NewRecorder()
	center.HandleShadowrocket(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("shadowrocket handler status=%d body=%s", rec.Code, rec.Body.String())
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
	if err != nil {
		t.Fatalf("decode export base64: %v", err)
	}
	var vlessURL *url.URL
	var socksURL *url.URL
	var httpURL *url.URL
	for _, line := range strings.Split(string(decoded), "\n") {
		u, err := url.Parse(line)
		if err != nil {
			t.Fatalf("parse exported link %q: %v", line, err)
		}
		switch u.Scheme {
		case "vless":
			vlessURL = u
		case "socks5":
			socksURL = u
		case "http":
			httpURL = u
		}
	}
	if vlessURL == nil || socksURL == nil || httpURL == nil {
		t.Fatalf("missing exported links: %s", decoded)
	}
	q := vlessURL.Query()
	for k, want := range map[string]string{
		"security": "reality", "pbk": "pubkey123", "sid": "abcd", "spx": "/spx", "fp": "chrome", "flow": "xtls-rprx-vision",
	} {
		if q.Get(k) != want {
			t.Fatalf("reality export query %s=%q, want %q (url=%s)", k, q.Get(k), want, vlessURL.String())
		}
	}
	if socksURL.Host != "[2001:db8::10]:1080" {
		t.Fatalf("socks5 host:port not JoinHostPort formatted: %s", socksURL.Host)
	}
	wantUserinfo := url.UserPassword("user@x", "p a:ss").String()
	for name, u := range map[string]*url.URL{"socks5": socksURL, "http": httpURL} {
		if u.User == nil || u.User.String() != wantUserinfo {
			t.Fatalf("%s credentials not url-escaped: got %v want %s", name, u.User, wantUserinfo)
		}
	}
}

func isBlockedByDialer(ip net.IP) error {
	dial := createDualStackDialerWithLookup(false, func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{ip}, nil
	})
	_, err := dial(context.Background(), "tcp", "example.test:80")
	return err
}

func TestSSRFBlocksPrivateCGNATFakeIPMulticastAndULA(t *testing.T) {
	blocked := []net.IP{
		net.IPv4(192, 168, 1, 10),
		net.IPv4(10, 1, 2, 3),
		net.IPv4(172, 20, 1, 1),
		net.IPv4(100, 64, 0, 1),
		net.IPv4(198, 18, 0, 1),
		net.IPv4(224, 0, 0, 1),
		net.IPv4(127, 0, 0, 1),
		net.IPv4(169, 254, 1, 1),
		net.IPv4(0, 0, 0, 0),
		net.ParseIP("fd12:3456::1"),
	}
	for _, ip := range blocked {
		if !isBlockedSSRFIP(ip) {
			t.Fatalf("expected isBlockedSSRFIP(%s) true", ip)
		}
		if err := validateSubscriptionURL("http://"+net.JoinHostPort(ip.String(), "80")+"/sub", false); err == nil {
			t.Fatalf("expected literal private host %s blocked by validateSubscriptionURL", ip)
		}
	}
	if isBlockedSSRFIP(net.IPv4(198, 51, 100, 10)) {
		t.Fatal("public TEST-NET address must not be blocked")
	}
	for _, ip := range []net.IP{net.IPv4(10, 1, 2, 3), net.IPv4(100, 64, 0, 1), net.ParseIP("fd12:3456::1")} {
		if err := isBlockedByDialer(ip); err == nil {
			t.Fatalf("expected resolved private/CGNAT/ULA address %s to be blocked by dialer", ip)
		}
	}
	t.Setenv("CUBEX_ALLOW_PRIVATE_SUB_TARGETS", "1")
	if err := validateSubscriptionURL("http://"+net.JoinHostPort(net.IPv4(10, 1, 2, 3).String(), "80")+"/sub", false); err != nil {
		t.Fatalf("env override should allow private target: %v", err)
	}
}

func TestPortableAndSnapshotWritesUseAtomicConfigWriter(t *testing.T) {
	for _, file := range []string{"portable.go", "snapshots.go"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "config.WriteFileAtomic") {
			t.Fatalf("%s must persist via config.WriteFileAtomic(..., 0600)", file)
		}
	}
	dir := t.TempDir()
	g := NewPortableAuthGuard(dir)
	cfgPath := filepath.Join(config.ResolveStorageLayout(dir).DataDir, "portable_export.json")
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("portable config not persisted: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("portable config permissions=%o, want 600", info.Mode().Perm())
	}
	if data, _ := json.Marshal(g.Snapshot()); len(data) == 0 {
		t.Fatal("invalid portable snapshot")
	}
}
