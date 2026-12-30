package netenv

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLookupOUIAndHTTPSignatures(t *testing.T) {
	cases := []struct {
		mac      string
		wantFam  string
		wantPlat string
		wantKey  string
	}{
		{"D4:CA:6D:11:22:33", "routeros", "routeros", ""},
		{"28:6c:07:aa:bb:cc", "consumer", "manual", "xiaomi"},
		{"AC:9E:17:01:02:03", "consumer", "manual", "asus"},
		{"50:D4:F7:AA:BB:CC", "consumer", "manual", "tplink"},
		{"C8:D1:5E:12:34:56", "consumer", "manual", "huawei"},
		{"94:83:C4:11:22:33", "openwrt", "openwrt", ""},
		{"74:AC:B9:11:22:33", "unifi", "unifi", ""},
	}
	for _, tc := range cases {
		_, fam, plat, key, ok := LookupOUI(tc.mac)
		if !ok || fam != tc.wantFam || plat != tc.wantPlat || key != tc.wantKey {
			t.Fatalf("LookupOUI(%s) = (ok=%v fam=%s plat=%s key=%s), want (%s, %s, %s)", tc.mac, ok, fam, plat, key, tc.wantFam, tc.wantPlat, tc.wantKey)
		}
	}

	httpCases := []struct {
		sig      string
		wantPlat string
		wantFam  string
	}{
		{"<html><title>RouterOS router configuration page</title></html>", "routeros", "routeros"},
		{"Server: iKuai Web Console", "ikuai", "ikuai"},
		{"<title>iStoreOS - LuCI</title>", "openwrt", "openwrt"},
		{"Location: /cgi-bin/luci/", "openwrt", "openwrt"},
		{"<title>MiWiFi 路由器</title>", "manual", "consumer"},
		{"<html><head><title>UniFi OS</title></head></html>", "unifi", "unifi"},
		{"<title>UniFi Network</title>", "unifi", "unifi"},
		{"Server: Ubiquiti", "unifi", "unifi"},
		{"Location: /manage", "unifi", "unifi"},
	}
	for _, tc := range httpCases {
		_, fam, plat, _, _, ok := MatchRouterHTTPSignature(tc.sig)
		if !ok || fam != tc.wantFam || plat != tc.wantPlat {
			t.Fatalf("MatchRouterHTTPSignature(%q) = (ok=%v fam=%s plat=%s), want (%s, %s)", tc.sig, ok, fam, plat, tc.wantFam, tc.wantPlat)
		}
	}
}

func TestLookupMACInARPFile(t *testing.T) {
	arpContent := `IP address       HW type     Flags       HW address            Mask     Device
192.168.50.1     0x1         0x2         ac:9e:17:12:34:56     *        eth0
192.168.50.9     0x1         0x0         00:00:00:00:00:00     *        eth0
`
	tmp := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(tmp, []byte(arpContent), 0644); err != nil {
		t.Fatal(err)
	}
	if mac := lookupMACInARPFile(tmp, "192.168.50.1"); mac != "AC:9E:17:12:34:56" {
		t.Fatalf("expected AC:9E:17:12:34:56, got %q", mac)
	}
	if mac := lookupMACInARPFile(tmp, "192.168.50.9"); mac != "" {
		t.Fatalf("expected empty MAC for incomplete ARP entry, got %q", mac)
	}
}

func TestProbeGatewayHTTPUniFiOSThroughHTTPSRedirect(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/manage" {
			t.Errorf("expected HTTPS redirect to /manage, got %s", r.URL.Path)
		}
		_, _ = w.Write([]byte("<html><head><title>UniFi OS</title></head></html>"))
	}))
	defer tlsSrv.Close()

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsSrv.URL+"/manage", http.StatusFound)
	}))
	defer plainSrv.Close()

	_, family, platform, _, hint, ok := probeGatewayHTTP(strings.TrimPrefix(plainSrv.URL, "http://"))
	if !ok || family != "unifi" || platform != "unifi" || hint != "UniFi OS" {
		t.Fatalf("probeGatewayHTTP() = (ok=%v family=%s platform=%s hint=%s), want unifi/UniFi OS", ok, family, platform, hint)
	}
}

func TestProbeGatewayHTTPRejectsCrossHostHTTPSRedirect(t *testing.T) {
	crossHostCalled := false
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		crossHostCalled = true
		_, _ = w.Write([]byte("<html><head><title>UniFi OS</title></head></html>"))
	}))
	defer tlsSrv.Close()

	crossURL := strings.Replace(tlsSrv.URL, "127.0.0.1", "localhost", 1) + "/secret"
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", crossURL)
		w.WriteHeader(http.StatusFound)
	}))
	defer plainSrv.Close()

	_, _, _, _, _, _ = probeGatewayHTTP(strings.TrimPrefix(plainSrv.URL, "http://"))
	if crossHostCalled {
		t.Fatal("probeGatewayHTTP must not follow cross-host HTTPS redirect")
	}
}

func TestDetectRouterFingerprintFastBoundedOnHungGateway(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("<html><title>UniFi OS</title></html>"))
	}))
	defer srv.Close()
	gw := strings.TrimPrefix(srv.URL, "http://")

	start := time.Now()
	fp := DetectRouterFingerprintFast(gw)
	elapsed := time.Since(start)
	if elapsed > 250*time.Millisecond {
		t.Fatalf("DetectRouterFingerprintFast blocked %v on hung gateway", elapsed)
	}
	if fp.GatewayIP != gw {
		t.Fatalf("expected gateway ip %q, got %q", gw, fp.GatewayIP)
	}
}

func TestDetectRouterFingerprintUniFiOS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>UniFi OS</title></head></html>"))
	}))
	defer srv.Close()

	fp := DetectRouterFingerprint(strings.TrimPrefix(srv.URL, "http://"), true)
	if fp.Family != "unifi" || fp.RecommendedPlatform != "unifi" || fp.Source != "http" || fp.Confidence != "high" {
		t.Fatalf("DetectRouterFingerprint() = (family=%s platform=%s source=%s confidence=%s), want unifi/unifi/http/high",
			fp.Family, fp.RecommendedPlatform, fp.Source, fp.Confidence)
	}
}
