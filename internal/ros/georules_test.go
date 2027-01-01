package ros

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllGeoRuleDefs_UpstreamURLsAndVerifiedSet(t *testing.T) {
	urlByFile := make(map[string]string, len(allGeoRuleDefs))
	seenURLs := make(map[string]string, len(allGeoRuleDefs))

	bannedSubstrings := []string{
		"/meta/geo/geosite/rules/",
		"/meta/geo/geoip/rules/",
		"/sing/geo/geosite/rules/",
		"/sing/geo/geoip/rules/",
		"/release/GeoIP.dat",
		"google-deepmind.mrs",
		"windows-update.mrs",
		"playstation@cn.mrs",
		"sony@cn.mrs",
		"blizzard@cn.mrs",
		"pypi.mrs",
		"geoip/apple.mrs",
		"epicgames@cn.mrs",
		"geosite/cn_domain.mrs",
		"geoip/cn_ip.mrs",
		"geosite/privacy_domain.mrs",
		"geosite/cn_not_domain.mrs",
		"geosite/gfw_domain.mrs",
		"geoip/telegram_ip.mrs",
	}

	for _, def := range allGeoRuleDefs {
		if prev, dup := urlByFile[def.Filename]; dup {
			t.Fatalf("duplicate Filename %q in allGeoRuleDefs (prev URL %q, new URL %q)", def.Filename, prev, def.URL)
		}
		urlByFile[def.Filename] = def.URL

		if strings.HasSuffix(def.Filename, ".mrs") {
			if prevFile, dup := seenURLs[def.URL]; dup {
				t.Fatalf("duplicate MRS URL %q shared by %q and %q", def.URL, prevFile, def.Filename)
			}
			seenURLs[def.URL] = def.Filename
		}

		for _, bad := range bannedSubstrings {
			if strings.Contains(def.URL, bad) {
				t.Fatalf("banned/404 URL substring %q found in def %q -> %q", bad, def.Filename, def.URL)
			}
		}
		if def.Filename == "rules/google-deepmind.mrs" || def.Filename == "rules/google-deepmind.srs" {
			t.Fatalf("duplicate/stale %q must be removed from allGeoRuleDefs", def.Filename)
		}
	}

	wantURLSuffix := map[string]string{
		"rules/cn_domain.mrs":                        "/meta/geo/geosite/cn.mrs",
		"rules/cn_ip.mrs":                            "/meta/geo/geoip/cn.mrs",
		"rules/cn_not_domain.mrs":                    "/meta/geo/geosite/geolocation-!cn.mrs",
		"rules/gfw_domain.mrs":                       "/meta/geo/geosite/gfw.mrs",
		"rules/telegram_ip.mrs":                      "/meta/geo/geoip/telegram.mrs",
		"rules/private.mrs":                          "/meta/geo/geosite/private.mrs",
		"rules/geoip-private.mrs":                    "/meta/geo/geoip/private.mrs",
		"rules/category-game-platforms-download.mrs": "/meta/geo/geosite/category-game-platforms-download.mrs",
		"rules/win-update.mrs":                       "/meta/geo/geosite/win-update.mrs",
		"rules/microsoft@cn.mrs":                     "/meta/geo/geosite/microsoft@cn.mrs",
		"rules/steam@cn.mrs":                         "/meta/geo/geosite/steam@cn.mrs",
		"rules/category-games@cn.mrs":                "/meta/geo/geosite/category-games@cn.mrs",
		"rules/apple@cn.mrs":                         "/meta/geo/geosite/apple@cn.mrs",
		"rules/nvidia@cn.mrs":                        "/meta/geo/geosite/nvidia@cn.mrs",
		"rules/xbox@cn.mrs":                          "/meta/geo/geosite/xbox@cn.mrs",
		"rules/anthropic.mrs":                        "/meta/geo/geosite/anthropic.mrs",
		"rules/category-ai-chat-!cn.mrs":             "/meta/geo/geosite/category-ai-chat-!cn.mrs",
		"rules/huggingface.mrs":                      "/meta/geo/geosite/huggingface.mrs",
		"rules/docker.mrs":                           "/meta/geo/geosite/docker.mrs",
		"rules/xbox.mrs":                             "/meta/geo/geosite/xbox.mrs",
		"rules/ubisoft.mrs":                          "/meta/geo/geosite/ubisoft.mrs",
		"geoip.dat":                                  "/release/geoip.dat",
		"rules/privacy.srs":                          "/sing/geo/geosite/private.srs",
		"rules/cn_domain.srs":                        "/sing/geo/geosite/cn.srs",
		"rules/cn_ip.srs":                            "/sing/geo/geoip/cn.srs",
		"rules/cn_not_domain.srs":                    "/sing/geo/geosite/geolocation-!cn.srs",
		"rules/gfw.srs":                              "/sing/geo/geosite/gfw.srs",
		"rules/telegram_ip.srs":                      "/sing/geo/geoip/telegram.srs",
		"rules/zoom.srs":                             "/sing/geo/geosite/zoom.srs",
		"rules/openai.srs":                           "/sing/geo/geosite/openai.srs",
	}

	for fn, suffix := range wantURLSuffix {
		got, ok := urlByFile[fn]
		if !ok {
			t.Fatalf("missing required official rule def %q", fn)
		}
		if !strings.HasSuffix(got, suffix) {
			t.Fatalf("rule %q URL = %q, want suffix %q", fn, got, suffix)
		}
	}
}

func TestDownloadFileContext_CubexPathAndSmallRuleSets(t *testing.T) {
	mrs54 := bytes.Repeat([]byte{0x4d}, 54)
	copy(mrs54, []byte{0x28, 0xb5, 0x2f, 0xfd})
	srs68 := bytes.Repeat([]byte{0x53}, 68)
	copy(srs68, []byte("SRS\x03"))
	tiny10 := bytes.Repeat([]byte{0x01}, 10)
	htmlErr := []byte("<!doctype html><html><body>not found</body></html>0123456789")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xbox@cn.mrs":
			_, _ = w.Write(mrs54)
		case "/zoom.srs":
			_, _ = w.Write(srs68)
		case "/tiny.mrs":
			_, _ = w.Write(tiny10)
		case "/html.mrs":
			_, _ = w.Write(htmlErr)
		case "/cubexd-linux-arm64":
			_, _ = w.Write(bytes.Repeat([]byte{0x7f}, 1024))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rt := newDeviceRuntime(t.TempDir(), "192.0.2.1")
	// Path intentionally contains "/cubex/" to mirror /opt/cubex/store/etc/rules/*.mrs.
	rulesDir := filepath.Join(t.TempDir(), "opt", "cubex", "store", "etc", "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. 54-byte .mrs with .tmp suffix under /cubex/ must succeed with mode 0644.
	mrsTmp := filepath.Join(rulesDir, "xbox@cn.mrs.tmp")
	if err := rt.downloadFileContext(context.Background(), srv.URL+"/xbox@cn.mrs", mrsTmp); err != nil {
		t.Fatalf("54B xbox@cn.mrs under /cubex/ path failed: %v", err)
	}
	fi, err := os.Stat(mrsTmp)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != 54 {
		t.Fatalf("size = %d, want 54", fi.Size())
	}
	if perm := fi.Mode().Perm(); perm != 0644 {
		t.Fatalf("data file perm = %o, want 0644", perm)
	}

	// 2. 68-byte .srs with .tmp suffix under /cubex/ must succeed with mode 0644.
	srsTmp := filepath.Join(rulesDir, "zoom.srs.tmp")
	if err := rt.downloadFileContext(context.Background(), srv.URL+"/zoom.srs", srsTmp); err != nil {
		t.Fatalf("68B zoom.srs under /cubex/ path failed: %v", err)
	}
	if fi, err := os.Stat(srsTmp); err != nil || fi.Mode().Perm() != 0644 {
		t.Fatalf("zoom.srs perm mismatch: err=%v mode=%v", err, fi.Mode().Perm())
	}

	// 3. 10-byte .mrs must still be rejected.
	if err := rt.downloadFileContext(context.Background(), srv.URL+"/tiny.mrs", filepath.Join(rulesDir, "tiny.mrs.tmp")); err == nil {
		t.Fatalf("expected 10B .mrs to be rejected")
	}

	// 4. 58-byte HTML error page disguised as .mrs must still be rejected.
	if err := rt.downloadFileContext(context.Background(), srv.URL+"/html.mrs", filepath.Join(rulesDir, "html.mrs.tmp")); err == nil {
		t.Fatalf("expected HTML error page to be rejected")
	}

	// 5. Real binary package basename must still enforce the 5 MiB minimum.
	binPath := filepath.Join(t.TempDir(), "cubexd-linux-arm64")
	if err := rt.downloadFileContext(context.Background(), srv.URL+"/cubexd-linux-arm64", binPath); err == nil {
		t.Fatalf("expected 1KB binary package cubexd-linux-arm64 to be rejected")
	}
}
