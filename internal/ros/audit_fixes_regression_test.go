package ros

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAllGeoRuleDefs_LowercaseGeoIPDat(t *testing.T) {
	for _, def := range allGeoRuleDefs {
		if def.Filename == "GeoIP.dat" {
			t.Fatalf("allGeoRuleDefs must use lowercase geoip.dat, got %q", def.Filename)
		}
	}
}

func TestRestTransport_DoesNotTruncateLargeBodyWithTimeout(t *testing.T) {
	large := strings.Repeat("X", 256*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(large))
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	host, port, _ := strings.Cut(addr, ":")
	tr := newRESTTransport(func() ROSConfig {
		return ROSConfig{Host: host, Port: port, Scheme: "http", User: "admin", Password: "pw"}
	}, nil)
	body, err := tr.requestWithTimeout(http.MethodGet, "/rest/system/resource", nil, true, 1024, 5*time.Second)
	if err != nil {
		t.Fatalf("requestWithTimeout failed: %v", err)
	}
	if len(body) != len(large) {
		t.Fatalf("response truncated: got %d bytes, want %d", len(body), len(large))
	}
}

func TestLookupSHA256InManifestAndNonGitHubSkip(t *testing.T) {
	data := []byte("cubex-binary-payload")
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	manifest := hexSum + "  *cubexd-linux-arm64\n"
	if got := lookupSHA256InManifest(manifest, "cubexd-linux-arm64"); got != hexSum {
		t.Fatalf("lookupSHA256InManifest = %q, want %q", got, hexSum)
	}
	tmp := filepath.Join(t.TempDir(), "cubexd-linux-arm64")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		t.Fatal(err)
	}
	actual, err := computeFileSHA256Hex(tmp)
	if err != nil || actual != hexSum {
		t.Fatalf("computeFileSHA256Hex = %q err=%v, want %q", actual, err, hexSum)
	}
	// Non-GitHub host manifest must FAIL CLOSED by default.
	t.Setenv("CUBEX_ALLOW_UNVERIFIED_UPGRADE", "")
	if err := verifyAssetSHA256FromDirectManifest("https://mirror.example.com/SHA256SUMS", "cubexd-linux-arm64", tmp); err == nil {
		t.Fatalf("expected non-GitHub manifest to fail closed by default")
	}
	// Non-HTTPS manifest must FAIL CLOSED by default.
	if err := verifyAssetSHA256FromDirectManifest("http://github.com/org/repo/releases/download/v1/SHA256SUMS", "cubexd-linux-arm64", tmp); err == nil {
		t.Fatalf("expected non-HTTPS manifest to fail closed by default")
	}
	// Explicit CUBEX_ALLOW_UNVERIFIED_UPGRADE=1 allows override when manifest is unavailable.
	t.Setenv("CUBEX_ALLOW_UNVERIFIED_UPGRADE", "1")
	if err := verifyAssetSHA256FromDirectManifest("https://mirror.example.com/SHA256SUMS", "cubexd-linux-arm64", tmp); err != nil {
		t.Fatalf("expected CUBEX_ALLOW_UNVERIFIED_UPGRADE=1 override to succeed, got %v", err)
	}
}

func TestUpdateGeoData_RollsBackOnReloadFailure(t *testing.T) {
	payload := bytes.Repeat([]byte{0x4d}, 1200000)
	mockCDN := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer mockCDN.Close()

	workDir := t.TempDir()
	rt := newDeviceRuntime(workDir, "192.0.2.1")
	rt.SetURLOptimizer(func(_ string) string { return mockCDN.URL + "/mock.bin" })
	etcDir := rt.resolveEtcDir()
	rulesDir := filepath.Join(etcDir, "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(rulesDir, "openai.mrs")
	origContent := []byte("original-openai-mrs-content")
	if err := os.WriteFile(existing, origContent, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := rt.UpdateGeoData(func() error {
		return errors.New("simulated core reload failure")
	})
	if err == nil {
		t.Fatalf("expected UpdateGeoData to fail and roll back when reloadCoreFn fails")
	}
	got, rErr := os.ReadFile(existing)
	if rErr != nil {
		t.Fatalf("existing rule file missing after rollback: %v", rErr)
	}
	if !bytes.Equal(got, origContent) {
		t.Fatalf("expected rule file rolled back to original content, got %d bytes", len(got))
	}
}

func TestUpdateGeoData_AbortsSwapOnPartialStagingFailure(t *testing.T) {
	payload := bytes.Repeat([]byte{0x4d}, 1200000)
	mockCDN := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "openai") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer mockCDN.Close()

	workDir := t.TempDir()
	rt := newDeviceRuntime(workDir, "192.0.2.1")
	rt.SetURLOptimizer(func(u string) string {
		if strings.Contains(u, "openai") {
			return mockCDN.URL + "/openai.mrs"
		}
		return mockCDN.URL + "/mock.bin"
	})
	etcDir := rt.resolveEtcDir()
	rulesDir := filepath.Join(etcDir, "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(rulesDir, "openai.mrs")
	origContent := []byte("original-openai-mrs-keep")
	if err := os.WriteFile(existing, origContent, 0644); err != nil {
		t.Fatal(err)
	}

	reloaded := false
	_, err := rt.UpdateGeoData(func() error {
		reloaded = true
		return nil
	})
	if err == nil {
		t.Fatalf("expected UpdateGeoData to abort when a staged download fails")
	}
	if reloaded {
		t.Fatalf("reloadCoreFn must not be called when staging had failures")
	}
	got, rErr := os.ReadFile(existing)
	if rErr != nil || !bytes.Equal(got, origContent) {
		t.Fatalf("expected existing rule file untouched on partial staging failure, err=%v len=%d", rErr, len(got))
	}
}
