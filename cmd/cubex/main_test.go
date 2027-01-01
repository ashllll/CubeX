package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeSwitchEngine(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"mihomo", "mihomo", true},
		{"CLASH-META", "mihomo", true},
		{"sing", "singbox", true},
		{"sing-box", "singbox", true},
		{"sb", "singbox", true},
		{"typo-engine", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, err := normalizeSwitchEngine(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("normalizeSwitchEngine(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("normalizeSwitchEngine(%q) expected error, got %q", tc.in, got)
		}
	}
}

func TestValidateCLIPassword(t *testing.T) {
	if _, err := validateCLIPassword("  a "); err == nil {
		t.Fatal("expected whitespace-padded short password to fail")
	}
	if _, err := validateCLIPassword("    "); err == nil {
		t.Fatal("expected blank password to fail")
	}
	got, err := validateCLIPassword("  secret123  ")
	if err != nil || got != "secret123" {
		t.Fatalf("validateCLIPassword got (%q, %v), want (\"secret123\", nil)", got, err)
	}
}

func TestDoJSONRequestUsesSlowClientAndBearerToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	t.Setenv("CUBEX_API", srv.URL)
	t.Setenv("CUBEX_TOKEN", "unit-test-token")
	body, code, err := doJSONGetSlow("/health/full-audit")
	if err != nil || code != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("unexpected response: code=%d err=%v body=%q", code, err, string(body))
	}
	if gotAuth != "Bearer unit-test-token" {
		t.Fatalf("Authorization = %q, want Bearer unit-test-token", gotAuth)
	}
}

func TestPerformRollback_ValidatesAndSwaps(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "cubexd")
	bakPath := binPath + ".bak"

	// Missing .bak must fail
	if _, err := performRollback(rollbackOptions{BinPath: binPath, CheckELF: true}); err == nil {
		t.Fatal("expected error when .bak missing")
	}

	// Non-ELF .bak must fail
	_ = os.WriteFile(binPath, []byte("\x7fELFcurrent"), 0755)
	_ = os.WriteFile(bakPath, []byte("not-elf"), 0755)
	if _, err := performRollback(rollbackOptions{BinPath: binPath, CheckELF: true}); err == nil {
		t.Fatal("expected error for non-ELF .bak")
	}

	// Failing smoke test must abort without swapping
	_ = os.WriteFile(bakPath, []byte("\x7fELFprevious"), 0755)
	if _, err := performRollback(rollbackOptions{
		BinPath:  binPath,
		CheckELF: true,
		SmokeTest: func(string) error {
			return fmt.Errorf("smoke fail")
		},
	}); err == nil {
		t.Fatal("expected error when smoke test fails")
	}
	cur, _ := os.ReadFile(binPath)
	if string(cur) != "\x7fELFcurrent" {
		t.Fatalf("binary must remain unchanged after smoke fail, got %q", string(cur))
	}

	// Valid swap exchanges cubexd <-> cubexd.bak (single snapshot retained)
	if _, err := performRollback(rollbackOptions{
		BinPath:   binPath,
		CheckELF:  true,
		SmokeTest: func(string) error { return nil },
	}); err != nil {
		t.Fatalf("expected rollback success, got %v", err)
	}
	cur, _ = os.ReadFile(binPath)
	bak, _ := os.ReadFile(bakPath)
	if string(cur) != "\x7fELFprevious" || string(bak) != "\x7fELFcurrent" {
		t.Fatalf("unexpected swap contents: cur=%q bak=%q", string(cur), string(bak))
	}
}

func TestValidateAndApplyConsolePort(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	_ = os.MkdirAll(dataDir, 0755)
	_ = os.WriteFile(filepath.Join(dataDir, "config.ir.json"), []byte(`{"network":{"mixed_port":17890,"clash_api_port":17891,"clash_port":17892}}`), 0600)

	for _, bad := range []string{"0", "65536", "abc", "53", "7890", "7891", "9090", "17890", "17891", "17892"} {
		if _, err := validateConsolePort(bad, dataDir); err == nil {
			t.Fatalf("expected port %q to be rejected", bad)
		}
	}
	port, err := validateConsolePort("3026", dataDir)
	if err != nil || port != 3026 {
		t.Fatalf("expected port 3026 valid, got port=%d err=%v", port, err)
	}

	initPath := filepath.Join(dir, "cubex.init")
	_ = os.WriteFile(initPath, []byte("LISTEN_PORT=\"2026\"\n"), 0755)
	luciPath := filepath.Join(dir, "dashboard.js")
	_ = os.WriteFile(luciPath, []byte("var targetUrl = window.location.protocol + '//' + window.location.hostname + ':2026/';\nE('p', {}, _('dedicated port :2026.'))\nE('a', {}, _('Open CubeX Console (:2026)'))\n"), 0644)
	mfPath := filepath.Join(dir, "install.manifest.json")
	_ = os.WriteFile(mfPath, []byte(`{"listen_port":2026}`), 0644)

	updated, err := applyOfflineConsolePort(3026, portPersistPaths{
		DataDir:      dataDir,
		InitScript:   initPath,
		LuCIView:     luciPath,
		ManifestPath: mfPath,
	})
	if err != nil {
		t.Fatalf("applyOfflineConsolePort failed: %v", err)
	}
	if len(updated) != 4 {
		t.Fatalf("expected 4 updated files, got %v", updated)
	}
	rawInit, _ := os.ReadFile(initPath)
	if !strings.Contains(string(rawInit), `LISTEN_PORT="3026"`) {
		t.Fatalf("init script not updated: %s", rawInit)
	}
	rawLuci, _ := os.ReadFile(luciPath)
	if strings.Contains(string(rawLuci), "2026") || strings.Count(string(rawLuci), "3026") != 3 {
		t.Fatalf("LuCI view port not synchronized: %s", rawLuci)
	}
	rawPort, _ := os.ReadFile(filepath.Join(dataDir, "console-port"))
	if strings.TrimSpace(string(rawPort)) != "3026" {
		t.Fatalf("console-port mismatch: %q", string(rawPort))
	}
}

func TestResetOfflineConsolePassword(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	_ = os.MkdirAll(dataDir, 0700)
	_ = os.WriteFile(filepath.Join(dataDir, "console-auth.json"), []byte(`{"enabled":true,"salt":"abc","password_hash":"def"}`), 0600)
	_ = os.WriteFile(filepath.Join(dataDir, "console-sessions.json"), []byte(`{"sessions":{"tok":"2099-01-01T00:00:00Z"}}`), 0600)

	if err := resetOfflineConsolePassword(dataDir); err != nil {
		t.Fatalf("resetOfflineConsolePassword failed: %v", err)
	}

	var auth map[string]any
	authRaw, _ := os.ReadFile(filepath.Join(dataDir, "console-auth.json"))
	if err := json.Unmarshal(authRaw, &auth); err != nil {
		t.Fatalf("parse console-auth.json: %v", err)
	}
	if auth["enabled"] != false || auth["password_hash"] != "" || auth["salt"] != "" {
		t.Fatalf("unexpected auth state: %v", auth)
	}

	var sess struct {
		Sessions map[string]string `json:"sessions"`
	}
	sessRaw, _ := os.ReadFile(filepath.Join(dataDir, "console-sessions.json"))
	if err := json.Unmarshal(sessRaw, &sess); err != nil {
		t.Fatalf("parse console-sessions.json: %v", err)
	}
	if len(sess.Sessions) != 0 {
		t.Fatalf("expected sessions cleared, got %v", sess.Sessions)
	}
}
