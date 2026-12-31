package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/backup"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/themes"
)

func TestInvalidBackupLeavesCurrentIRIntact(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CUBEX_STORE_DIR", root)
	current := filepath.Join(root, "data", "config.ir.json")
	if err := schema.WriteFileAtomicSecure(current, []byte(`{"meta":{"active_engine":"mihomo"}}`)); err != nil {
		t.Fatal(err)
	}
	s := &Server{backupMgr: backup.NewManager(root)}
	for _, payload := range []string{`{"ir":[]}`, `{"ir":{}}`, `{"ir":{"unrelated":1}}`, `{"state":null}`, `{"ir":{"proxies":false}}`} {
		rec := httptest.NewRecorder()
		s.handleBackupImport(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(payload)))
		raw, err := os.ReadFile(current)
		if err != nil || !strings.Contains(string(raw), "mihomo") || !strings.Contains(rec.Body.String(), "error") {
			t.Fatalf("invalid backup replaced current config or reported success: %d %s", rec.Code, rec.Body.String())
		}
	}
}

func TestRejectedSaveDoesNotScheduleReload(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CUBEX_STORE_DIR", root)
	mgr := engine.NewManager(root, schema.NewDefaultIR())
	mgr.Stop()
	s := &Server{engMgr: mgr}
	target := filepath.Join(root, "data", "config.ir.json")
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateIRAndReload(mgr.GetIR(), time.Second); err == nil || s.reloadTimer != nil {
		t.Fatal("failed persistence must not enqueue a reload")
	}
	rec := httptest.NewRecorder()
	s.handleReloadConfig(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if !strings.Contains(rec.Body.String(), "error") || strings.Contains(rec.Body.String(), "manager is stopping") {
		t.Fatalf("failed save reached engine switch: %s", rec.Body.String())
	}
}

func TestBackupImport_3MiBAcceptedAndOversizedReturns413(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CUBEX_STORE_DIR", root)
	s := &Server{backupMgr: backup.NewManager(root)}

	// 3 MiB JSON payload (> defaultJSONBodyBytes 2 MiB, < 32 MiB backup limit) must NOT be rejected with 413.
	pad3M := strings.Repeat("a", 3<<20)
	body3M := `{"note":"` + pad3M + `","ir":{}}`
	rec3M := httptest.NewRecorder()
	s.handleBackupImport(rec3M, httptest.NewRequest(http.MethodPost, "/api/v1/system/backup/import", strings.NewReader(body3M)))
	if rec3M.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 3 MiB backup import not to be rejected with 413, got 413: %s", rec3M.Body.String())
	}

	// Oversized (>32 MiB) payload must return HTTP 413 Request Entity Too Large.
	pad33M := strings.Repeat("b", (32<<20)+1024)
	body33M := `{"note":"` + pad33M + `"}`
	rec33M := httptest.NewRecorder()
	s.handleBackupImport(rec33M, httptest.NewRequest(http.MethodPost, "/api/v1/system/backup/import", strings.NewReader(body33M)))
	if rec33M.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected >32 MiB backup import to return 413, got %d: %s", rec33M.Code, rec33M.Body.String())
	}
}

func TestDecodeJSONBody_Returns413OnMaxBytes(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"x":"`+strings.Repeat("z", 128)+`"}`))
	var dst map[string]any
	err := decodeJSONBody(rec, req, 32, &dst, false)
	if !isMaxBytesErr(err) {
		t.Fatalf("expected MaxBytesError, got %v", err)
	}
	writeDecodeJSONError(rec, err)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestConfigFakeIPFilter_OversizedReturns413(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CUBEX_STORE_DIR", root)
	mgr := engine.NewManager(root, schema.NewDefaultIR())
	mgr.Stop()
	s := &Server{engMgr: mgr}

	big := `{"custom_domains":["` + strings.Repeat("a", (1<<20)+1024) + `.example.com"]}`
	rec := httptest.NewRecorder()
	s.handleConfigFakeIPFilter(rec, httptest.NewRequest(http.MethodPost, "/api/v1/config/fake-ip-filter", strings.NewReader(big)))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected >1 MiB fake-ip-filter POST to return 413, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestThemeImport_OversizedContentLengthAndStreamReturn413(t *testing.T) {
	tm, err := themes.NewManagerFromWorkDir(t.TempDir())
	if err != nil {
		t.Fatalf("NewManagerFromWorkDir: %v", err)
	}
	s := &Server{themeMgr: tm}

	// 1. Standard non-multipart upload declaring Content-Length > 35 MiB must short-circuit with HTTP 413 (not 400).
	reqCL := httptest.NewRequest(http.MethodPost, "/api/v1/themes/import", strings.NewReader("tiny"))
	reqCL.ContentLength = themes.MaxPackageSizeBytes + 1
	recCL := httptest.NewRecorder()
	s.handleThemeImport(recCL, reqCL)
	if recCL.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected Content-Length > 35 MiB raw theme upload to return 413, got %d: %s", recCL.Code, recCL.Body.String())
	}

	// 2. Chunked / unknown Content-Length (-1) stream exceeding 35 MiB must also return HTTP 413 via MaxBytesReader.
	reqChunked := httptest.NewRequest(http.MethodPost, "/api/v1/themes/import", strings.NewReader(strings.Repeat("x", int(themes.MaxPackageSizeBytes)+1024)))
	reqChunked.ContentLength = -1
	recChunked := httptest.NewRecorder()
	s.handleThemeImport(recChunked, reqChunked)
	if recChunked.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected chunked > 35 MiB raw theme upload to return 413, got %d: %s", recChunked.Code, recChunked.Body.String())
	}

	// 3. System backup import declaring Content-Length > MaxBackupUploadBytes must also short-circuit with HTTP 413.
	sBackup := &Server{workDir: t.TempDir()}
	reqBackupCL := httptest.NewRequest(http.MethodPost, "/api/v1/system/backup/import", strings.NewReader("tiny"))
	reqBackupCL.ContentLength = backup.MaxBackupUploadBytes + 1
	recBackupCL := httptest.NewRecorder()
	sBackup.handleSystemBackupImport(recBackupCL, reqBackupCL)
	if recBackupCL.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected Content-Length > 16 MiB backup upload to return 413, got %d: %s", recBackupCL.Code, recBackupCL.Body.String())
	}
}
