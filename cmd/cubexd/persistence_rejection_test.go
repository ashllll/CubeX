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
