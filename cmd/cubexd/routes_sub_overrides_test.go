package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestHandleRuleOverrides_PreservesOmittedForceGroupRules(t *testing.T) {
	store := t.TempDir()
	t.Setenv("CUBEX_STORE_DIR", store)
	workDir := t.TempDir()
	ir := schema.NewDefaultIR()
	mgr := engine.NewManager(workDir, ir)
	mgr.Stop()
	srv := &Server{
		workDir:         workDir,
		engMgr:          mgr,
		logBuffer:       NewRingLogBuffer(20),
		stopCh:          make(chan struct{}),
		userOverrideMgr: compiler.NewUserOverrideManager(workDir),
	}
	t.Cleanup(srv.Close)

	initial := compiler.UserOverrideSpec{
		ForceDirectDomains: []string{"old-direct.example.com"},
		ForceGroupRules: []schema.ForceGroupRule{
			{Type: "DOMAIN", Pattern: "redeem.example.com", Group: "JP-Redeem"},
		},
	}
	if err := srv.userOverrideMgr.UpdateSpec(initial); err != nil {
		t.Fatal(err)
	}

	// 1. Legacy POST omitting force_group_rules must preserve existing force_group_rules.
	rec := httptest.NewRecorder()
	srv.handleRuleOverrides(rec, httptest.NewRequest(http.MethodPost, "/api/v1/rules/overrides",
		strings.NewReader(`{"force_direct_domains":["new-direct.example.com"],"force_proxy_domains":[],"force_reject_domains":[]}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool                      `json:"ok"`
		Data compiler.UserOverrideSpec `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected response: err=%v body=%s", err, rec.Body.String())
	}
	if len(resp.Data.ForceGroupRules) != 1 || resp.Data.ForceGroupRules[0].Pattern != "redeem.example.com" {
		t.Fatalf("omitting force_group_rules wiped existing rules: %+v", resp.Data.ForceGroupRules)
	}
	if len(resp.Data.ForceDirectDomains) != 1 || resp.Data.ForceDirectDomains[0] != "new-direct.example.com" {
		t.Fatalf("expected updated force_direct_domains, got %+v", resp.Data.ForceDirectDomains)
	}

	// 2. Explicit empty array [] must clear force_group_rules.
	rec2 := httptest.NewRecorder()
	srv.handleRuleOverrides(rec2, httptest.NewRequest(http.MethodPost, "/api/v1/rules/overrides",
		strings.NewReader(`{"force_group_rules":[]}`)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", rec2.Code, rec2.Body.String())
	}
	if got := srv.userOverrideMgr.GetSpec(); len(got.ForceGroupRules) != 0 {
		t.Fatalf("expected explicit empty array to clear force_group_rules, got %+v", got.ForceGroupRules)
	}
	if got := srv.userOverrideMgr.GetSpec(); len(got.ForceDirectDomains) != 1 || got.ForceDirectDomains[0] != "new-direct.example.com" {
		t.Fatalf("omitting force_direct_domains should preserve it, got %+v", got.ForceDirectDomains)
	}
}
