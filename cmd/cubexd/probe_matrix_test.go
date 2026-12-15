package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/probe"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestEWMAMatrixIncludesURLTestGroups(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Groups = append(ir.Groups, schema.StrategyGroup{
		Name:     "⚡ 延迟优选",
		Type:     "urltest",
		Proxies:  []string{"DIRECT", "REJECT"},
		IsCustom: true,
	})
	dir := t.TempDir()
	srv := &Server{
		workDir: dir,
		engMgr:  engine.NewManager(dir, ir),
		ewmaMgr: probe.NewEWMAManager(),
	}

	rec := httptest.NewRecorder()
	srv.handleEWMAMatrix(rec, httptest.NewRequest(http.MethodGet, "/api/v1/probe/ewma/matrix", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK     bool `json:"ok"`
		Groups []struct {
			Group string `json:"group"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK {
		t.Fatalf("expected ok=true, got body %s", rec.Body.String())
	}
	found := false
	for _, g := range resp.Groups {
		if g.Group == "⚡ 延迟优选" {
			found = true
		}
	}
	if !found {
		t.Fatalf("urltest group missing from EWMA matrix (groups=%d)", len(resp.Groups))
	}
}
