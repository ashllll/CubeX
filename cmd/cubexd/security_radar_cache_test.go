package main

import (
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/security"
)

func TestSecurityRadarCacheReturnsIsolatedClones(t *testing.T) {
	dir := t.TempDir()
	engMgr := engine.NewManager(dir, schema.NewDefaultIR())
	srv := &Server{workDir: dir, engMgr: engMgr}
	ver := engMgr.IRVersion()

	seeded := &security.SecurityAuditReport{
		TotalScore: 88,
		Items:      []security.SecurityTestItem{{ID: "seed", Name: "seed"}},
		AuditLogs:  []string{"seed-log"},
	}
	srv.securityRadarMu.Lock()
	srv.securityRadarVer = ver
	srv.securityRadarAt = time.Now()
	srv.securityRadarData = seeded
	srv.securityRadarMu.Unlock()

	first := srv.getSecurityRadarBase()
	if first.TotalScore != 88 || len(first.Items) != 1 || first.Items[0].ID != "seed" {
		t.Fatalf("unexpected cached report: %+v", first)
	}
	first.Items[0].ID = "mutated"
	first.AuditLogs[0] = "mutated"

	second := srv.getSecurityRadarBase()
	if second.TotalScore != 88 || second.Items[0].ID != "seed" || second.AuditLogs[0] != "seed-log" {
		t.Fatalf("caller mutation leaked into cached report: %+v", second)
	}
	if second == first {
		t.Fatal("expected cloned report on each cache read")
	}
}
