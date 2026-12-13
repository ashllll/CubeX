package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/device"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestHTTPWritesReportIRPersistenceFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		handler func(*Server, http.ResponseWriter, *http.Request)
	}{
		{"fakeip", `{"custom_domains":["example.com"]}`, (*Server).handleConfigFakeIPFilter},
		{"security", `{}`, (*Server).handleSecurityRemediate},
		{"firewall", `{}`, (*Server).handleHostFirewallApply},
		{"routing", `{}`, (*Server).handleROSCleanAndReapply},
		{"scenes", `{"iot_direct":true}`, (*Server).handleFamilyScenes},
		{"override", `{"target":"example.com","outbound":"DIRECT"}`, (*Server).handleRuleOverrideTarget},
		{"device", `{"ip":"192.0.2.20","mac":"02:00:00:00:00:20","enable":false}`, (*Server).handleDeviceToggle},
		{"batch", `{"action":"all_direct","ips":["192.0.2.20"]}`, (*Server).handleDeviceBatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mgr := engine.NewManager(dir, schema.NewDefaultIR())
			mgr.Stop() // Persistence failures must return before any core or host reconfiguration.
			srv := &Server{
				workDir: dir, engMgr: mgr, logBuffer: NewRingLogBuffer(16),
				devMgr:          device.NewManager(dir, nil, "http://127.0.0.1:1"),
				userOverrideMgr: compiler.NewUserOverrideManager(dir),
			}
			if err := srv.devMgr.SetDeviceMode("192.0.2.20", "02:00:00:00:00:20", "proxy"); err != nil {
				t.Fatal(err)
			}
			before, err := json.Marshal(mgr.GetIR())
			if err != nil {
				t.Fatal(err)
			}
			irPath := filepath.Join(config.ResolveStorageLayout(dir).DataDir, "config.ir.json")
			if err := os.Remove(irPath); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.MkdirAll(irPath, 0700); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			tc.handler(srv, response, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body)))
			if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), `"error"`) {
				t.Fatalf("write failure reported as %d: %s", response.Code, response.Body.String())
			}
			after, err := json.Marshal(mgr.GetIR())
			if err != nil {
				t.Fatal(err)
			}
			if string(before) != string(after) {
				t.Fatal("failed persistence published a new IR")
			}
			srv.reloadTimerMu.Lock()
			hasReload := srv.reloadTimer != nil
			if hasReload {
				srv.reloadTimer.Stop()
			}
			srv.reloadTimerMu.Unlock()
			if hasReload {
				t.Fatal("failed persistence scheduled an engine reload")
			}
			if tc.name == "override" {
				overrideReloadMu.Lock()
				hasReload = overrideReloadTimer != nil
				if hasReload {
					overrideReloadTimer.Stop()
					overrideReloadTimer = nil
				}
				overrideReloadMu.Unlock()
				if hasReload {
					t.Fatal("failed override persistence scheduled a reload")
				}
			}
		})
	}
}
