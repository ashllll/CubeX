package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/sub"
)

func TestSubWriteEndpointsReportPersistenceFailure(t *testing.T) {
	mockSub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxies: [{name: Mock, type: socks5, server: 192.0.2.2, port: 1080}]"))
	}))
	defer mockSub.Close()
	cases := []struct {
		name    string
		handler func(*Server, http.ResponseWriter, *http.Request)
		body    string
	}{
		{"subscription-add", (*Server).handleSubAdd, `{"name":"Added","url":"$URL"}`},
		{"subscription-batch-add", (*Server).handleSubBatchAdd, `{"items":[{"name":"Added","url":"$URL"}]}`},
		{"subscription-edit-url", (*Server).handleSubEdit, `{"id":"sub1","url":"$URL"}`},
		{"subscription-rollback", (*Server).handleSubRollback, `{"id":"sub1"}`},
		{"rule-overrides", (*Server).handleRuleOverrides, `{"force_direct_domains":["example.test"]}`},
		{"subscription-toggle", (*Server).handleSubToggle, `{"id":"sub1","enabled":false}`},
		{"subscription-delete", (*Server).handleSubDelete, `{"id":"sub1"}`},
		{"node-add", (*Server).handleNodeAdd, `{"name":"Added","link":"socks5://192.0.2.2:1080"}`},
		{"node-batch-add", (*Server).handleNodeBatchAdd, `{"items":[{"name":"Added","link":"socks5://192.0.2.2:1080"}]}`},
		{"node-delete", (*Server).handleNodeDelete, `{"name":"N1"}`},
		{"group-select", (*Server).handleGroupSelect, `{"group":"Custom","node":"DIRECT"}`},
		{"minimal-groups", (*Server).handleMinimalGroupsToggle, `{"minimal_groups":true}`},
		{"custom-group-add", (*Server).handleCustomGroupAdd, `{"name":"AddedGroup","proxies":["DIRECT"]}`},
		{"custom-group-delete", (*Server).handleCustomGroupDelete, `{"name":"Custom"}`},
		{"subscription-rename", (*Server).handleSubEdit, `{"id":"sub1","name":"Renamed"}`},
		{"subscription-auto", (*Server).handleSubEdit, `{"id":"sub1","auto_update":false}`},
		{"fakeip-filter", (*Server).handleFakeIPFilter, `{"add":"example.test"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := t.TempDir()
			t.Setenv("CUBEX_STORE_DIR", store)
			ir := schema.NewDefaultIR()
			ir.Subscriptions = []schema.Subscription{{ID: "sub1", Name: "Original", URL: "https://example.invalid/sub", Enabled: true}}
			ir.Proxies = []schema.ProxyNode{{Name: "N1", Type: "socks5", Server: "192.0.2.1", Port: 8388, SubID: "sub1"}}
			ir.Groups = []schema.StrategyGroup{{Name: "Custom", IsCustom: true, Type: "select", Proxies: []string{"N1", "DIRECT"}, Now: "N1"}}
			workDir := t.TempDir()
			mgr := engine.NewManager(workDir, ir)
			mgr.Stop()
			ir = mgr.GetIR()
			ir.Network.ClashAPIPort = mockSub.Listener.Addr().(*net.TCPAddr).Port
			if err := mgr.UpdateIRWithErr(ir); err != nil {
				t.Fatal(err)
			}
			srv := &Server{workDir: workDir, engMgr: mgr, logBuffer: NewRingLogBuffer(50), stopCh: make(chan struct{})}
			t.Cleanup(srv.Close)
			srv.userOverrideMgr = compiler.NewUserOverrideManager(workDir)
			srv.subSnapshots = sub.NewSnapshotStore(filepath.Join(store, "data"))
			if _, err := srv.subSnapshots.SaveIfChanged(ir.Subscriptions[0], ir.Proxies, "test"); err != nil {
				t.Fatal(err)
			}
			before := mgr.GetIR()
			path := filepath.Join(store, "data", "config.ir.json")
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			tc.handler(srv, rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.ReplaceAll(tc.body, "$URL", mockSub.URL))))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("failed save reported %d: %s", rec.Code, rec.Body.String())
			}
			if snaps, err := srv.subSnapshots.ListSummaries("sub1"); err != nil || len(snaps) != 1 {
				t.Fatalf("failed save removed rollback snapshot: %v %v", snaps, err)
			}
			if !reflect.DeepEqual(mgr.GetIR(), before) {
				t.Fatal("failed save changed published IR")
			}
			srv.reloadTimerMu.Lock()
			pending := srv.reloadTimer != nil
			srv.reloadTimerMu.Unlock()
			if pending {
				t.Fatal("failed save scheduled an engine reload")
			}
		})
	}
}
