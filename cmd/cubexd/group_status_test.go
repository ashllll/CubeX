package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestAutomaticGroupStatusAndSelection(t *testing.T) {
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/proxies" {
			t.Errorf("unexpected core request %s %s", r.Method, r.URL.Path)
		}
		w.Write([]byte(`{"proxies":{
			"video":{"type":"URLTest","all":["slow","fast"],"now":"fast","testUrl":"probe"},
			"fast":{"history":[{"delay":99}],"extra":{"probe":{"history":[{"delay":52},{"delay":19}]}}}
		}}`))
	}))
	t.Setenv("CUBEX_STORE_DIR", t.TempDir())
	ir := schema.NewDefaultIR()
	ir.Meta.MinimalGroups = true
	ir.Groups = []schema.StrategyGroup{{Name: "video", IsCustom: true, Type: "urltest", Policy: "auto", Proxies: []string{"slow", "fast"}}}
	ir.Network.ClashAPIPort = core.Listener.Addr().(*net.TCPAddr).Port
	mgr := engine.NewManager(t.TempDir(), ir)
	defer func() {
		core.Close()
		mgr.Stop()
	}()
	srv := &Server{engMgr: mgr, httpClient: core.Client()}
	w := httptest.NewRecorder()
	srv.handleGroupStatus(w, httptest.NewRequest(http.MethodGet, "/", nil))
	var status map[string]struct {
		Now   string
		Delay int
	}
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || len(status) != 1 || status["video"].Now != "fast" || status["video"].Delay != 19 {
		t.Fatalf("unexpected status: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	srv.handleGroupSelect(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"group":"video","node":"slow"}`)))
	if w.Code != http.StatusConflict || mgr.GetIR().Groups[3].Now != "" {
		t.Fatal("automatic group should not be pinned by a stale selector")
	}
}
