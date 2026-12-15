package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/host"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestConfigIRGetCacheAndInvalidation(t *testing.T) {
	dir := t.TempDir()
	ir := schema.NewDefaultIR()
	ir.Proxies = append(ir.Proxies, schema.ProxyNode{
		Name: "节点-香港-001", Type: "vless", Server: "node.example.com", Port: 443,
		UUID: "11111111-2222-3333-4444-555555555555", TLS: true,
	})
	engMgr := engine.NewManager(dir, ir)
	seed := engMgr.GetIR()
	seed.Groups = nil
	if err := engMgr.UpdateIRWithErr(seed); err != nil {
		t.Fatal(err)
	}
	srv := &Server{workDir: dir, engMgr: engMgr}

	get := func() []byte {
		rec := httptest.NewRecorder()
		srv.handleConfigIR(rec, httptest.NewRequest(http.MethodGet, "/api/v1/config/ir", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET config/ir returned %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}

	first := get()
	second := get()
	if !strings.Contains(string(first), `"groups":null`) || len(engMgr.GetIR().Groups) != 0 {
		t.Fatalf("GET config/ir synthesized strategy groups: body contains groups=%v, stored groups=%d", strings.Contains(string(first), `"groups":[`), len(engMgr.GetIR().Groups))
	}
	if string(first) != string(second) {
		t.Fatal("cached config/ir response differs from first response")
	}
	var decoded map[string]any
	if err := json.Unmarshal(second, &decoded); err != nil {
		t.Fatalf("config/ir response is not valid JSON: %v", err)
	}

	updated := engMgr.GetIR()
	updated.Network.TunStack = "gvisor"
	if err := engMgr.UpdateIRWithErr(updated); err != nil {
		t.Fatal(err)
	}
	third := get()
	if string(third) == string(second) {
		t.Fatal("config/ir cache was not invalidated after IR update")
	}
	if !strings.Contains(string(third), `"tun_stack":"gvisor"`) {
		t.Fatalf("updated IR missing from config/ir response")
	}
}

func TestReadEndpointsBoundedWithHungRouter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func(c net.Conn) {
				buf := make([]byte, 512)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	defer func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	hostIP, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	engMgr := engine.NewManager(dir, schema.NewDefaultIR())
	rosMgr := ros.NewManager(dir)
	defer rosMgr.Close()
	if err := rosMgr.SaveConfig(map[string]string{
		"host": hostIP, "port": portStr, "user": "admin", "password": "x",
	}); err != nil {
		t.Fatal(err)
	}
	hostMgr := host.NewManager(dir)
	if err := hostMgr.SaveConfig(host.HostConfig{
		Enabled: true, Host: hostIP, Port: port, User: "root", Password: "x", PlatformType: "linux",
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{workDir: dir, engMgr: engMgr, hostMgr: hostMgr, rosMgr: rosMgr}

	cases := []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
	}{
		{"system/overview", srv.handleSystemOverview},
		{"host/info", srv.handleHostInfo},
		{"host/router/hardware", srv.handleRouterHardware},
	}
	for _, tc := range cases {
		start := time.Now()
		rec := httptest.NewRecorder()
		tc.fn(rec, httptest.NewRequest(http.MethodGet, "/"+tc.name, nil))
		elapsed := time.Since(start)
		if elapsed > 500*time.Millisecond {
			t.Fatalf("%s blocked %v with hung router", tc.name, elapsed)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", tc.name, rec.Code)
		}
		t.Logf("%s took %v", tc.name, elapsed)
	}
}
