package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestIsUnifiBypassGateway(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>UniFi OS</title></head></html>"))
	}))
	defer srv.Close()
	gw := strings.TrimPrefix(srv.URL, "http://")

	if !isUnifiBypassGateway(gw, "") {
		t.Fatal("expected UniFi gateway to be treated as bypass with empty ros host")
	}
	if !isUnifiBypassGateway(gw, gw) {
		t.Fatal("expected UniFi gateway to be treated as bypass when ros host equals gateway")
	}
	if isUnifiBypassGateway(gw, "10.0.0.2") {
		t.Fatal("explicit non-gateway RouterOS host must not be treated as UniFi bypass")
	}
	if isUnifiBypassGateway("", "") {
		t.Fatal("empty gateway must not be treated as UniFi bypass")
	}
}

func TestCapabilitiesROSConfiguredRequiresCredentials(t *testing.T) {
	dir := t.TempDir()
	ir := schema.NewDefaultIR()
	engMgr := engine.NewManager(dir, ir)
	rosMgr := ros.NewManager(dir)
	defer rosMgr.Close()
	srv := &Server{workDir: dir, engMgr: engMgr, rosMgr: rosMgr}

	caps := srv.buildCapabilitiesPayload(ir)
	capMap, _ := caps["capabilities"].(map[string]bool)
	if capMap["ros_configured"] {
		t.Fatal("default gateway host alone must not report ros_configured=true")
	}
	if err := rosMgr.SaveConfig(map[string]string{"host": "192.0.2.10", "user": "admin", "password": "x"}); err != nil {
		t.Fatal(err)
	}
	caps = srv.buildCapabilitiesPayload(ir)
	capMap, _ = caps["capabilities"].(map[string]bool)
	if !capMap["ros_configured"] {
		t.Fatal("configured ROS credentials should report ros_configured=true")
	}
}

func TestRoutineEngineLogFilter(t *testing.T) {
	routine := []string{
		"outbound/anytls[[glados] TW]: outbound connection to www.gstatic.com:443",
		"dns: refreshed A google.com. 60 IN A 1.2.3.4",
		"[123 0ms] inbound/direct[dns-in]: inbound connection from 192.168.20.2:5353",
		"[124 0ms] inbound/tun[tun-in]: inbound connection to 198.19.0.122:80",
	}
	for _, msg := range routine {
		if !isRoutineEngineLogMessage("INFO", "SINGBOX", msg) {
			t.Fatalf("expected routine engine log to be filtered: %q", msg)
		}
	}
	if isRoutineEngineLogMessage("ERROR", "SINGBOX", "outbound connection to x: dial failed") {
		t.Fatal("ERROR engine logs must not be filtered")
	}
	if isRoutineEngineLogMessage("INFO", "ENGINE", "core engine started") {
		t.Fatal("control-plane logs must not be filtered")
	}
}
