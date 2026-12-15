package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/quick"
	"time"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/host"
	"github.com/zyeyefyass/CubeX/internal/probe"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/security"
)

// 属性：任意 IR 更新后第一次 GET config/ir 返回最新快照，随后重复读取字节稳定（命中版本缓存）。
func TestPropertyConfigIRGetCacheTracksLatestIR(t *testing.T) {
	dir := t.TempDir()
	engMgr := engine.NewManager(dir, schema.NewDefaultIR())
	srv := &Server{workDir: dir, engMgr: engMgr}
	stacks := []string{"mixed", "gvisor", "system"}

	check := func(seed int64) bool {
		u := uint64(seed)
		cur := engMgr.GetIR()
		cur.Network.TunStack = stacks[u%uint64(len(stacks))]
		cur.Network.TunMTU = 1280 + int(u%1000)
		if err := engMgr.UpdateIRWithErr(cur); err != nil {
			return false
		}
		get := func() (int, []byte) {
			rec := httptest.NewRecorder()
			srv.handleConfigIR(rec, httptest.NewRequest(http.MethodGet, "/api/v1/config/ir", nil))
			return rec.Code, rec.Body.Bytes()
		}
		code, first := get()
		if code != http.StatusOK {
			return false
		}
		code2, second := get()
		if code2 != http.StatusOK || !bytes.Equal(first, second) {
			return false
		}
		var resp struct {
			Network struct {
				TunStack string `json:"tun_stack"`
				TunMTU   int    `json:"tun_mtu"`
			} `json:"network"`
		}
		if json.Unmarshal(first, &resp) != nil {
			return false
		}
		return resp.Network.TunStack == cur.Network.TunStack && resp.Network.TunMTU == cur.Network.TunMTU
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 10}); err != nil {
		t.Fatal(err)
	}
}

// 属性：EWMA 选路矩阵必须恰好返回 select / urltest / url-test 且成员非空的组（尤其不能漏掉统一后的 urltest）。
func TestPropertyEWMAMatrixMatchesSupportedGroupTypes(t *testing.T) {
	dir := t.TempDir()
	engMgr := engine.NewManager(dir, schema.NewDefaultIR())
	srv := &Server{workDir: dir, engMgr: engMgr, ewmaMgr: probe.NewEWMAManager()}
	types := []string{"select", "urltest", "url-test", "fallback", "relay", "loadbalance", ""}

	check := func(seed int64) bool {
		u := uint64(seed)
		ir := engMgr.GetIR()
		ir.Groups = nil
		want := make(map[string]bool)
		n := 1 + int(u%5)
		for i := 0; i < n; i++ {
			typ := types[(u+uint64(i)*7)%uint64(len(types))]
			name := fmt.Sprintf("G-%d-%d", u%97, i)
			proxies := []string{"DIRECT", "REJECT"}
			if i%3 == 0 && (u+uint64(i))%2 == 0 {
				proxies = nil
			}
			ir.Groups = append(ir.Groups, schema.StrategyGroup{Name: name, Type: typ, Proxies: proxies})
			if (typ == "select" || typ == "urltest" || typ == "url-test") && len(proxies) > 0 {
				want[name] = true
			}
		}
		if err := engMgr.UpdateIRWithErr(ir); err != nil {
			return false
		}
		rec := httptest.NewRecorder()
		srv.handleEWMAMatrix(rec, httptest.NewRequest(http.MethodGet, "/api/v1/probe/ewma/matrix", nil))
		if rec.Code != http.StatusOK {
			return false
		}
		var resp struct {
			OK     bool `json:"ok"`
			Groups []struct {
				Group string `json:"group"`
			} `json:"groups"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &resp) != nil || !resp.OK {
			return false
		}
		got := make(map[string]bool, len(resp.Groups))
		for _, g := range resp.Groups {
			if g.Group != "" {
				got[g.Group] = true
			}
		}
		if len(got) != len(want) {
			return false
		}
		for name := range want {
			if !got[name] {
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 12}); err != nil {
		t.Fatal(err)
	}
}

// 属性：UniFi 旁路判定只接受空 rosHost 或与网关完全一致的 rosHost；空网关永远不是 UniFi 旁路。
func TestPropertyUnifiBypassGatewayHostMatching(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>UniFi OS</title></head></html>"))
	}))
	defer srv.Close()
	gw := strings.TrimPrefix(srv.URL, "http://")

	check := func(rosHost string) bool {
		want := strings.TrimSpace(rosHost) == "" || strings.TrimSpace(rosHost) == gw
		return isUnifiBypassGateway(gw, rosHost) == want
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 50}); err != nil {
		t.Fatal(err)
	}
	if err := quick.Check(func(rosHost string) bool {
		return !isUnifiBypassGateway("", rosHost)
	}, &quick.Config{MaxCount: 50}); err != nil {
		t.Fatal(err)
	}
}

// 属性：capabilities.ros_configured 必须严格等价于 host 与 user 去空白后都非空，不能仅凭默认网关 host 报 true。
func TestPropertyCapabilitiesROSConfiguredRequiresHostAndUser(t *testing.T) {
	dir := t.TempDir()
	rosMgr := ros.NewManager(dir)
	defer rosMgr.Close()
	srv := &Server{workDir: dir, engMgr: engine.NewManager(dir, schema.NewDefaultIR()), rosMgr: rosMgr}

	check := func(hostVal, user string) bool {
		if err := rosMgr.ClearConfig(); err != nil {
			return false
		}
		cfg := map[string]string{"host": hostVal}
		if user != "" {
			cfg["user"] = user
		}
		if err := rosMgr.SaveConfig(cfg); err != nil {
			return false
		}
		caps := srv.buildCapabilitiesPayload(schema.NewDefaultIR())
		capMap, _ := caps["capabilities"].(map[string]bool)
		want := strings.TrimSpace(hostVal) != "" && strings.TrimSpace(user) != ""
		return capMap["ros_configured"] == want
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 15}); err != nil {
		t.Fatal(err)
	}
}

// 属性：高频引擎流量/DNS INFO 日志必须被环形缓冲区过滤；同内容 WARN/ERROR 或控制面模块绝不能被吞。
func TestPropertyRoutineEngineLogFilterPreservesControlAndErrors(t *testing.T) {
	check := func(seed int64) bool {
		u := uint64(seed)
		msgs := []string{
			fmt.Sprintf("outbound/anytls[node-%d]: outbound connection to host-%d.example.com:443", u%100, u%17),
			fmt.Sprintf("dns: optimistic A api-%d.example.com. 1 IN A 198.19.0.%d", u%200, u%255),
			fmt.Sprintf("[%d 0ms] dns: cached A api-%d.example.com. 1 IN A 198.19.0.%d", u, u%200, u%255),
			fmt.Sprintf("[%d 0ms] inbound/tun[tun-in]: inbound connection to 198.19.%d.%d:%d", u, u%255, (u/7)%255, 1+u%65535),
			fmt.Sprintf("[%d 0ms] inbound/direct[dns-in]: inbound packet connection from 192.168.20.%d:%d", u, u%255, u%65535),
		}
		for _, msg := range msgs {
			if !isRoutineEngineLogMessage("INFO", "SINGBOX", msg) {
				return false
			}
			if !isRoutineEngineLogMessage("INFO", "MIHOMO", msg) {
				return false
			}
			if isRoutineEngineLogMessage("WARN", "SINGBOX", msg) {
				return false
			}
			if isRoutineEngineLogMessage("ERROR", "SINGBOX", msg) {
				return false
			}
			if isRoutineEngineLogMessage("INFO", "ENGINE", msg) {
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

// 属性：安全雷达缓存每次读取都必须返回独立克隆；调用方修改返回对象不得污染缓存中的下一次读取。
func TestPropertySecurityRadarCacheClonesEveryRead(t *testing.T) {
	dir := t.TempDir()
	engMgr := engine.NewManager(dir, schema.NewDefaultIR())
	srv := &Server{workDir: dir, engMgr: engMgr}

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 1 + int(u%5)
		items := make([]security.SecurityTestItem, n)
		for i := range items {
			items[i] = security.SecurityTestItem{
				ID:    fmt.Sprintf("id-%d-%d", u, i),
				Score: int((u + uint64(i)) % 101),
			}
		}
		seeded := &security.SecurityAuditReport{
			TotalScore: int(u % 101),
			Items:      items,
			AuditLogs:  []string{fmt.Sprintf("log-%d", u)},
		}
		srv.securityRadarMu.Lock()
		srv.securityRadarVer = engMgr.IRVersion()
		srv.securityRadarAt = time.Now()
		srv.securityRadarData = seeded
		srv.securityRadarBusy = false
		srv.securityRadarMu.Unlock()

		got := srv.getSecurityRadarBase()
		if got == nil || got.TotalScore != seeded.TotalScore || len(got.Items) != n || len(got.AuditLogs) != 1 {
			return false
		}
		got.TotalScore = -1
		got.Items[0].ID = "mutated"
		got.Items[0].Score = -1
		got.AuditLogs[0] = "mutated"

		again := srv.getSecurityRadarBase()
		if again == got || again == nil {
			return false
		}
		return again.TotalScore == seeded.TotalScore &&
			again.Items[0].ID == seeded.Items[0].ID &&
			again.Items[0].Score == seeded.Items[0].Score &&
			again.AuditLogs[0] == seeded.AuditLogs[0]
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 20}); err != nil {
		t.Fatal(err)
	}
}

// 属性：hasHostRouteLinkage 仅当 ROS 凭据已配置，或宿主机为已配置的 iKuai/OpenWrt 时为 true；
// 防止 UniFi/旁路环境再次伪造路由自愈事件。
func TestPropertyHasHostRouteLinkageRequiresConfiguredTarget(t *testing.T) {
	dir := t.TempDir()
	rosMgr := ros.NewManager(dir)
	defer rosMgr.Close()
	hostMgr := host.NewManager(dir)
	srv := &Server{workDir: dir, rosMgr: rosMgr, hostMgr: hostMgr}
	plats := []string{"", "linux", "pve", "routeros", "ikuai", "openwrt"}

	check := func(seed int64) bool {
		u := uint64(seed)
		if err := rosMgr.ClearConfig(); err != nil {
			return false
		}
		rosOn := u%2 == 0
		if rosOn {
			if err := rosMgr.SaveConfig(map[string]string{"host": "192.0.2.10", "user": "admin"}); err != nil {
				return false
			}
		}
		if err := hostMgr.SaveConfig(host.HostConfig{Host: "", PlatformType: ""}); err != nil {
			return false
		}
		hostOn := (u/2)%2 == 1
		plat := plats[(u/4)%uint64(len(plats))]
		if hostOn {
			if err := hostMgr.SaveConfig(host.HostConfig{
				Host: "192.0.2.11", Port: 8080, User: "root", PlatformType: plat,
			}); err != nil {
				return false
			}
		}
		rosPatrol := rosOn && !(hostOn && plat != "" && plat != "routeros")
		hostLinkage := hostOn && (plat == "ikuai" || plat == "openwrt")
		want := rosPatrol || hostLinkage
		return srv.hasHostRouteLinkage() == want
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 12}); err != nil {
		t.Fatal(err)
	}
}
