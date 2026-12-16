package host

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type seamFakeAdapter struct {
	platform     string
	calls        *[]string
	probeRes     map[string]any
	probeInfo    *HostInfo
	probeErr     error
	previewTitle string
	previewItems []string
	applyRes     *FirewallResult
	applyErr     error
	syncRes      []string
	syncErr      error
	withdrawRes  []string
	withdrawErr  error
	rollbackRes  *FirewallResult
	rollbackErr  error
	escapeLogs   []string
	escapeErr    error
	lastApplyReq HostLinkRequest
}

func (a *seamFakeAdapter) Platform() string { return a.platform }
func (a *seamFakeAdapter) record(op string) {
	if a.calls != nil {
		*a.calls = append(*a.calls, a.platform+":"+op)
	}
}
func (a *seamFakeAdapter) Probe(_ context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, *HostInfo, error) {
	a.record("probe")
	if a.probeErr != nil {
		return nil, nil, a.probeErr
	}
	res := map[string]any{"ok": true}
	for k, v := range a.probeRes {
		res[k] = v
	}
	return res, a.probeInfo, nil
}
func (a *seamFakeAdapter) Apply(_ context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	a.record("apply")
	a.lastApplyReq = req
	if a.applyErr != nil {
		return nil, a.applyErr
	}
	if a.applyRes != nil {
		return a.applyRes, nil
	}
	return &FirewallResult{Success: true, Logs: []string{a.platform + " applied " + req.CubexIP}}, nil
}
func (a *seamFakeAdapter) Sync(_ context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	a.record("sync")
	return a.syncRes, a.syncErr
}
func (a *seamFakeAdapter) Withdraw(_ context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	a.record("withdraw")
	return a.withdrawRes, a.withdrawErr
}
func (a *seamFakeAdapter) Rollback(_ context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	a.record("rollback")
	return a.rollbackRes, a.rollbackErr
}
func (a *seamFakeAdapter) Preview(req HostLinkRequest, localIP string, configured bool) (HostLinkPreview, bool) {
	if a.previewTitle == "" {
		return HostLinkPreview{}, false
	}
	return HostLinkPreview{Title: a.previewTitle, Items: a.previewItems}, true
}
func (a *seamFakeAdapter) SetEscape(_ context.Context, req HostLinkRequest, deps HostLinkDeps, escape bool) ([]string, error) {
	a.record("escape")
	return a.escapeLogs, a.escapeErr
}

func seamTestDeps(cfg HostConfig, cached **HostInfo, events *[]string) HostLinkDeps {
	return HostLinkDeps{
		GetConfig:  func() HostConfig { return cfg },
		GetCached:  func() *HostInfo { return *cached },
		SetCached:  func(info *HostInfo) { *cached = info; *events = append(*events, "set-cached") },
		OutboundIP: func(string) string { return "192.0.2.20" },
		SyncROSConfig: func(HostConfig) error {
			*events = append(*events, "sync-ros-config")
			return nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC) },
	}
}

func TestHostLinkSeamTestPriorityAndExplicitPlatform(t *testing.T) {
	cfg := HostConfig{Enabled: true, Host: "192.0.2.10", Port: 80, User: "admin", Password: "secret"}
	var cached *HostInfo
	var events []string
	var calls []string
	ros := &seamFakeAdapter{platform: "routeros", calls: &calls, probeErr: errors.New("no rest")}
	ik := &seamFakeAdapter{platform: "ikuai", calls: &calls, probeInfo: &HostInfo{Connected: true, PlatformID: "ikuai", OSName: "iKuai"}}
	ow := &seamFakeAdapter{platform: "openwrt", calls: &calls, probeInfo: &HostInfo{Connected: true, PlatformID: "openwrt", OSName: "OpenWrt"}}
	gen := &seamFakeAdapter{platform: "generic_router", calls: &calls}
	lin := &seamFakeAdapter{platform: "linux", calls: &calls}
	h := newHostLink(seamTestDeps(cfg, &cached, &events))
	h.setAdapters([]HostLinkAdapter{ros, ik, ow, gen, lin})

	res, err := h.Test(context.Background(), cfg)
	if err != nil || res == nil {
		t.Fatalf("fallback probe failed: res=%v err=%v", res, err)
	}
	if got := strings.Join(calls, ","); got != "routeros:probe,ikuai:probe" {
		t.Fatalf("unexpected priority ladder calls: %s", got)
	}
	if cached == nil || cached.PlatformID != "ikuai" {
		t.Fatalf("expected ikuai cached info, got %+v", cached)
	}

	calls = nil
	cfg.PlatformType = "openwrt"
	cfg.Port = 22
	res, err = h.Test(context.Background(), cfg)
	if err != nil || res == nil {
		t.Fatalf("explicit platform probe failed: res=%v err=%v", res, err)
	}
	if got := strings.Join(calls, ","); got != "openwrt:probe" {
		t.Fatalf("explicit platform must not fall through: %s", got)
	}
}

func TestHostLinkSeamPreviewAndLocalIP(t *testing.T) {
	cfg := HostConfig{Enabled: true, Host: "192.0.2.10", Port: 80, User: "admin"}
	var cached = &HostInfo{Connected: true, PlatformID: "ikuai"}
	var events []string
	calls := []string{}
	ik := &seamFakeAdapter{platform: "ikuai", calls: &calls, previewTitle: "iKuai preview", previewItems: []string{"item"}}
	h := newHostLink(seamTestDeps(cfg, &cached, &events))
	h.setAdapters([]HostLinkAdapter{ik})

	p := h.Preview(HostLinkRequest{Config: cfg, CubexIP: "<本机探测IP>"})
	if !p.OK || p.Platform != "ikuai" || !p.Configured || p.LocalIP != "<本机探测IP>" || p.RouterHost != cfg.Host || p.Title != "iKuai preview" {
		t.Fatalf("unexpected preview: %+v", p)
	}
	if len(p.Items) != 1 || p.Items[0] != "item" {
		t.Fatalf("unexpected preview items: %+v", p.Items)
	}

	// No matching adapter preview falls back to the pure bypass notice.
	emptyCalls := []string{}
	lin := &seamFakeAdapter{platform: "linux", calls: &emptyCalls}
	empty := newHostLink(seamTestDeps(HostConfig{}, &cached, &events))
	empty.setAdapters([]HostLinkAdapter{lin})
	fallback := empty.Preview(HostLinkRequest{Config: HostConfig{}})
	if !fallback.OK || !strings.Contains(fallback.Title, "纯单臂旁路由") {
		t.Fatalf("expected pure bypass fallback, got %+v", fallback)
	}
}

func TestHostLinkSeamApplySyncWithdrawRollbackAndEscape(t *testing.T) {
	cfg := HostConfig{Enabled: true, Host: "192.0.2.10", Port: 80, User: "admin", Password: "secret", PlatformType: "ikuai"}
	cached := &HostInfo{Connected: true, PlatformID: "ikuai"}
	var events []string
	calls := []string{}
	ik := &seamFakeAdapter{platform: "ikuai", calls: &calls, withdrawRes: []string{"withdrawn"}, syncRes: []string{"synced"}, rollbackRes: &FirewallResult{Success: true, Logs: []string{"rolled-back"}}, escapeLogs: []string{"escaped"}}
	ow := &seamFakeAdapter{platform: "openwrt", calls: &calls, rollbackErr: errors.New("rollback failed")}
	h := newHostLink(seamTestDeps(cfg, &cached, &events))
	h.setAdapters([]HostLinkAdapter{ik, ow})

	req := HostLinkRequest{Config: cfg, Cached: cached}
	fw, err := h.ApplyFirewall(context.Background(), req)
	if err != nil || fw == nil || !fw.Success {
		t.Fatalf("apply failed: %v %v", fw, err)
	}
	logs, err := h.SyncHostBypass(context.Background(), req)
	if err != nil || len(logs) != 1 || logs[0] != "synced" {
		t.Fatalf("sync failed: %v %v", logs, err)
	}
	req.BackupDNS = "223.5.5.5"
	logs, err = h.RemoveHostBypass(context.Background(), req)
	if err != nil || len(logs) != 1 || logs[0] != "withdrawn" {
		t.Fatalf("withdraw failed: %v %v", logs, err)
	}
	rreq := HostLinkRequest{Config: cfg, Cached: cached, BackupDNS: "223.5.5.5"}
	if _, err := h.Rollback(context.Background(), rreq, "openwrt"); err == nil || !strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	if got := strings.Join(calls, ","); got != "ikuai:apply,ikuai:sync,ikuai:withdraw,openwrt:rollback" {
		t.Fatalf("unexpected operation calls: %s", got)
	}

	// Fail-open escape is cooldown-protected and returns adapter logs.
	escaped, notice, logs, err := h.SetDataplaneEscape(context.Background(), req, true)
	if err != nil || !escaped || !strings.Contains(notice, "爱快") || len(logs) != 1 || logs[0] != "escaped" {
		t.Fatalf("escape failed: acted=%v notice=%q logs=%v err=%v", escaped, notice, logs, err)
	}
}

func TestHostLinkSeamAutoSetupAndLocalBaselineIsolation(t *testing.T) {
	cfg := HostConfig{Enabled: true, Host: "192.0.2.10", Port: 80, User: "admin", Password: "secret", PlatformType: "ikuai"}
	var cached *HostInfo
	var events []string
	calls := []string{}
	ros := &seamFakeAdapter{platform: "routeros", calls: &calls, probeErr: errors.New("no rest")}
	ik := &seamFakeAdapter{platform: "ikuai", calls: &calls, probeInfo: &HostInfo{Connected: true, PlatformID: "ikuai", OSName: "iKuai"}}
	h := newHostLink(seamTestDeps(cfg, &cached, &events))
	h.setAdapters([]HostLinkAdapter{ros, ik})
	setup, err := h.AutoSetup(context.Background(), HostLinkRequest{Config: cfg})
	if err != nil || setup == nil || !setup.OK || setup.HostType != "ikuai" {
		t.Fatalf("auto setup failed: %+v %v", setup, err)
	}
	if got := strings.Join(calls, ","); got != "ikuai:probe,ikuai:apply" {
		t.Fatalf("unexpected auto setup calls: %s", got)
	}
	if ik.lastApplyReq.Mode != "permissive" || !ik.lastApplyReq.EnablePenetration {
		t.Fatalf("auto setup must request permissive mode with penetration enabled: %+v", ik.lastApplyReq)
	}

	// RouterOS hook fallback when no host adapter applies.
	hookCalled := false
	empty := newHostLink(HostLinkDeps{
		GetConfig:         func() HostConfig { return HostConfig{} },
		GetCached:         func() *HostInfo { return nil },
		SetCached:         func(*HostInfo) {},
		OutboundIP:        func(string) string { return "192.0.2.20" },
		RouterOSConnected: func() bool { return true },
		ApplyRouterOS: func() (any, error) {
			hookCalled = true
			return "ros-result", nil
		},
		Now: time.Now,
	})
	empty.setAdapters([]HostLinkAdapter{ros, ik})
	hookSetup, err := empty.AutoSetup(context.Background(), HostLinkRequest{})
	if err != nil || hookSetup == nil || hookSetup.HostType != "routeros" || !hookCalled {
		t.Fatalf("routeros hook auto setup failed: %+v %v called=%v", hookSetup, err, hookCalled)
	}

	// ProbeRemote preserves caller-provided local baseline fields while attaching remote linkage.
	baseline := &HostInfo{IsContainer: true, ContainerType: "docker", LocalOSName: "local-os", LocalPlatformID: "linux"}
	cached = nil
	remoteFake := newHostLink(seamTestDeps(cfg, &cached, &events))
	remoteFake.setAdapters([]HostLinkAdapter{&seamFakeAdapter{platform: "routeros", calls: &calls, probeRes: map[string]any{"os_pretty": "RouterOS 7.20", "kernel": "7.20", "arch": "x86_64"}}})
	if _, err := remoteFake.ProbeRemote(context.Background(), cfg, baseline); err != nil {
		t.Fatalf("probe remote failed: %v", err)
	}
	if !baseline.IsContainer || baseline.ContainerType != "docker" || baseline.LocalOSName != "local-os" || baseline.LocalPlatformID != "linux" {
		t.Fatalf("remote probe polluted local baseline fields: %+v", baseline)
	}
	if baseline.PlatformID != "routeros" || !baseline.Connected {
		t.Fatalf("remote linkage not attached: %+v", baseline)
	}
}
