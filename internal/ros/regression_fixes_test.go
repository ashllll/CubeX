package ros

import (
	"strings"
	"testing"
)

func TestIsValidReleaseTag(t *testing.T) {
	valid := []string{"v1.2.3", "V9.0.0-beta.1", "2026.01.02", "v1_2"}
	for _, tag := range valid {
		if !isValidReleaseTag(tag) {
			t.Fatalf("expected valid release tag %q", tag)
		}
	}
	invalid := []string{"", "..", "../v1", "v1/../../etc", "v1\\x", "v1?x", "v1#x", ".v1", "v1.", "v1..2", "v 1"}
	for _, tag := range invalid {
		if isValidReleaseTag(tag) {
			t.Fatalf("expected invalid release tag %q to be rejected", tag)
		}
	}
}

func TestResolveExpectedGitHubAssetSHA256RejectsInvalidTagBeforeHook(t *testing.T) {
	rt := newDeviceRuntime(t.TempDir(), "198.51.100.10")
	called := false
	rt.releaseSHA256Hook = func(ownerRepo, tag, assetName string) (string, error) {
		called = true
		return strings.Repeat("a", 64), nil
	}
	if _, err := rt.resolveExpectedGitHubAssetSHA256("owner/repo", "../evil", "asset.bin", ""); err == nil {
		t.Fatal("expected invalid release tag to be rejected")
	}
	if called {
		t.Fatal("releaseSHA256Hook must not run for invalid release tag")
	}
}

func TestCoreUpgradesRejectInvalidReleaseTags(t *testing.T) {
	mgr := newIsolatedTestROSManager(t)
	mgr.device.latestSingboxVerFn = func() (string, error) { return "../evil", nil }
	if _, err := mgr.UpgradeSingboxCore(nil); err == nil || !strings.Contains(err.Error(), "invalid release tag") {
		t.Fatalf("expected invalid sing-box tag rejection, got %v", err)
	}
	mgr.device.latestMihomoVerFn = func() (string, error) { return "v1..2", nil }
	if _, err := mgr.UpgradeMihomoCore(nil); err == nil || !strings.Contains(err.Error(), "invalid release tag") {
		t.Fatalf("expected invalid mihomo tag rejection, got %v", err)
	}
}

func TestNetwatchScriptsHonorPreserveHostDHCP(t *testing.T) {
	upPreserve := BuildNetwatchUpScriptWithOptions("198.51.100.10", 2026, true)
	if strings.Contains(upPreserve, "/ip dns set") || strings.Contains(upPreserve, "$curDns") {
		t.Fatalf("preserve up-script must omit DNS set and curDns checks: %s", upPreserve)
	}
	if !strings.Contains(upPreserve, "CubeX-FakeIP-Backtrack") {
		t.Fatal("preserve up-script must still restore Fake-IP backtrack routes")
	}
	upDefault := BuildNetwatchUpScript("198.51.100.10", 2026)
	if !strings.Contains(upDefault, "/ip dns set") || !strings.Contains(upDefault, "$curDns") {
		t.Fatal("default up-script must keep DNS restore behavior")
	}
	downPreserve := BuildNetwatchDownScriptWithOptions("198.51.100.10", 2026, "203.0.113.53", 4, true)
	if strings.Contains(downPreserve, "/ip dns set") || strings.Contains(downPreserve, "$curDns") || strings.Contains(downPreserve, "/ip dns cache flush") {
		t.Fatalf("preserve down-script must omit DNS mutations: %s", downPreserve)
	}
	if short := BuildNetwatchDownScriptWithOptions(true); strings.Contains(short, "/ip dns set") {
		t.Fatal("single-bool preserve down-script variant must also omit DNS set")
	}
	downDefault := BuildNetwatchDownScript("198.51.100.10", 2026, "203.0.113.53", 4)
	if !strings.Contains(downDefault, "/ip dns set") {
		t.Fatal("default down-script must keep DNS fallback")
	}
}

func TestROSBoolAndFloatParsing(t *testing.T) {
	for _, v := range []any{true, "true", "YES", " yes "} {
		if !isROSBoolTrue(v) {
			t.Fatalf("expected %v to be true", v)
		}
	}
	for _, v := range []any{false, "false", "no", nil, ""} {
		if isROSBoolTrue(v) {
			t.Fatalf("expected %v to be false", v)
		}
	}
	if got := parseROSFloat64("268435456"); got != 268435456 {
		t.Fatalf("expected numeric string parse, got %v", got)
	}
	if got := parseROSFloat64(float64(4096)); got != 4096 {
		t.Fatalf("expected float64 parse, got %v", got)
	}
}

type preserveRoutingDevice struct {
	*fakeRoutingDevice
	preserve bool
}

func (d *preserveRoutingDevice) configSnapshot() ROSConfig {
	return ROSConfig{Host: "198.51.100.1", Port: "443", Password: "secret", PreserveHostDHCP: d.preserve}
}

func TestPreserveHostDHCPGuardsDNSInLifecycleAndNetwatch(t *testing.T) {
	responses := baseRoutingResponses()
	responses["/ip/firewall/nat"] = []map[string]any{
		{".id": "*NAT_DNS", "comment": "CubeX-Client-DNS-Redirect", "disabled": "true", "dst-port": "53", "protocol": "udp"},
	}
	responses["/ip/route"] = []map[string]any{
		{".id": "*RT_BT", "dst-address": "198.18.0.0/15", "disabled": "true", "comment": "CubeX-FakeIP-Backtrack"},
		{".id": "*RT_BH", "dst-address": "198.18.0.0/15", "disabled": "true", "blackhole": "true", "comment": "CubeX-FakeIP-Blackhole"},
	}
	rest := &fakeRoutingREST{responses: responses, failPut: map[string]error{}}
	dev := &preserveRoutingDevice{fakeRoutingDevice: &fakeRoutingDevice{outboundIP: "198.51.100.10", configured: true}, preserve: true}
	mod := newRoutingModule(rest, dev)

	if err := mod.GracefulDrain(t.Context(), true); err != nil {
		t.Fatalf("GracefulDrain failed: %v", err)
	}
	if err := mod.TriggerPreShutdownFailover(); err != nil {
		t.Fatalf("TriggerPreShutdownFailover failed: %v", err)
	}
	if err := mod.NotifyEngineReady(t.Context()); err != nil {
		t.Fatalf("NotifyEngineReady failed: %v", err)
	}
	if err := mod.RestoreRulesAfterBoot(); err != nil {
		t.Fatalf("RestoreRulesAfterBoot failed: %v", err)
	}
	for _, p := range rest.patches {
		if strings.HasPrefix(p.path, "/ip/dns") {
			t.Fatalf("PreserveHostDHCP must skip DNS PATCH, got %+v", p)
		}
	}
	for _, p := range rest.posts {
		if strings.HasPrefix(p.path, "/ip/dns") {
			t.Fatalf("PreserveHostDHCP must skip DNS POST, got %+v", p)
		}
	}
}

func TestRestoreRulesAfterBootSkipsBlackholeAndRestoresDNSRedirectAndDNS(t *testing.T) {
	responses := map[string]any{
		"/ip/firewall/nat": []map[string]any{
			{".id": "*NAT_DNS", "comment": "CubeX-Client-DNS-Redirect", "disabled": "true", "dst-port": "53", "protocol": "udp"},
		},
		"/ip/route": []map[string]any{
			{".id": "*RT_BT", "dst-address": "198.18.0.0/15", "disabled": "true", "comment": "CubeX-FakeIP-Backtrack"},
			{".id": "*RT_BH", "dst-address": "198.18.0.0/15", "disabled": "true", "blackhole": "true", "comment": "CubeX-FakeIP-Blackhole"},
		},
		"/ip/dns": []map[string]any{},
	}
	rest := &fakeRoutingREST{responses: responses, failPut: map[string]error{}}
	dev := &preserveRoutingDevice{fakeRoutingDevice: &fakeRoutingDevice{outboundIP: "198.51.100.10", configured: true}, preserve: false}
	mod := newRoutingModule(rest, dev)
	if err := mod.RestoreRulesAfterBoot(); err != nil {
		t.Fatalf("RestoreRulesAfterBoot failed: %v", err)
	}
	patched := map[string]map[string]any{}
	for _, p := range rest.patches {
		patched[p.path] = p.body
	}
	if _, ok := patched["/ip/route/*RT_BH"]; ok {
		t.Fatal("blackhole route must not be re-enabled")
	}
	if got := patched["/ip/route/*RT_BT"]; got == nil || got["disabled"] != "false" {
		t.Fatalf("expected Fake-IP backtrack route enabled, got %v", got)
	}
	if got := patched["/ip/firewall/nat/*NAT_DNS"]; got == nil || got["disabled"] != "false" {
		t.Fatalf("expected CubeX-Client-DNS-Redirect enabled, got %v", got)
	}
	if got := patched["/ip/dns"]; got == nil || !strings.Contains(strings.TrimSpace(toString(got["servers"])), "198.51.100.10") {
		t.Fatalf("expected RouterOS DNS restored to target IP, got %v", got)
	}
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestCleanAndReapplyPreservesUserDNSNATPerDeviceMangleAndFastTrack(t *testing.T) {
	responses := baseRoutingResponses()
	responses["/ip/firewall/mangle"] = []map[string]any{
		{".id": "*MG_PD", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "cubex", "src-address-list": "cubex-clients", "comment": "CubeX Per-Device Policy Routing"},
		{".id": "*MG_LEGACY", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "table-cubex-8228", "src-address-list": "!CUBEX_BYPASS", "comment": "legacy"},
	}
	responses["/ip/firewall/nat"] = []map[string]any{
		{".id": "*NAT_USER_DNS", "chain": "dstnat", "action": "dst-nat", "to-addresses": "198.51.100.20", "comment": "User DNS forwarder"},
		{".id": "*NAT_CUBEX_DNS", "chain": "dstnat", "action": "dst-nat", "to-addresses": "198.51.100.99", "comment": "CubeX-DNS-Hijack stale"},
	}
	responses["/ip/firewall/filter"] = []map[string]any{
		{".id": "*FT_NATIVE", "chain": "forward", "action": "fasttrack-connection", "comment": "Native FastTrack"},
	}
	responses["/ip/firewall/address-list"] = []map[string]any{}
	responses["/routing/rule"] = []map[string]any{}
	responses["/ip/dns"] = map[string]any{"servers": "198.51.100.20"}
	responses["/tool/netwatch"] = []map[string]any{}
	responses["/interface/bridge/port"] = []map[string]any{}
	rest := &fakeRoutingREST{responses: responses, failPut: map[string]error{}}
	dev := &preserveRoutingDevice{fakeRoutingDevice: &fakeRoutingDevice{outboundIP: "198.51.100.10", configured: true}, preserve: true}
	mod := newRoutingModule(rest, dev)
	if _, err := mod.CleanAndReapplyRouting("198.51.100.10"); err != nil {
		t.Fatalf("CleanAndReapplyRouting failed: %v", err)
	}
	for _, del := range rest.deletes {
		if del == "/ip/firewall/mangle/*MG_PD" {
			t.Fatal("must preserve CubeX Per-Device Policy Routing mangle rule")
		}
		if del == "/ip/firewall/nat/*NAT_USER_DNS" {
			t.Fatal("must not delete user-authored DNS NAT rule")
		}
	}
	for _, p := range rest.patches {
		if p.path == "/ip/firewall/filter/*FT_NATIVE" {
			if _, bad := p.body["src-address"]; bad {
				t.Fatalf("must not wipe fasttrack src-address: %v", p.body)
			}
			if _, bad := p.body["dst-address"]; bad {
				t.Fatalf("must not wipe fasttrack dst-address: %v", p.body)
			}
			if _, bad := p.body["comment"]; bad {
				t.Fatalf("must not wipe fasttrack comment: %v", p.body)
			}
		}
	}
}

func TestRemoveBypassAndCleanWinBoxDeletePerDeviceMangleBeforeTable(t *testing.T) {
	responses := baseRoutingResponses()
	responses["/ip/firewall/mangle"] = []map[string]any{
		{".id": "*MG_PD", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "cubex", "src-address-list": "cubex-clients", "comment": "CubeX Per-Device Policy Routing"},
		{".id": "*MG_MAIN", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "cubex", "comment": "CubeX Policy Routing"},
	}
	responses["/routing/table"] = []map[string]any{
		{".id": "*TBL_CBX", "name": "cubex", "fib": "true"},
	}
	rest := &fakeRoutingREST{responses: responses, failPut: map[string]error{}}
	dev := &preserveRoutingDevice{fakeRoutingDevice: &fakeRoutingDevice{outboundIP: "198.51.100.10", configured: true}, preserve: true}
	mod := newRoutingModule(rest, dev)

	if _, err := mod.RemoveBypass("198.51.100.10", ""); err != nil {
		t.Fatalf("RemoveBypass failed: %v", err)
	}
	idxManglePD := -1
	idxTable := -1
	for i, del := range rest.deletes {
		if del == "/ip/firewall/mangle/*MG_PD" {
			idxManglePD = i
		}
		if del == "/routing/table/*TBL_CBX" {
			idxTable = i
		}
	}
	if idxManglePD < 0 {
		t.Fatalf("RemoveBypass must delete CubeX Per-Device Policy Routing mangle rule before removing table cubex, deletes=%v", rest.deletes)
	}
	if idxTable < 0 || idxManglePD > idxTable {
		t.Fatalf("expected mangle *MG_PD deleted (%d) before table *TBL_CBX (%d), deletes=%v", idxManglePD, idxTable, rest.deletes)
	}

	cleanScript := mod.CleanWinBoxScript()
	if strings.Contains(cleanScript, `comment!="CubeX Per-Device Policy Routing"`) {
		t.Fatalf("CleanWinBoxScript must not exclude CubeX Per-Device Policy Routing when removing table cubex:\n%s", cleanScript)
	}
	mangleIdx := strings.Index(cleanScript, `/ip/firewall/mangle remove [find comment~"CubeX"]`)
	tableIdx := strings.Index(cleanScript, `/routing/table remove [find name=cubex]`)
	if mangleIdx < 0 || tableIdx < 0 || mangleIdx > tableIdx {
		t.Fatalf("CleanWinBoxScript must remove CubeX mangle rules before /routing/table cubex:\n%s", cleanScript)
	}
}
