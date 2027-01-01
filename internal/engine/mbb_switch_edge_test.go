package engine

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestMBBExitedSlotDuringDrainRecompilesConcurrentIR(t *testing.T) {
	origProbe := tunProbeFunc
	origTotal := detectTotalRAMMbFunc
	origAvail := detectAvailableRAMMbFunc
	defer func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotal
		detectAvailableRAMMbFunc = origAvail
	}()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	for _, mode := range []string{"serial", "shared"} {
		for _, change := range []string{"valid", "invalid", "occupied"} {
			t.Run(mode+"/"+change, func(t *testing.T) {
				mem := int64(4096)
				if mode == "serial" {
					mem = 256
				}
				detectTotalRAMMbFunc = func() int64 { return mem }
				detectAvailableRAMMbFunc = func() int64 { return mem / 2 }

				rt := newStatefulFakeIPRouteTable()
				setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

				workDir := t.TempDir()
				setupFakeCoreBinaries(t, workDir)
				t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
				t.Setenv("CUBEX_DISABLE_MBB", "")
				t.Setenv("CUBEX_DISABLE_TUN", "")
				t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2500")
				t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "35")

				dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
				clashBase := config.ResolveClashAPIBase(clashPort)
				ir := schema.NewDefaultIR()
				ir.Meta.ActiveEngine = schema.EngineSingbox
				ir.Network.AllowLAN = false
				ir.Network.DNSPort = dnsPort
				ir.Network.MixedPort = mixedPort
				ir.Network.ClashAPIPort = clashPort
				ir.Proxies = []schema.ProxyNode{
					{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.200", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
				}
				schema.SyncAllStrategyGroups(ir)

				mgr := NewManager(workDir, ir.Clone())
				defer mgr.Stop()
				if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
					t.Fatalf("ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
				}
				if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
					t.Fatalf("initial boot failed: err=%v res=%+v", err, res)
				}

				mgr.mu.RLock()
				oldProc := mgr.currentProc
				oldDone := mgr.procDone
				mgr.mu.RUnlock()
				if oldProc == nil || oldDone == nil {
					t.Fatal("expected live initial core process")
				}

				// Pin an active connection on the outgoing slot so the drain loop enters its sleep window.
				respFlow, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"exited-slot-concurrent-ir"}`))
				if err != nil {
					t.Fatalf("seed active connection failed: %v", err)
				}
				_ = respFlow.Body.Close()

				irV1 := mgr.GetIR()
				irV1.Proxies[0].Server = "198.51.100.201"
				if err := mgr.UpdateIRWithErr(irV1); err != nil {
					t.Fatalf("UpdateIRWithErr(v1) failed: %v", err)
				}

				probed := make(chan struct{}, 1)
				original := slotActiveConnsQueryFunc
				slotActiveConnsQueryFunc = func(url, secret string, timeout time.Duration) (int, slotConnProbeState, error) {
					n, state, err := original(url, secret, timeout)
					if state == slotConnActive {
						select {
						case probed <- struct{}{}:
						default:
						}
					}
					return n, state, err
				}
				t.Cleanup(func() { slotActiveConnsQueryFunc = original })
				type swOut struct {
					res *SwitchResult
					err error
				}
				doneCh := make(chan swOut, 1)
				go func() {
					res, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
					doneCh <- swOut{res: res, err: swErr}
				}()

				// Wait until the switch enters the drain loop, then publish v2 while m.mu is unlocked
				// during drain sleep and kill the outgoing slot in the same window.
				select {
				case <-probed:
				case <-time.After(4 * time.Second):
					t.Fatal("outgoing flow not observed")
				}
				irV2 := irV1.Clone()
				irV2.Proxies[0].Server = "198.51.100.202"
				switch change {
				case "invalid":
					irV2.Network.MixedPort = -1
				case "occupied":
					blocker, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer blocker.Close()
					irV2.Network.MixedPort = blocker.Addr().(*net.TCPAddr).Port
				}
				if err := mgr.UpdateIRWithErr(irV2); err != nil {
					t.Fatalf("concurrent UpdateIRWithErr(v2) failed: %v", err)
				}
				if err := oldProc.Kill(); err != nil {
					t.Fatalf("kill outgoing slot failed: %v", err)
				}
				select {
				case <-oldDone:
				case <-time.After(3 * time.Second):
					t.Fatal("outgoing slot did not exit after kill")
				}

				out := <-doneCh
				if change != "valid" {
					if out.err == nil || out.res == nil || out.res.Success || !out.res.RolledBack || !mgr.IsCoreReady() || mgr.GetCurrentProcPID() == oldProc.Pid || mgr.GetCurrentProcPID() <= 1 {
						t.Fatalf("expected live fallback after exit, err=%v res=%+v", out.err, out.res)
					}
					client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
					resp, err := client.Get(clashBase + "/version")
					if err != nil {
						t.Fatal(err)
					}
					resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("fallback version probe: %s", resp.Status)
					}
					if mgr.GetRuntimeIR().Proxies[0].Server != ir.Proxies[0].Server || mgr.GetIR().Proxies[0].Server != irV2.Proxies[0].Server {
						t.Fatal("recovery mixed saved and live IR")
					}
					data, err := os.ReadFile(filepath.Join(mgr.storageLayout().DataDir, "config.ir.json"))
					if err != nil || !bytes.Contains(data, []byte(irV2.Proxies[0].Server)) {
						t.Fatal("pending IR lost on disk")
					}
					return
				}
				if out.err != nil || out.res == nil || !out.res.Success {
					t.Fatalf("expected switch to recompile v2 and succeed after outgoing exit, got err=%v res=%+v", out.err, out.res)
				}
				if !mgr.IsCoreReady() || mgr.GetCurrentProcPID() == oldProc.Pid || mgr.GetCurrentProcPID() <= 1 {
					t.Fatalf("expected healthy new core process, ready=%v pid=%d oldPid=%d", mgr.IsCoreReady(), mgr.GetCurrentProcPID(), oldProc.Pid)
				}
				if got := mgr.GetIR().Proxies[0].Server; got != "198.51.100.202" {
					t.Fatalf("in-memory m.ir clobbered by stale v1: got %q, want 198.51.100.202", got)
				}
				if got := mgr.GetRuntimeIR().Proxies[0].Server; got != "198.51.100.202" {
					t.Fatalf("runtime IR clobbered by stale v1: got %q, want 198.51.100.202", got)
				}

				layout := mgr.storageLayout()
				mgr.mbbMu.Lock()
				activeSlot := mgr.activeSlot
				mgr.mbbMu.Unlock()
				for _, p := range []string{
					filepath.Join(layout.DataDir, "config.ir.json"),
					filepath.Join(layout.DataDir, "config.last-known-good.json"),
					filepath.Join(layout.EtcDir, "config.json"),
					filepath.Join(layout.EtcDir, fmt.Sprintf("config.slot-%s.json", activeSlot)),
				} {
					raw, rErr := os.ReadFile(p)
					if rErr != nil {
						t.Fatalf("read %s failed: %v", p, rErr)
					}
					text := string(raw)
					if !strings.Contains(text, "198.51.100.202") || strings.Contains(text, "198.51.100.201") {
						t.Fatalf("expected %s to contain latest v2 (198.51.100.202) and not stale v1 (198.51.100.201)", filepath.Base(p))
					}
				}
			})
		}
	}

}
func TestMBBInPlaceReloadSkipsListenerBounceBeforeVersionAndPutCheck(t *testing.T) {
	origProbe := tunProbeFunc
	origTotal := detectTotalRAMMbFunc
	origAvail := detectAvailableRAMMbFunc
	defer func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotal
		detectAvailableRAMMbFunc = origAvail
	}()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
	detectTotalRAMMbFunc = func() int64 { return 2048 }
	detectAvailableRAMMbFunc = func() int64 { return 1536 }

	cases := []struct {
		name      string
		version   string
		rejectPut string
	}{
		{name: "mihomo_below_1_19_35", version: "v1.19.10", rejectPut: ""},
		{name: "mihomo_1_19_35_rejected_put_configs", version: "v1.19.35", rejectPut: "1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newStatefulFakeIPRouteTable()
			setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

			workDir := t.TempDir()
			setupFakeCoreBinaries(t, workDir)
			t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
			t.Setenv("CUBEX_FAKE_VERSION", tc.version)
			t.Setenv("CUBEX_FAKE_REJECT_PUT_CONFIGS", tc.rejectPut)
			t.Setenv("CUBEX_DISABLE_MBB", "")
			t.Setenv("CUBEX_DISABLE_TUN", "")
			t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "150")
			t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "25")

			dnsPort1, mixedPort1, clashPort1 := reserveDispatcherPorts(t)
			clashBase := config.ResolveClashAPIBase(clashPort1)
			ir := schema.NewDefaultIR()
			ir.Meta.ActiveEngine = schema.EngineMihomo
			ir.Network.AllowLAN = false
			ir.Network.DNSPort = dnsPort1
			ir.Network.MixedPort = mixedPort1
			ir.Network.ClashAPIPort = clashPort1
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.210", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
			}
			schema.SyncAllStrategyGroups(ir)

			mgr := NewManager(workDir, ir.Clone())
			defer mgr.Stop()
			if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
				t.Fatalf("ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
			}
			if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo); err != nil || !res.Success {
				t.Fatalf("initial Mihomo boot failed: err=%v res=%+v", err, res)
			}

			// Hold an active flow so serial drain defers cleanly instead of cutting over.
			respFlow, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"inplace-no-bounce"}`))
			if err != nil {
				t.Fatalf("seed active connection failed: %v", err)
			}
			_ = respFlow.Body.Close()

			// 1. Change MixedPort to an occupied port: Step 2a must NOT call ensureFrontDispatcherForOS
			// before version/PUT verification, so the switch falls through to serial drain deferral
			// instead of failing early with a front-dispatcher rebind error.
			blocker, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Close()
			occupiedPort := blocker.Addr().(*net.TCPAddr).Port

			irOcc := mgr.GetIR()
			irOcc.Network.MixedPort = occupiedPort
			if err := mgr.UpdateIRWithErr(irOcc); err != nil {
				t.Fatal(err)
			}
			resOcc, errOcc := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
			if errOcc == nil || resOcc == nil || resOcc.Success {
				t.Fatalf("expected busy serial drain deferral, got err=%v res=%+v", errOcc, resOcc)
			}
			if strings.Contains(resOcc.ErrorMessage, "rebind failed") || strings.Contains(resOcc.ErrorMessage, "热重绑失败") {
				t.Fatalf("Step 2a rebound listener before version/PUT check: %s", resOcc.ErrorMessage)
			}
			if resOcc.RolledBack {
				t.Fatalf("expected busy deferral (RolledBack=false), got res=%+v", resOcc)
			}

			// 2. Change MixedPort to a free port while watching FrontDispatcher bound addresses:
			// live listener must remain on mixedPort1 with zero bounce to mixedPort2.
			_, mixedPort2, _ := reserveDispatcherPorts(t)
			wantMixed1 := fmt.Sprintf("127.0.0.1:%d", mixedPort1)
			disp := mgr.currentFrontDispatcher()
			stopWatch := make(chan struct{})
			var bounced atomic.Bool
			var stolen atomic.Bool
			watchDone := make(chan struct{})
			go func() {
				defer close(watchDone)
				for {
					select {
					case <-stopWatch:
						return
					default:
					}
					_, curMixed, _ := disp.LocalAddrs()
					if curMixed != wantMixed1 {
						bounced.Store(true)
					}
					if ln, lErr := net.Listen("tcp", wantMixed1); lErr == nil {
						_ = ln.Close()
						stolen.Store(true)
					}
					time.Sleep(time.Millisecond)
				}
			}()

			irFree := mgr.GetIR()
			irFree.Network.MixedPort = mixedPort2
			if err := mgr.UpdateIRWithErr(irFree); err != nil {
				close(stopWatch)
				<-watchDone
				t.Fatal(err)
			}
			resFree, errFree := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
			close(stopWatch)
			<-watchDone
			if errFree == nil || resFree == nil || resFree.Success {
				t.Fatalf("expected busy serial drain deferral on free port, got err=%v res=%+v", errFree, resFree)
			}
			if bounced.Load() || stolen.Load() {
				t.Fatalf("expected zero live listener bounce on %s (bounced=%v stolen=%v)", tc.name, bounced.Load(), stolen.Load())
			}
			_, finalMixed, _ := disp.LocalAddrs()
			if finalMixed != wantMixed1 {
				t.Fatalf("expected listener to remain on %s, got %s", wantMixed1, finalMixed)
			}
		})
	}
}

func TestMBBInPlaceReloadRebindFailureRevertsSlotConfig(t *testing.T) {
	origProbe := tunProbeFunc
	origTotal := detectTotalRAMMbFunc
	origAvail := detectAvailableRAMMbFunc
	defer func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotal
		detectAvailableRAMMbFunc = origAvail
	}()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
	detectTotalRAMMbFunc = func() int64 { return 2048 }
	detectAvailableRAMMbFunc = func() int64 { return 1536 }

	rt := newStatefulFakeIPRouteTable()
	setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_VERSION", "v1.19.35")
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "")

	dnsPort1, mixedPort1, clashPort1 := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	ir.Network.AllowLAN = false
	ir.Network.DNSPort = dnsPort1
	ir.Network.MixedPort = mixedPort1
	ir.Network.ClashAPIPort = clashPort1
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.215", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatalf("ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo); err != nil || !res.Success {
		t.Fatalf("initial Mihomo boot failed: err=%v res=%+v", err, res)
	}

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	occupiedPort := blocker.Addr().(*net.TCPAddr).Port

	badIR := mgr.GetIR()
	badIR.Network.MixedPort = occupiedPort
	badIR.Proxies[0].Server = "198.51.100.216"
	if err := mgr.UpdateIRWithErr(badIR); err != nil {
		t.Fatal(err)
	}

	res, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if swErr == nil || res == nil || res.Success {
		t.Fatalf("expected occupied port rebind failure, got err=%v res=%+v", swErr, res)
	}
	if !res.RolledBack || mgr.GetLifecycleState() != LifecycleRunning {
		t.Fatalf("expected clean rollback on occupied port, got res=%+v state=%s", res, mgr.GetLifecycleState())
	}

	mgr.mbbMu.Lock()
	activeSlot := mgr.activeSlot
	mgr.mbbMu.Unlock()
	slotCfgPath := filepath.Join(mgr.storageLayout().EtcDir, fmt.Sprintf("config.slot-%s.yaml", activeSlot))
	raw, rErr := os.ReadFile(slotCfgPath)
	if rErr != nil {
		t.Fatalf("read %s failed: %v", slotCfgPath, rErr)
	}
	if !strings.Contains(string(raw), "198.51.100.215") || strings.Contains(string(raw), "198.51.100.216") {
		t.Fatalf("expected slot config reverted to 198.51.100.215, got:\n%s", string(raw))
	}
	_, curMixed, _ := mgr.currentFrontDispatcher().LocalAddrs()
	wantMixed := fmt.Sprintf("127.0.0.1:%d", mixedPort1)
	if curMixed != wantMixed {
		t.Fatalf("expected FrontDispatcher to remain on %s, got %s", wantMixed, curMixed)
	}
}

func TestMBBRollbackUnreachableTunDetachesFakeIPRoutesBeforeStop(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	rt := newStatefulFakeIPRouteTable()
	setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "")

	dnsPort1, mixedPort1, clashPort1 := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.AllowLAN = false
	ir.Network.IPv6 = true
	ir.Network.DNSPort = dnsPort1
	ir.Network.MixedPort = mixedPort1
	ir.Network.ClashAPIPort = clashPort1
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.220", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()

	// Occupy mixedPort1 while FrontDispatcher is nil so rollbackMBBLocked hits !upstreamsOK
	// immediately after installing Fake-IP routes on cubex-tun.
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort1))
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()

	mgr.mu.Lock()
	mgr.activeSlot = "a"
	mgr.activeTunIface = compiler.DefaultSlotOptions("a").TunInterface
	outcome, detail := mgr.rollbackMBBLocked(schema.EngineSingbox, "a", mgr.storageLayout().EtcDir, mgr.storageLayout(), nil, nil, false)
	mgr.mu.Unlock()
	if outcome != mbbRollbackFailed {
		t.Fatalf("expected mbbRollbackFailed, got outcome=%v detail=%q", outcome, detail)
	}

	rt.mu.Lock()
	history := append([]string(nil), rt.history...)
	rt.mu.Unlock()

	findCmd := func(want string) int {
		for i, cmd := range history {
			if cmd == want {
				return i
			}
		}
		return -1
	}

	rbTun := compiler.DefaultSlotOptions("a").TunInterface
	linkUpCmd := "link set dev " + rbTun + " up"
	linkUpCount := 0
	for _, cmd := range history {
		if cmd == linkUpCmd {
			linkUpCount++
		}
	}
	if linkUpCount != 1 {
		t.Fatalf("expected exactly 1 %q (no no-op bring-up during detach), got %d; history=%v", linkUpCmd, linkUpCount, history)
	}

	linkDelCmd := "link del " + rbTun
	linkDelIdx := findCmd(linkDelCmd)
	if linkDelIdx < 0 {
		t.Fatalf("expected %q in history, got %v", linkDelCmd, history)
	}
	for _, wantDel := range []string{
		"route del 198.19.0.0/16 dev " + rbTun,
		"route del 198.18.0.0/15 dev " + rbTun,
		"-6 route del fc00::/18 dev " + rbTun,
	} {
		idx := findCmd(wantDel)
		if idx < 0 {
			t.Fatalf("expected Fake-IP route detach %q in history, got %v", wantDel, history)
		}
		if idx > linkDelIdx {
			t.Fatalf("expected %q (idx=%d) before %q (idx=%d); history=%v", wantDel, idx, linkDelCmd, linkDelIdx, history)
		}
	}

	v4, v6 := rt.Snapshot()
	if len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("expected all rollback Fake-IP routes detached, remaining v4=%v v6=%v", v4, v6)
	}
}
