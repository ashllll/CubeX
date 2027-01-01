package engine

import (
	"github.com/zyeyefyass/CubeX/internal/schema"
	"net"
	"testing"
	"time"
)

func TestMBBExitedSlotRecovery(t *testing.T) {
	oldTun, oldTotal, oldAvail := tunProbeFunc, detectTotalRAMMbFunc, detectAvailableRAMMbFunc
	defer func() { tunProbeFunc, detectTotalRAMMbFunc, detectAvailableRAMMbFunc = oldTun, oldTotal, oldAvail }()
	tunProbeFunc = func() (bool, string) { return true, "ok" }
	for _, mode := range []string{"serial", "shared"} {
		t.Run(mode, func(t *testing.T) {
			mem := int64(4096)
			if mode == "serial" {
				mem = 256
			}
			detectTotalRAMMbFunc = func() int64 { return mem }
			detectAvailableRAMMbFunc = func() int64 { return mem / 2 }
			rt := newStatefulFakeIPRouteTable()
			setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)
			t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
			t.Setenv("CUBEX_DISABLE_MBB", "")
			t.Setenv("CUBEX_DISABLE_TUN", "")
			t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "150")
			t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
			dir := t.TempDir()
			setupFakeCoreBinaries(t, dir)
			ir := schema.NewDefaultIR()
			ir.Meta.ActiveEngine = schema.EngineSingbox
			ir.Network.DNSPort, ir.Network.MixedPort, ir.Network.ClashAPIPort = reserveDispatcherPorts(t)
			ir.Proxies = []schema.ProxyNode{{Name: "ProviderA", Type: "ss", Server: "192.0.2.19", Port: 8388, Cipher: "aes-128-gcm", Password: "test"}}
			schema.SyncAllStrategyGroups(ir)
			m := NewManager(dir, ir.Clone())
			defer m.Stop()
			if ok, err := m.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
				t.Fatal(err)
			}
			if res, err := runMBBSwitchForPlatformTest(m, schema.EngineSingbox); err != nil || !res.Success {
				t.Fatalf("boot failed: %v", err)
			}
			m.mu.RLock()
			p, done := m.currentProc, m.procDone
			m.mu.RUnlock()
			if err := p.Kill(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("old slot did not exit")
			}
			res, err := runMBBSwitchForPlatformTest(m, schema.EngineSingbox)
			if err != nil || !res.Success || !m.IsCoreReady() || m.GetCurrentProcPID() == p.Pid || m.GetCurrentProcPID() <= 1 {
				t.Fatalf("recovery failed: %+v %v", res, err)
			}
		})
	}
}

type offHostControlConn struct{ net.Conn }

func (c offHostControlConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.8"), Port: 1}
}

func TestControllerRemoteDeniedUntilAuthenticatedCutover(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := NewFrontDispatcher()
	d.SetUpstreams("", "", ln.Addr().String())
	check := func(want bool) {
		t.Helper()
		src, peer := net.Pipe()
		defer peer.Close()
		stop := make(chan struct{})
		defer close(stop)
		go d.proxyTCPConn(offHostControlConn{src}, stop, &d.clashUpstream, "clash-api")
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(400 * time.Millisecond))
		conn, err := ln.Accept()
		if conn != nil {
			conn.Close()
		}
		if (err == nil) != want {
			t.Fatalf("remote dial reached upstream=%t want %t: %v", err == nil, want, err)
		}
	}
	check(false)
	t.Setenv("CUBEX_LOCAL_CONTROLLER_ONLY", "0")
	t.Setenv("CUBEX_EXPOSE_CONTROLLER_LAN", "1")
	ir := schema.NewDefaultIR()
	ir.Network.AllowLAN = true
	for _, secret := range []string{"", "test-only", "", "test-only", ""} {
		ir.Network.ClashSecret = secret
		d.setSlotUpstreams("", "", ln.Addr().String(), frontDispatcherClashBindHost(ir) == "0.0.0.0")
		check(secret != "")
	}
}
