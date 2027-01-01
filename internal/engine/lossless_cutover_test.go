package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func setEngineLinuxHooksForTest(
	t *testing.T,
	ipFn func(args ...string) error,
	ctFn func(ctx context.Context, args ...string) error,
) {
	t.Helper()
	setEngineLinuxRouteHooksForTest(t, ipFn, nil, ctFn)
}

func setEngineLinuxRouteHooksForTest(
	t *testing.T,
	ipFn func(args ...string) error,
	ipOutFn func(args ...string) (string, error),
	ctFn func(ctx context.Context, args ...string) error,
) {
	t.Helper()
	conntrackExecMu.Lock()
	origIP := ipRouteCmdRunner
	origIPOut := ipRouteOutputRunner
	origCT := conntrackCmdRunner
	origGOOS := mbbRouteGOOS
	mbbRouteGOOS = "linux"
	if ipFn != nil {
		ipRouteCmdRunner = ipFn
	}
	if ipOutFn != nil {
		ipRouteOutputRunner = ipOutFn
	} else {
		ipRouteOutputRunner = func(args ...string) (string, error) {
			return "", nil
		}
	}
	if ctFn != nil {
		conntrackCmdRunner = ctFn
	}
	conntrackExecMu.Unlock()
	t.Cleanup(func() {
		conntrackExecMu.Lock()
		ipRouteCmdRunner = origIP
		ipRouteOutputRunner = origIPOut
		conntrackCmdRunner = origCT
		mbbRouteGOOS = origGOOS
		conntrackExecMu.Unlock()
	})
}

type statefulFakeIPRouteTable struct {
	mu      sync.Mutex
	linksUp map[string]bool
	v4      map[string]string
	v6      map[string]string
	rawV4   map[string]string
	rawV6   map[string]string
	history []string
	failFn  func(cmd string) error
}

func newStatefulFakeIPRouteTable() *statefulFakeIPRouteTable {
	return &statefulFakeIPRouteTable{
		linksUp: make(map[string]bool),
		v4:      make(map[string]string),
		v6:      make(map[string]string),
		rawV4:   make(map[string]string),
		rawV6:   make(map[string]string),
	}
}

func (rt *statefulFakeIPRouteTable) SeedRawHostRoute(v6 bool, cidr, rawLine string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	devs := routeOutputDevs(rawLine)
	dev := ""
	if len(devs) > 0 {
		dev = devs[0]
	}
	if v6 {
		if dev != "" {
			rt.v6[cidr] = dev
		}
		rt.rawV6[cidr] = strings.TrimSpace(rawLine)
	} else {
		if dev != "" {
			rt.v4[cidr] = dev
		}
		rt.rawV4[cidr] = strings.TrimSpace(rawLine)
	}
}

func (rt *statefulFakeIPRouteTable) RawHostRoute(v6 bool, cidr string) string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if v6 {
		if raw, ok := rt.rawV6[cidr]; ok {
			return raw
		}
		if dev, ok := rt.v6[cidr]; ok && dev != "" {
			return fmt.Sprintf("%s dev %s scope link", cidr, dev)
		}
		return ""
	}
	if raw, ok := rt.rawV4[cidr]; ok {
		return raw
	}
	if dev, ok := rt.v4[cidr]; ok && dev != "" {
		return fmt.Sprintf("%s dev %s scope link", cidr, dev)
	}
	return ""
}

func (rt *statefulFakeIPRouteTable) SetFailInjector(fn func(cmd string) error) {
	rt.mu.Lock()
	rt.failFn = fn
	rt.mu.Unlock()
}

func (rt *statefulFakeIPRouteTable) SimulateLinkGone(dev string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.linksUp, dev)
	for cidr, d := range rt.v4 {
		if d == dev {
			delete(rt.v4, cidr)
		}
	}
	for cidr, d := range rt.v6 {
		if d == dev {
			delete(rt.v6, cidr)
		}
	}
}

func (rt *statefulFakeIPRouteTable) Snapshot() (v4 map[string]string, v6 map[string]string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	v4 = make(map[string]string, len(rt.v4))
	for k, v := range rt.v4 {
		v4[k] = v
	}
	v6 = make(map[string]string, len(rt.v6))
	for k, v := range rt.v6 {
		v6[k] = v
	}
	return v4, v6
}

// LookupForwardDev performs longest-prefix-match IPv4 FIB lookup over rt.v4 to simulate kernel packet forwarding.
func (rt *statefulFakeIPRouteTable) LookupForwardDev(ipStr string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !addr.Is4() {
		return ""
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	bestBits := -1
	bestDev := ""
	for cidr, dev := range rt.v4 {
		pfx, pErr := netip.ParsePrefix(cidr)
		if pErr != nil {
			continue
		}
		if pfx.Contains(addr) && pfx.Bits() > bestBits {
			bestBits = pfx.Bits()
			bestDev = dev
		}
	}
	return bestDev
}

func (rt *statefulFakeIPRouteTable) RunCmd(args ...string) error {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	joined := strings.Join(args, " ")
	rt.history = append(rt.history, joined)
	if rt.failFn != nil {
		if err := rt.failFn(joined); err != nil {
			return err
		}
	}
	isV6 := false
	rest := args
	if len(rest) > 0 && rest[0] == "-6" {
		isV6 = true
		rest = rest[1:]
	}
	if len(rest) >= 5 && rest[0] == "link" && rest[1] == "set" && rest[2] == "dev" && rest[4] == "up" {
		rt.linksUp[rest[3]] = true
		return nil
	}
	if len(rest) == 3 && rest[0] == "link" && rest[1] == "del" {
		dev := rest[2]
		delete(rt.linksUp, dev)
		for cidr, d := range rt.v4 {
			if d == dev {
				delete(rt.v4, cidr)
				delete(rt.rawV4, cidr)
			}
		}
		for cidr, d := range rt.v6 {
			if d == dev {
				delete(rt.v6, cidr)
				delete(rt.rawV6, cidr)
			}
		}
		return nil
	}
	if len(rest) == 5 && rest[0] == "route" && rest[3] == "dev" {
		verb, cidr, dev := rest[1], rest[2], rest[4]
		tbl := rt.v4
		rawTbl := rt.rawV4
		if isV6 {
			tbl = rt.v6
			rawTbl = rt.rawV6
		}
		switch verb {
		case "replace":
			rt.linksUp[dev] = true
			tbl[cidr] = dev
			delete(rawTbl, cidr)
			return nil
		case "del":
			cur, exists := tbl[cidr]
			if !exists || cur != dev {
				return fmt.Errorf("RTNETLINK answers: No such process (%s dev %s, current=%q)", cidr, dev, cur)
			}
			delete(tbl, cidr)
			delete(rawTbl, cidr)
			return nil
		}
	}
	return fmt.Errorf("unsupported ip command in fake route table: %s", joined)
}

func (rt *statefulFakeIPRouteTable) RunOutput(args ...string) (string, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	isV6 := false
	rest := args
	if len(rest) > 0 && rest[0] == "-6" {
		isV6 = true
		rest = rest[1:]
	}
	if len(rest) == 3 && rest[0] == "route" && rest[1] == "show" {
		cidr := rest[2]
		tbl := rt.v4
		rawTbl := rt.rawV4
		if isV6 {
			tbl = rt.v6
			rawTbl = rt.rawV6
		}
		if raw, ok := rawTbl[cidr]; ok && raw != "" {
			return raw + "\n", nil
		}
		if dev, ok := tbl[cidr]; ok && dev != "" {
			return fmt.Sprintf("%s dev %s scope link\n", cidr, dev), nil
		}
		return "", nil
	}
	return "", fmt.Errorf("unsupported ip show command: %s", strings.Join(args, " "))
}

func waitDrainingOpComplete(mgr *Manager) {
	mgr.drainOpMu.Lock()
	mgr.drainOpMu.Unlock()
}

func TestDetachDrainingSlotRoutesOrderBeforeProcessStop(t *testing.T) {
	t.Setenv("CUBEX_DISABLE_TUN", "")

	var mu sync.Mutex
	var events []string
	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	setEngineLinuxHooksForTest(t, func(args ...string) error {
		record("ip " + strings.Join(args, " "))
		return nil
	}, nil)

	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_, _ = w.Write([]byte(`{"connections":[]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			record("delete_connections")
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer clashSrv.Close()

	for _, mode := range []string{"finish", "reap"} {
		t.Run(mode, func(t *testing.T) {
			mu.Lock()
			events = nil
			mu.Unlock()

			mgr := &Manager{
				httpClient:     &http.Client{Timeout: time.Second},
				activeSlot:     "b",
				activeTunIface: "cubex-tun-b",
				stopCh:         make(chan struct{}),
			}
			dr := &drainingSlotState{
				gen:      42,
				slot:     "a",
				engine:   schema.EngineMihomo,
				binName:  "mihomo",
				tunIface: "cubex-tun-a",
				poolCIDR: "198.18.0.0/16",
				clashURL: clashSrv.URL,
			}
			mgr.draining = dr

			if mode == "finish" {
				mgr.finishDrainingSlot(dr.gen)
			} else if err := mgr.reapDrainingSlot("a"); err != nil {
				t.Fatalf("reapDrainingSlot failed: %v", err)
			}

			want := []string{
				"ip route replace 198.18.0.0/15 dev cubex-tun-b",
				"ip route del 198.18.0.0/16 dev cubex-tun-a",
				"delete_connections",
				"ip link del cubex-tun-a",
				"ip route replace 198.18.0.0/15 dev cubex-tun-b",
			}
			mu.Lock()
			got := append([]string(nil), events...)
			mu.Unlock()
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("unexpected route teardown sequence:\ngot:  %v\nwant: %v", got, want)
			}
		})
	}
}

func TestDrainRouteFailureRetainsDrainingProcessInBothReapers(t *testing.T) {
	t.Setenv("CUBEX_DISABLE_TUN", "")
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	setEngineLinuxHooksForTest(t, func(args ...string) error { return nil }, nil)

	swapIPRunner := func(fn func(args ...string) error) {
		conntrackExecMu.Lock()
		ipRouteCmdRunner = fn
		conntrackExecMu.Unlock()
	}

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	binPath, err := ResolveCoreBinaryPath(workDir, "sing-box")
	if err != nil {
		t.Fatal(err)
	}

	spawnHoldProc := func(t *testing.T) (*os.Process, chan struct{}) {
		t.Helper()
		cmd := exec.Command(binPath)
		cmd.Env = append(os.Environ(), "CUBEX_ENGINE_TEST_HELPER=1", "CUBEX_FAKE_MODE=sleep-only", "CUBEX_FAKE_SLEEP_MS=15000")
		configureSysProcAttr(cmd)
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn helper process failed: %v", err)
		}
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		t.Cleanup(func() {
			stopSpecificProcess(cmd.Process, done, "sing-box", 200*time.Millisecond)
		})
		return cmd.Process, done
	}

	t.Run("finishDrainingSlot_retains_on_route_error_then_recovers", func(t *testing.T) {
		var failReplace atomic.Bool
		failReplace.Store(true)
		var delRouteCalls, delConnCalls atomic.Int32

		swapIPRunner(func(args ...string) error {
			joined := strings.Join(args, " ")
			if strings.HasPrefix(joined, "route replace 198.18.0.0/15") && failReplace.Load() {
				return fmt.Errorf("synthetic netlink route replace error")
			}
			if strings.HasPrefix(joined, "route del ") {
				delRouteCalls.Add(1)
			}
			return nil
		})

		clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Path == "/connections" {
				delConnCalls.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write([]byte(`{"connections":[]}`))
		}))
		defer clashSrv.Close()

		proc, done := spawnHoldProc(t)
		mgr := &Manager{
			httpClient:     &http.Client{Timeout: time.Second},
			activeSlot:     "b",
			activeTunIface: "cubex-tun-b",
			stopCh:         make(chan struct{}),
		}
		gen := mgr.drainGen.Add(1)
		mgr.draining = &drainingSlotState{
			gen:         gen,
			slot:        "a",
			engine:      schema.EngineSingbox,
			binName:     "sing-box",
			tunIface:    "cubex-tun-a",
			poolCIDR:    "198.19.0.0/16",
			clashURL:    clashSrv.URL,
			proc:        proc,
			done:        done,
			maxDeadline: time.Now().Add(-time.Millisecond),
			pollStep:    40 * time.Millisecond,
		}

		mgr.finishDrainingSlot(gen)
		if !mgr.hasDrainingSlot() || delRouteCalls.Load() != 0 || delConnCalls.Load() != 0 {
			t.Fatalf("expected draining slot retained when route replace failed: draining=%v delRoute=%d delConn=%d",
				mgr.hasDrainingSlot(), delRouteCalls.Load(), delConnCalls.Load())
		}
		select {
		case <-done:
			t.Fatalf("draining core process was prematurely stopped despite route handoff failure")
		default:
		}
		mgr.faultMu.Lock()
		recordedErr := mgr.lastCoreError
		mgr.faultMu.Unlock()
		if !strings.Contains(recordedErr, "198.18.0.0/15") {
			t.Fatalf("expected route failure recorded in lastCoreError, got %q", recordedErr)
		}

		// Allow route replacement to succeed on bounded retry and verify clean retirement.
		failReplace.Store(false)
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) && mgr.hasDrainingSlot() {
			time.Sleep(15 * time.Millisecond)
		}
		if mgr.hasDrainingSlot() {
			t.Fatalf("expected draining slot to retire after route replacement recovered")
		}
		waitDrainingOpComplete(mgr)
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatalf("expected draining process stopped after route recovery")
		}
	})

	t.Run("reapDrainingSlot_returns_error_and_keeps_process_alive", func(t *testing.T) {
		var delRouteCalls, delConnCalls atomic.Int32
		swapIPRunner(func(args ...string) error {
			joined := strings.Join(args, " ")
			if strings.HasPrefix(joined, "route replace 198.18.0.0/15") {
				return fmt.Errorf("synthetic supernet replace failure")
			}
			if strings.HasPrefix(joined, "route del ") {
				delRouteCalls.Add(1)
			}
			return nil
		})

		clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Path == "/connections" {
				delConnCalls.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write([]byte(`{"connections":[]}`))
		}))
		defer clashSrv.Close()

		proc, done := spawnHoldProc(t)
		mgr := &Manager{
			httpClient:     &http.Client{Timeout: time.Second},
			activeSlot:     "b",
			activeTunIface: "cubex-tun-b",
			stopCh:         make(chan struct{}),
		}
		gen := mgr.drainGen.Add(1)
		mgr.draining = &drainingSlotState{
			gen:      gen,
			slot:     "a",
			engine:   schema.EngineSingbox,
			binName:  "sing-box",
			tunIface: "cubex-tun-a",
			poolCIDR: "198.19.0.0/16",
			clashURL: clashSrv.URL,
			proc:     proc,
			done:     done,
			pollStep: 5 * time.Second,
		}
		defer func() {
			mgr.stoppingFlag.Store(true)
			_ = mgr.reapDrainingSlot("")
			waitDrainingOpComplete(mgr)
		}()

		if err := mgr.reapDrainingSlot("a"); err == nil {
			t.Fatalf("expected reapDrainingSlot to report route replacement error")
		}
		if !mgr.hasDrainingSlot() || delRouteCalls.Load() != 0 || delConnCalls.Load() != 0 {
			t.Fatalf("expected draining slot and routes preserved on reap failure: draining=%v delRoute=%d delConn=%d",
				mgr.hasDrainingSlot(), delRouteCalls.Load(), delConnCalls.Load())
		}
		select {
		case <-done:
			t.Fatalf("draining process was prematurely killed during failed reapDrainingSlot")
		default:
		}
	})

	t.Run("applyMBBFakeIPRoutes_returns_error_on_new_route_failure", func(t *testing.T) {
		swapIPRunner(func(args ...string) error {
			joined := strings.Join(args, " ")
			if strings.HasPrefix(joined, "route replace 198.18.0.0/16") {
				return fmt.Errorf("synthetic new slot route replace failure")
			}
			return nil
		})
		if err := applyMBBFakeIPRoutes(schema.EngineMihomo, schema.EngineSingbox, "cubex-tun-b", true, false); err == nil {
			t.Fatalf("expected applyMBBFakeIPRoutes to report route install failure")
		}
	})
}

func TestFinishDrainingSlotExtendsOnActiveAndUnknownConnections(t *testing.T) {
	setEngineLinuxHooksForTest(t, func(args ...string) error { return nil }, nil)
	t.Run("active_then_unknown_timeout_then_idle", func(t *testing.T) {
		origQuery := slotActiveConnsQueryFunc
		defer func() { slotActiveConnsQueryFunc = origQuery }()

		type step struct {
			n     int
			state slotConnProbeState
			err   error
		}
		steps := []step{
			{2, slotConnActive, nil},
			{0, slotConnUnknown, context.DeadlineExceeded},
			{1, slotConnActive, nil},
			{0, slotConnIdle, nil},
		}
		var calls atomic.Int32
		slotActiveConnsQueryFunc = func(clashURL, clashSecret string, timeout time.Duration) (int, slotConnProbeState, error) {
			idx := int(calls.Add(1)) - 1
			if idx < len(steps) {
				return steps[idx].n, steps[idx].state, steps[idx].err
			}
			return 0, slotConnIdle, nil
		}

		var flushed atomic.Int32
		clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Path == "/connections" {
				flushed.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			http.NotFound(w, r)
		}))
		defer clashSrv.Close()

		mgr := &Manager{
			httpClient:     &http.Client{Timeout: time.Second},
			activeSlot:     "b",
			activeTunIface: "cubex-tun-b",
			stopCh:         make(chan struct{}),
		}
		gen := mgr.drainGen.Add(1)
		mgr.draining = &drainingSlotState{
			gen:         gen,
			slot:        "a",
			engine:      schema.EngineMihomo,
			binName:     "mihomo",
			tunIface:    "cubex-tun-a",
			poolCIDR:    "198.18.0.0/16",
			clashURL:    clashSrv.URL,
			maxDeadline: time.Now().Add(2 * time.Second),
			pollStep:    30 * time.Millisecond,
		}

		mgr.finishDrainingSlot(gen)
		if !mgr.hasDrainingSlot() || flushed.Load() != 0 {
			t.Fatalf("expected draining slot retained, flushed=%d", flushed.Load())
		}
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) && mgr.hasDrainingSlot() {
			time.Sleep(15 * time.Millisecond)
		}
		if mgr.hasDrainingSlot() {
			t.Fatalf("expected draining slot reaped once probe observed slotConnIdle")
		}
		waitDrainingOpComplete(mgr)
		if calls.Load() < 4 || flushed.Load() != 1 {
			t.Fatalf("expected >=4 probes (including unknown timeout) before 1 flush, got calls=%d flushed=%d", calls.Load(), flushed.Load())
		}
	})

	t.Run("oversized_response_and_persistent_unknown_wait_until_max_deadline", func(t *testing.T) {
		var flushed atomic.Int32
		clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.URL.Path == "/connections" {
				flushed.Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			// Stream >32 MiB response so real slotActiveConnsQueryFunc hits truncation error -> slotConnUnknown.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"connections":[{"id":"`))
			chunk := make([]byte, 64<<10)
			for i := range chunk {
				chunk[i] = 'z'
			}
			for total := 0; total <= (32<<20)+(64<<10); total += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			_, _ = w.Write([]byte(`"}]}`))
		}))
		defer clashSrv.Close()

		_, st, probeErr := slotActiveConnsQueryFunc(clashSrv.URL, "", 2*time.Second)
		if st != slotConnUnknown || probeErr == nil {
			t.Fatalf("expected oversized /connections response to classify as slotConnUnknown, got state=%v err=%v", st, probeErr)
		}

		origQuery := slotActiveConnsQueryFunc
		defer func() { slotActiveConnsQueryFunc = origQuery }()
		var calls atomic.Int32
		slotActiveConnsQueryFunc = func(clashURL, clashSecret string, timeout time.Duration) (int, slotConnProbeState, error) {
			calls.Add(1)
			return 0, slotConnUnknown, fmt.Errorf("persistent connection decode failure")
		}

		mgr := &Manager{
			httpClient:     &http.Client{Timeout: time.Second},
			activeSlot:     "b",
			activeTunIface: "cubex-tun-b",
			stopCh:         make(chan struct{}),
		}
		start := time.Now()
		maxWindow := 140 * time.Millisecond
		gen := mgr.drainGen.Add(1)
		mgr.draining = &drainingSlotState{
			gen:         gen,
			slot:        "a",
			engine:      schema.EngineMihomo,
			binName:     "mihomo",
			tunIface:    "cubex-tun-a",
			poolCIDR:    "198.18.0.0/16",
			clashURL:    clashSrv.URL,
			maxDeadline: start.Add(maxWindow),
			pollStep:    35 * time.Millisecond,
		}

		mgr.finishDrainingSlot(gen)
		if !mgr.hasDrainingSlot() || flushed.Load() != 0 {
			t.Fatalf("expected unknown connection state to defer teardown before maxDeadline")
		}
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) && mgr.hasDrainingSlot() {
			time.Sleep(15 * time.Millisecond)
		}
		if mgr.hasDrainingSlot() {
			t.Fatalf("expected draining slot retired once maxDeadline expired")
		}
		waitDrainingOpComplete(mgr)
		if time.Since(start) < maxWindow || calls.Load() < 2 || flushed.Load() != 1 {
			t.Fatalf("expected drain held until maxDeadline (%v) with retries>=2, elapsed=%v calls=%d flushed=%d",
				maxWindow, time.Since(start), calls.Load(), flushed.Load())
		}
	})
}

func TestSupportsSafeMihomoInPlaceReloadProperty(t *testing.T) {
	fixed := []struct {
		ver  string
		want bool
	}{
		{"", false},
		{"v1.18.0", false},
		{"v1.19.28", false},
		{"Mihomo Meta v1.19.34", false},
		{"sing-box 1.20.0", false},
		{"v1.19.35", true},
		{"Mihomo Meta v1.19.35-alpha", true},
		{"1.19.36", true},
		{"v1.20.0", true},
		{"v2.0.0", true},
	}
	for _, tc := range fixed {
		if got := supportsSafeMihomoInPlaceReload(tc.ver); got != tc.want {
			t.Fatalf("supportsSafeMihomoInPlaceReload(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}

	prop := func(maj, min, pat uint8) bool {
		m, n, p := int(maj%4), int(min%40), int(pat%60)
		ver := fmt.Sprintf("Mihomo Meta v%d.%d.%d", m, n, p)
		want := m > 1 || (m == 1 && (n > 19 || (n == 19 && p >= 35)))
		return supportsSafeMihomoInPlaceReload(ver) == want
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 200}); err != nil {
		t.Fatalf("semver property failed: %v", err)
	}
}

func replaceBinaryWithNewInode(t *testing.T, targetPath string) {
	t.Helper()
	src, err := os.Open(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := targetPath + ".upgrade.tmp"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		src.Close()
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		src.Close()
		dst.Close()
		t.Fatal(err)
	}
	src.Close()
	dst.Close()
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(tmpPath, future, future)
	if err := os.Rename(tmpPath, targetPath); err != nil {
		t.Fatal(err)
	}
}

func TestMihomoClassicZeroDropInPlaceReloadPreservesPIDAndSkipsFlush(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	var conntrackDeletes atomic.Int32
	setEngineLinuxHooksForTest(t,
		func(args ...string) error { return nil },
		func(ctx context.Context, args ...string) error {
			for _, a := range args {
				if a == "-D" {
					conntrackDeletes.Add(1)
					break
				}
			}
			return nil
		},
	)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	eventsFile := filepath.Join(workDir, "events.log")
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_VERSION", "v1.19.35")
	t.Setenv("CUBEX_FAKE_EVENTS_FILE", eventsFile)
	t.Setenv("CUBEX_DISABLE_MBB", "1")
	t.Setenv("CUBEX_DISABLE_TUN", "1")

	_, clashPort := reserveFreeTCPAddr(t)
	_, mixedPort := reserveFreeTCPAddr(t)
	_, dnsPort := reserveFreeTCPAddr(t)

	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	ir.Network.ClashAPIPort = clashPort
	ir.Network.MixedPort = mixedPort
	ir.Network.DNSPort = dnsPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.10", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := &Manager{
		ir:                ir.Clone(),
		lastKnownGoodIR:   ir.Clone(),
		workDir:           workDir,
		activeEngine:      schema.EngineMihomo,
		clashAPI:          config.ResolveClashAPIBase(clashPort),
		httpClient:        &http.Client{Timeout: time.Second},
		statusCh:          make(chan schema.EngineType, 8),
		precompiledConfig: make(map[schema.EngineType][]byte),
		stopCh:            make(chan struct{}),
	}
	defer mgr.Stop()

	res1, err := mgr.SwitchEngine(schema.EngineMihomo)
	if err != nil || !res1.Success {
		t.Fatalf("initial boot failed: err=%v res=%+v", err, res1)
	}
	pid1 := mgr.GetCurrentProcPID()
	// Wait past initial boot's 150ms prewarm task before resetting counters for in-place reload.
	time.Sleep(240 * time.Millisecond)
	conntrackDeletes.Store(0)
	_ = os.WriteFile(eventsFile, nil, 0644)

	// Subscription endpoint rotation on Mihomo 1.19.35 -> must reload in-place via PUT /configs with same PID,
	// 0 Clash DELETE /connections, and 0 Linux Fake-IP conntrack flushes even after the 150ms prewarm delay.
	nextIR := mgr.GetIR()
	nextIR.Proxies[0].Server = "198.51.100.11"
	if err := mgr.UpdateIRWithErr(nextIR); err != nil {
		t.Fatal(err)
	}
	res2, err := mgr.SwitchEngine(schema.EngineMihomo)
	if err != nil || !res2.Success || !res2.InPlaceReloaded {
		t.Fatalf("in-place reload failed: err=%v res=%+v", err, res2)
	}
	if mgr.GetCurrentProcPID() != pid1 {
		t.Fatalf("expected PID %d preserved across Mihomo 1.19.35 in-place reload, got %d", pid1, mgr.GetCurrentProcPID())
	}
	time.Sleep(260 * time.Millisecond)
	rawEvents, _ := os.ReadFile(eventsFile)
	evText := string(rawEvents)
	if strings.Count(evText, "PUT_CONFIGS:mihomo") != 1 || strings.Count(evText, "DELETE_CONNS:") != 0 {
		t.Fatalf("expected PUT_CONFIGS=1 and DELETE_CONNS=0, got events:\n%s", evText)
	}
	if conntrackDeletes.Load() != 0 {
		t.Fatalf("expected 0 Linux conntrack -D calls after in-place reload prewarm, got %d", conntrackDeletes.Load())
	}

	// Atomic binary replacement with a new inode on disk -> must NOT skip process replacement!
	binPath, err := ResolveCoreBinaryPath(workDir, "mihomo")
	if err != nil {
		t.Fatal(err)
	}
	replaceBinaryWithNewInode(t, filepath.Clean(binPath))
	res3, err := mgr.SwitchEngine(schema.EngineMihomo)
	if err != nil || !res3.Success || res3.InPlaceReloaded {
		t.Fatalf("binary replacement switch failed or falsely used in-place reload: err=%v res=%+v", err, res3)
	}
	if mgr.GetCurrentProcPID() == pid1 {
		t.Fatalf("expected new PID when Mihomo binary inode changed on disk, still got %d", pid1)
	}
}

func TestMBBInPlaceReloadAndFailedDryRunPreserveDrainingOppositeSlot(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	var conntrackDeletes atomic.Int32
	setEngineLinuxHooksForTest(t,
		func(args ...string) error { return nil },
		func(ctx context.Context, args ...string) error {
			for _, a := range args {
				if a == "-D" {
					conntrackDeletes.Add(1)
					break
				}
			}
			return nil
		},
	)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	eventsFile := filepath.Join(workDir, "mbb-events.log")
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_VERSION", "v1.19.35")
	t.Setenv("CUBEX_FAKE_EVENTS_FILE", eventsFile)
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "1")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.21", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()

	// Pre-bind FrontDispatcher on simulated Linux so SwitchEngine takes the MBB dual-slot path.
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatalf("ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
	}
	// Swap ensureFrontDispatcher on Linux simulation by starting slot-a sing-box via switchEngineMBBLocked through Linux GOOS:
	// On non-Linux hosts runtime.GOOS != "linux", so exercise switchEngineMBBLocked directly when runtime.GOOS != "linux"
	// and SwitchEngine end-to-end when runtime.GOOS == "linux".
	runSwitch := func(target schema.EngineType) (*SwitchResult, error) {
		if runtime.GOOS == "linux" {
			return mgr.SwitchEngine(target)
		}
		mgr.switchMu.Lock()
		releasedOuter := false
		releaseOuter := func() {
			if !releasedOuter {
				releasedOuter = true
				mgr.switchMu.Unlock()
			}
		}
		defer releaseOuter()
		mgr.mu.Lock()
		releasedMu := false
		epoch := mgr.switchSeq.Add(1)
		mgr.switching.Store(true)
		res := &SwitchResult{FromEngine: mgr.activeEngine, ToEngine: target, Timestamp: time.Now()}
		releaseState := func() {
			if !releasedMu {
				mgr.switching.Store(false)
				releasedMu = true
				mgr.mu.Unlock()
			}
			releaseOuter()
		}
		defer releaseState()
		var notify func()
		layout := mgr.storageLayout()
		_ = os.MkdirAll(layout.EtcDir, 0700)
		_ = os.MkdirAll(layout.DataDir, 0700)
		return mgr.switchEngineMBBLocked(target, mgr.activeEngine, epoch, time.Now(), layout, layout.EtcDir, nil, 0, res, &notify, releaseState)
	}

	t.Setenv("CUBEX_MBB_DRAIN_SEC", "20")
	if res, err := runSwitch(schema.EngineSingbox); err != nil || !res.Success {
		t.Fatalf("initial MBB sing-box boot failed: err=%v res=%+v", err, res)
	}
	sbPID := mgr.GetCurrentProcPID()

	// Cross-engine switch sing-box (slot-a) -> Mihomo 1.19.35 (slot-b): slot-a enters draining!
	if res, err := runSwitch(schema.EngineMihomo); err != nil || !res.Success {
		t.Fatalf("MBB switch sing-box -> mihomo failed: err=%v res=%+v", err, res)
	}
	mhPID := mgr.GetCurrentProcPID()
	if mhPID == sbPID || !mgr.hasDrainingSlot() {
		t.Fatalf("expected new Mihomo PID and active draining sing-box slot, sbPID=%d mhPID=%d draining=%v",
			sbPID, mhPID, mgr.hasDrainingSlot())
	}
	mgr.mbbMu.Lock()
	drainingDone := mgr.draining.done
	mgr.mbbMu.Unlock()

	time.Sleep(220 * time.Millisecond)
	conntrackDeletes.Store(0)
	_ = os.WriteFile(eventsFile, nil, 0644)

	// 1. In-place Mihomo reload on slot-b MUST NOT reap draining sing-box in slot-a or flush conntrack!
	updIR := mgr.GetIR()
	updIR.Proxies[0].Server = "198.51.100.22"
	if err := mgr.UpdateIRWithErr(updIR); err != nil {
		t.Fatal(err)
	}
	resReload, err := runSwitch(schema.EngineMihomo)
	if err != nil || !resReload.Success || !resReload.InPlaceReloaded {
		t.Fatalf("expected MBB in-place Mihomo reload to succeed, err=%v res=%+v", err, resReload)
	}
	if mgr.GetCurrentProcPID() != mhPID || !mgr.hasDrainingSlot() {
		t.Fatalf("expected Mihomo PID %d and draining slot preserved across MBB in-place reload, got pid=%d draining=%v",
			mhPID, mgr.GetCurrentProcPID(), mgr.hasDrainingSlot())
	}
	select {
	case <-drainingDone:
		t.Fatalf("draining sing-box slot-a was prematurely killed during Mihomo slot-b in-place reload")
	default:
	}
	time.Sleep(240 * time.Millisecond)
	if conntrackDeletes.Load() != 0 {
		t.Fatalf("expected 0 conntrack flushes after MBB in-place reload prewarm, got %d", conntrackDeletes.Load())
	}

	// 2. Subsequent Mihomo reload failing dry-run MUST also preserve both slot-b Mihomo and draining slot-a sing-box!
	badIR := mgr.GetIR()
	badIR.Proxies[0].Server = "198.51.100.23"
	if err := mgr.UpdateIRWithErr(badIR); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CUBEX_FAKE_FAIL_DRYRUN", "1")
	if _, err := runSwitch(schema.EngineMihomo); err == nil {
		t.Fatalf("expected dry-run failure to reject reload")
	}
	t.Setenv("CUBEX_FAKE_FAIL_DRYRUN", "")
	if mgr.GetCurrentProcPID() != mhPID || !mgr.hasDrainingSlot() {
		t.Fatalf("expected active Mihomo and draining sing-box preserved on failed dry-run, pid=%d draining=%v",
			mgr.GetCurrentProcPID(), mgr.hasDrainingSlot())
	}
	select {
	case <-drainingDone:
		t.Fatalf("draining sing-box slot-a was killed when dry-run failed")
	default:
	}
}

func TestSwitchEngineRestoresAfterUnlockAndAbortsOnSupersededEpoch(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	eventsFile := filepath.Join(workDir, "restore-events.log")
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_VERSION", "v1.19.35")
	t.Setenv("CUBEX_FAKE_EVENTS_FILE", eventsFile)
	t.Setenv("CUBEX_DISABLE_MBB", "1")
	t.Setenv("CUBEX_DISABLE_TUN", "1")
	t.Setenv("CUBEX_FAKE_PROXIES_JSON", `{"proxies":{"GroupOk":{"type":"Selector","now":"[ProviderA] JP-01","all":["[ProviderA] JP-01","[ProviderA] SG-01"]},"GroupReject":{"type":"Selector","now":"[ProviderA] SG-01","all":["[ProviderA] JP-01","[ProviderA] SG-01"]}}}`)
	t.Setenv("CUBEX_FAKE_FAIL_PROXY_GROUP", "GroupReject")

	_, clashPort := reserveFreeTCPAddr(t)
	_, mixedPort := reserveFreeTCPAddr(t)
	_, dnsPort := reserveFreeTCPAddr(t)

	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	ir.Network.ClashAPIPort = clashPort
	ir.Network.MixedPort = mixedPort
	ir.Network.DNSPort = dnsPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.31", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.32", Port: 8388, Cipher: "aes-128-gcm", Password: "pw2"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "GroupOk", Type: "urltest", Policy: "auto", Proxies: []string{"[ProviderA] JP-01", "[ProviderA] SG-01"}},
		{Name: "GroupReject", Type: "urltest", Policy: "auto", Proxies: []string{"[ProviderA] JP-01", "[ProviderA] SG-01"}},
	}
	ir.Rules = []schema.Rule{
		{Type: "match", Value: "", Target: "GroupOk"},
	}

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()

	// Boot core so snapshotClashStateLocked captures live manual selections from /proxies.
	if res, err := mgr.SwitchEngine(schema.EngineMihomo); err != nil || !res.Success {
		t.Fatalf("initial boot failed: err=%v res=%+v", err, res)
	}

	// 1. Verify switching is already false when restore runs, and RestoredGroups reports ONLY succeeded restores (1 of 2).
	var sawSwitchingDuringRestore atomic.Bool
	mgr.setEpochTestHooks(func(epoch uint64) {
		if mgr.switching.Load() {
			sawSwitchingDuringRestore.Store(true)
		}
	}, nil, nil)
	_ = os.WriteFile(eventsFile, nil, 0644)
	nextIR := mgr.GetIR()
	nextIR.Proxies[0].Server = "198.51.100.33"
	if err := mgr.UpdateIRWithErr(nextIR); err != nil {
		t.Fatal(err)
	}
	res1, err := mgr.SwitchEngine(schema.EngineMihomo)
	if err != nil || !res1.Success {
		t.Fatalf("reload failed: err=%v res=%+v", err, res1)
	}
	if sawSwitchingDuringRestore.Load() {
		t.Fatalf("restoreClashStateForEpoch ran while m.switching was still true")
	}
	rawEv, _ := os.ReadFile(eventsFile)
	actualPutCount1 := strings.Count(string(rawEv), "RESTORE_PROXY:")
	if actualPutCount1 == 0 || res1.RestoredGroups != actualPutCount1 || mgr.GetLastResult().RestoredGroups != actualPutCount1 {
		t.Fatalf("expected RestoredGroups to equal actual core PUT /proxies count (%d), got res=%d last=%d",
			actualPutCount1, res1.RestoredGroups, mgr.GetLastResult().RestoredGroups)
	}
	if !strings.Contains(string(rawEv), "RESTORE_PROXY:GroupOk=[ProviderA] JP-01") ||
		strings.Contains(string(rawEv), "RESTORE_PROXY:GroupReject=") {
		t.Fatalf("expected GroupOk restored and rejected GroupReject excluded from events:\n%s", string(rawEv))
	}

	// 2. Synchronization barrier: pause Epoch N at restorePreHook while concurrent SwitchEngine (Epoch N+1) supersedes it!
	atBarrier := make(chan uint64, 1)
	releaseBarrier := make(chan struct{})
	var hookedFirst atomic.Bool
	mgr.setEpochTestHooks(func(epoch uint64) {
		if hookedFirst.CompareAndSwap(false, true) {
			atBarrier <- epoch
			<-releaseBarrier
		}
	}, nil, nil)

	type switchOut struct {
		res *SwitchResult
		err error
	}
	out1Ch := make(chan switchOut, 1)
	irA := mgr.GetIR()
	irA.Proxies[0].Server = "198.51.100.34"
	if err := mgr.UpdateIRWithErr(irA); err != nil {
		t.Fatal(err)
	}
	go func() {
		r, e := mgr.SwitchEngine(schema.EngineMihomo)
		out1Ch <- switchOut{r, e}
	}()

	var firstEpoch uint64
	select {
	case firstEpoch = <-atBarrier:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for first SwitchEngine to reach restorePreHook")
	}

	// Launch superseding SwitchEngine (proving switchMu and mu were both released before restore!).
	irB := mgr.GetIR()
	irB.Proxies[0].Server = "198.51.100.35"
	if err := mgr.UpdateIRWithErr(irB); err != nil {
		t.Fatal(err)
	}
	res2, err2 := mgr.SwitchEngine(schema.EngineMihomo)
	if err2 != nil || !res2.Success {
		close(releaseBarrier)
		t.Fatalf("superseding SwitchEngine failed: err=%v res=%+v", err2, res2)
	}
	if mgr.switchSeq.Load() <= firstEpoch {
		close(releaseBarrier)
		t.Fatalf("expected switchSeq > %d, got %d", firstEpoch, mgr.switchSeq.Load())
	}
	close(releaseBarrier)

	out1 := <-out1Ch
	if out1.err != nil || !out1.res.Success {
		t.Fatalf("superseded first SwitchEngine returned unexpected error: err=%v res=%+v", out1.err, out1.res)
	}
	if out1.res.RestoredGroups != 0 {
		t.Fatalf("expected superseded epoch to abort stale selection restore and report 0, got %d", out1.res.RestoredGroups)
	}
	if res2.RestoredGroups != actualPutCount1 || mgr.GetLastResult().RestoredGroups != actualPutCount1 {
		t.Fatalf("expected latest epoch RestoredGroups=%d preserved in lastResult, got res2=%d last=%d",
			actualPutCount1, res2.RestoredGroups, mgr.GetLastResult().RestoredGroups)
	}
}

func runMBBSwitchForPlatformTest(mgr *Manager, target schema.EngineType) (*SwitchResult, error) {
	if runtime.GOOS == "linux" {
		return mgr.SwitchEngine(target)
	}
	mgr.switchMu.Lock()
	releasedOuter := false
	releaseOuter := func() {
		if !releasedOuter {
			releasedOuter = true
			mgr.switchMu.Unlock()
		}
	}
	defer releaseOuter()
	mgr.mu.Lock()
	epoch := mgr.switchSeq.Add(1)
	mgr.switching.Store(true)
	mgr.mu.Unlock()
	mgr.restoreMu.Lock()
	mgr.restoreMu.Unlock()
	mgr.mu.Lock()
	releasedMu := false
	res := &SwitchResult{FromEngine: mgr.activeEngine, ToEngine: target, Timestamp: time.Now()}
	releaseState := func() {
		if !releasedMu {
			mgr.switching.Store(false)
			releasedMu = true
			mgr.mu.Unlock()
		}
		releaseOuter()
	}
	defer releaseState()
	var notify func()
	layout := mgr.storageLayout()
	_ = os.MkdirAll(layout.EtcDir, 0700)
	_ = os.MkdirAll(layout.DataDir, 0700)
	snap := mgr.snapshotClashStateLocked()
	return mgr.switchEngineMBBLocked(target, mgr.activeEngine, epoch, time.Now(), layout, layout.EtcDir, snap, 0, res, &notify, releaseState)
}

func TestMBBThreeConsecutiveSameCoreSwitchesAndEarlyOldTunVanish(t *testing.T) {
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
	t.Setenv("CUBEX_MBB_DRAIN_SEC", "20")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.61", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()

	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatalf("ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
	}

	// Boot slot-a sing-box, then perform 3 consecutive parallel same-core sing-box switches (a -> b -> a -> b).
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatalf("initial sing-box boot failed: err=%v res=%+v", err, res)
	}
	for step := 1; step <= 3; step++ {
		nextIR := mgr.GetIR()
		nextIR.Proxies[0].Server = fmt.Sprintf("198.51.100.%d", 61+step)
		if err := mgr.UpdateIRWithErr(nextIR); err != nil {
			t.Fatal(err)
		}
		res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		if err != nil || !res.Success || !res.MBBUsed || res.MBBDraining {
			t.Fatalf("consecutive same-core sing-box switch #%d failed: err=%v res=%+v", step, err, res)
		}
	}
	v4, _ := rt.Snapshot()
	mgr.mbbMu.Lock()
	activeTun := mgr.activeTunIface
	mgr.mbbMu.Unlock()
	if v4["198.18.0.0/15"] != activeTun || v4["198.19.0.0/16"] != activeTun {
		t.Fatalf("expected FIB routes on %s after 3 same-core switches, got v4=%v", activeTun, v4)
	}

	// Cross-core switch to Mihomo (draining sing-box holds 198.19.0.0/16), then simulate old TUN disappearing early!
	resCross, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if err != nil || !resCross.Success || !mgr.HasDrainingSlot() {
		t.Fatalf("cross-core switch to Mihomo failed: err=%v res=%+v draining=%v", err, resCross, mgr.HasDrainingSlot())
	}
	mgr.mbbMu.Lock()
	drGen := mgr.draining.gen
	drTun := mgr.draining.tunIface
	drSlot := mgr.draining.slot
	mhActiveTun := mgr.activeTunIface
	mgr.mbbMu.Unlock()

	// Negative check first: if route STILL exists on drTun and route del fails with EPERM, reaper MUST fail closed!
	rt.SetFailInjector(func(cmd string) error {
		if strings.HasPrefix(cmd, "route del 198.19.0.0/16 dev "+drTun) {
			return fmt.Errorf("operation not permitted")
		}
		return nil
	})
	if err := mgr.reapDrainingSlot(drSlot); err == nil || !mgr.HasDrainingSlot() {
		t.Fatalf("expected reapDrainingSlot to fail closed when old /16 route is still attached to %s", drTun)
	}
	rt.SetFailInjector(nil)

	// Now simulate kernel removing drTun and its 198.19.0.0/16 route early (route del returns No such process).
	rt.SimulateLinkGone(drTun)
	mgr.finishDrainingSlot(drGen)
	waitDrainingOpComplete(mgr)
	if mgr.HasDrainingSlot() {
		t.Fatalf("expected draining slot retired cleanly when old TUN %s and its /16 route had already disappeared", drTun)
	}
	v4After, _ := rt.Snapshot()
	if v4After["198.18.0.0/15"] != mhActiveTun {
		t.Fatalf("expected supernet 198.18.0.0/15 on %s after draining slot retired, got %v", mhActiveTun, v4After)
	}
}

func TestMBBPartialRouteInstallFailureRollsBackIPv4AndIPv6AndPreservesOldCoreTraffic(t *testing.T) {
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
	t.Setenv("CUBEX_MBB_DRAIN_SEC", "20")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.IPv6 = true
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.71", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()

	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatalf("ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatalf("initial sing-box boot failed: err=%v res=%+v", err, res)
	}
	pidA := mgr.GetCurrentProcPID()
	mgr.mbbMu.Lock()
	tunA := mgr.activeTunIface
	mgr.mbbMu.Unlock()

	assertOldCoreTrafficAndRoutes := func(caseName string) {
		t.Helper()
		if mgr.GetCurrentProcPID() != pidA {
			t.Fatalf("%s: expected old core PID %d preserved, got %d", caseName, pidA, mgr.GetCurrentProcPID())
		}
		v4, v6 := rt.Snapshot()
		if v4["198.18.0.0/15"] != tunA || v4["198.19.0.0/16"] != tunA || v6["fc00::/18"] != tunA {
			t.Fatalf("%s: expected all IPv4/IPv6 Fake-IP routes rolled back to %s, got v4=%v v6=%v", caseName, tunA, v4, v6)
		}
		// Verify live MixedPort TCP, DNS UDP, and Clash API traffic still flow through FrontDispatcher -> old core!
		conn, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort), 800*time.Millisecond)
		if dErr != nil {
			t.Fatalf("%s: MixedPort traffic failed after route rollback: %v", caseName, dErr)
		}
		_ = conn.Close()
		if !probeInternalDNS(fmt.Sprintf("127.0.0.1:%d", dnsPort), 500*time.Millisecond) {
			t.Fatalf("%s: DNS UDP probe through FrontDispatcher failed after route rollback", caseName)
		}
		resp, hErr := http.Get(fmt.Sprintf("http://127.0.0.1:%d/version", clashPort))
		if hErr != nil {
			t.Fatalf("%s: Clash API probe through FrontDispatcher failed after route rollback: %v", caseName, hErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: unexpected Clash API status %d", caseName, resp.StatusCode)
		}
	}

	// Case 1: Step-2 IPv4 /16 route install fails AFTER Step-1 198.18.0.0/15 already pointed to cubex-tun-b.
	rt.SetFailInjector(func(cmd string) error {
		if cmd == "route replace 198.19.0.0/16 dev cubex-tun-b" {
			return fmt.Errorf("synthetic step-2 IPv4 /16 route install failure")
		}
		return nil
	})
	irStep2 := mgr.GetIR()
	irStep2.Proxies[0].Server = "198.51.100.72"
	if err := mgr.UpdateIRWithErr(irStep2); err != nil {
		t.Fatal(err)
	}
	if _, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err == nil {
		t.Fatalf("expected step-2 IPv4 /16 route install failure to abort switch")
	}
	rt.SetFailInjector(nil)
	assertOldCoreTrafficAndRoutes("step2_ipv4_subnet_fail")

	// Case 2: Step-3 IPv6 fc00::/18 route install fails AFTER BOTH IPv4 routes (198.18.0.0/15 & 198.19.0.0/16) pointed to cubex-tun-b.
	rt.SetFailInjector(func(cmd string) error {
		if cmd == "-6 route replace fc00::/18 dev cubex-tun-b" {
			return fmt.Errorf("synthetic step-3 IPv6 route install failure")
		}
		return nil
	})
	irStep3 := mgr.GetIR()
	irStep3.Proxies[0].Server = "198.51.100.73"
	if err := mgr.UpdateIRWithErr(irStep3); err != nil {
		t.Fatal(err)
	}
	if _, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err == nil {
		t.Fatalf("expected step-3 IPv6 route install failure to abort switch")
	}
	rt.SetFailInjector(nil)
	assertOldCoreTrafficAndRoutes("step3_ipv6_fail")
}

func TestClassicSwitchPreservesNewCoreConnectionsOpenedDuringRestore(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	var conntrackDeletes atomic.Int32
	setEngineLinuxHooksForTest(t,
		func(args ...string) error { return nil },
		func(ctx context.Context, args ...string) error {
			for _, a := range args {
				if a == "-D" {
					conntrackDeletes.Add(1)
					break
				}
			}
			return nil
		},
	)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	eventsFile := filepath.Join(workDir, "classic-conn-events.log")
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	// v1.19.28 (< 1.19.35) forces the classic process-replacement fallback branch.
	t.Setenv("CUBEX_FAKE_VERSION", "v1.19.28")
	t.Setenv("CUBEX_FAKE_EVENTS_FILE", eventsFile)
	t.Setenv("CUBEX_DISABLE_MBB", "1")
	t.Setenv("CUBEX_DISABLE_TUN", "1")

	_, clashPort := reserveFreeTCPAddr(t)
	_, mixedPort := reserveFreeTCPAddr(t)
	_, dnsPort := reserveFreeTCPAddr(t)
	clashBase := config.ResolveClashAPIBase(clashPort)

	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	ir.Network.ClashAPIPort = clashPort
	ir.Network.MixedPort = mixedPort
	ir.Network.DNSPort = dnsPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] US-01", Type: "ss", Server: "198.51.100.81", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.82", Port: 8388, Cipher: "aes-128-gcm", Password: "pw2"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "ManualGroup", Type: "select", Proxies: []string{"[ProviderA] US-01", "[ProviderA] JP-01"}, Now: "[ProviderA] JP-01"},
	}
	ir.Rules = []schema.Rule{{Type: "match", Value: "", Target: "ManualGroup"}}

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()

	if res, err := mgr.SwitchEngine(schema.EngineMihomo); err != nil || !res.Success {
		t.Fatalf("initial classic boot failed: err=%v res=%+v", err, res)
	}
	pid1 := mgr.GetCurrentProcPID()
	time.Sleep(220 * time.Millisecond)

	// Open a connection on old core PID1 so we verify pre-stop flush hits PID1 only.
	respOld, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"old-core-conn"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respOld.Body.Close()

	atRestore := make(chan struct{}, 1)
	releaseRestore := make(chan struct{})
	var pauseOnce atomic.Bool
	mgr.setEpochTestHooks(func(epoch uint64) {
		if pauseOnce.CompareAndSwap(false, true) {
			atRestore <- struct{}{}
			<-releaseRestore
		}
	}, nil, nil)

	nextIR := mgr.GetIR()
	nextIR.Proxies[0].Server = "198.51.100.83"
	if err := mgr.UpdateIRWithErr(nextIR); err != nil {
		t.Fatal(err)
	}

	doneCh := make(chan error, 1)
	go func() {
		_, sErr := mgr.SwitchEngine(schema.EngineMihomo)
		doneCh <- sErr
	}()

	select {
	case <-atRestore:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for classic switch to reach restorePreHook")
	}

	pid2 := mgr.GetCurrentProcPID()
	if pid2 == 0 || pid2 == pid1 {
		close(releaseRestore)
		t.Fatalf("expected new core process PID != %d during classic switch, got %d", pid1, pid2)
	}
	// Reset conntrack counter once new core PID2 is live and register a brand-new client connection on PID2!
	conntrackDeletes.Store(0)
	respNew, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"live-new-core-conn"}`))
	if err != nil {
		close(releaseRestore)
		t.Fatalf("failed to open connection on newly published core PID %d: %v", pid2, err)
	}
	_ = respNew.Body.Close()

	close(releaseRestore)
	if sErr := <-doneCh; sErr != nil {
		t.Fatalf("classic SwitchEngine failed: %v", sErr)
	}

	// Wait past the 150ms post-switch PrewarmEngine window.
	time.Sleep(260 * time.Millisecond)

	getResp, err := http.Get(clashBase + "/connections")
	if err != nil {
		t.Fatal(err)
	}
	var connState struct {
		Connections []struct {
			ID string `json:"id"`
		} `json:"connections"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&connState)
	_ = getResp.Body.Close()

	if len(connState.Connections) != 1 || connState.Connections[0].ID != "live-new-core-conn" {
		t.Fatalf("connection opened on new core during selection restoration was wiped! got=%+v", connState.Connections)
	}
	if conntrackDeletes.Load() != 0 {
		t.Fatalf("expected 0 post-publish conntrack -D calls on live new core, got %d", conntrackDeletes.Load())
	}
	evRaw, _ := os.ReadFile(eventsFile)
	if strings.Contains(string(evRaw), fmt.Sprintf("DELETE_CONNS:mihomo:pid=%d", pid2)) {
		t.Fatalf("DELETE /connections hit newly published core PID %d:\n%s", pid2, string(evRaw))
	}
}

func TestStaleEpochMidCheckAndInFlightPutNeverMutateSupersededSameCore(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	eventsFile := filepath.Join(workDir, "epoch-race-events.log")
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_VERSION", "v1.19.35")
	t.Setenv("CUBEX_FAKE_EVENTS_FILE", eventsFile)
	t.Setenv("CUBEX_DISABLE_MBB", "1")
	t.Setenv("CUBEX_DISABLE_TUN", "1")
	t.Setenv("CUBEX_FAKE_PUT_PROXY_DELAY_MS", "60")

	_, clashPort := reserveFreeTCPAddr(t)
	_, mixedPort := reserveFreeTCPAddr(t)
	_, dnsPort := reserveFreeTCPAddr(t)
	clashBase := config.ResolveClashAPIBase(clashPort)

	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	ir.Network.ClashAPIPort = clashPort
	ir.Network.MixedPort = mixedPort
	ir.Network.DNSPort = dnsPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] JP-01", Type: "ss", Server: "198.51.100.91", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.92", Port: 8388, Cipher: "aes-128-gcm", Password: "pw2"},
	}
	ir.Groups = []schema.StrategyGroup{
		{Name: "GroupOk", Type: "select", Proxies: []string{"[ProviderA] JP-01", "[ProviderA] SG-01"}, Now: "[ProviderA] JP-01"},
	}
	ir.Rules = []schema.Rule{{Type: "match", Value: "", Target: "GroupOk"}}

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()

	if res, err := mgr.SwitchEngine(schema.EngineMihomo); err != nil || !res.Success {
		t.Fatalf("initial boot failed: err=%v res=%+v", err, res)
	}

	setLiveGroupSelection := func(node string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, clashBase+"/proxies/GroupOk",
			bytes.NewBufferString(fmt.Sprintf(`{"name":%q}`, node)))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := mgr.httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}

	readLiveGroupSelection := func() string {
		t.Helper()
		resp, err := mgr.httpClient.Get(clashBase + "/proxies")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var payload struct {
			Proxies map[string]struct {
				Now string `json:"now"`
			} `json:"proxies"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		return payload.Proxies["GroupOk"].Now
	}

	// Scenario A: Same-engine reload occurs MID-CHECK inside isSwitchEpochActive (before m.mu.RLock).
	setLiveGroupSelection("[ProviderA] JP-01")
	midCheckHit := make(chan uint64, 1)
	releaseMidCheck := make(chan struct{})
	var trapEpoch atomic.Uint64
	var trappedOnce atomic.Bool
	mgr.setEpochTestHooks(
		func(epoch uint64) {
			trapEpoch.Store(epoch)
		},
		func(epoch uint64) {
			want := trapEpoch.Load()
			if want != 0 && epoch == want && trappedOnce.CompareAndSwap(false, true) {
				midCheckHit <- epoch
				<-releaseMidCheck
			}
		},
		nil,
	)

	type switchRes struct {
		res *SwitchResult
		err error
	}
	chA := make(chan switchRes, 1)
	irA1 := mgr.GetIR()
	irA1.Proxies[0].Server = "198.51.100.93"
	if err := mgr.UpdateIRWithErr(irA1); err != nil {
		t.Fatal(err)
	}
	go func() {
		r, e := mgr.SwitchEngine(schema.EngineMihomo)
		chA <- switchRes{r, e}
	}()

	select {
	case <-midCheckHit:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for mid-check hook")
	}
	mgr.setEpochTestHooks(nil, nil, nil)

	// While Epoch N is paused mid-check, user selects SG-01 and runs same-core SwitchEngine Epoch N+1 to completion!
	setLiveGroupSelection("[ProviderA] SG-01")
	irA2 := mgr.GetIR()
	irA2.Proxies[0].Server = "198.51.100.94"
	if err := mgr.UpdateIRWithErr(irA2); err != nil {
		close(releaseMidCheck)
		t.Fatal(err)
	}
	resA2, errA2 := mgr.SwitchEngine(schema.EngineMihomo)
	if errA2 != nil || !resA2.Success {
		close(releaseMidCheck)
		t.Fatalf("superseding same-core SwitchEngine failed: err=%v res=%+v", errA2, resA2)
	}
	close(releaseMidCheck)
	outA1 := <-chA
	if outA1.err != nil || outA1.res.RestoredGroups != 0 {
		t.Fatalf("expected mid-check superseded epoch to abort with RestoredGroups=0, got err=%v res=%+v", outA1.err, outA1.res)
	}
	if got := readLiveGroupSelection(); got != "[ProviderA] SG-01" {
		t.Fatalf("mid-check stale epoch overwrote live selection: got %q, want %q", got, "[ProviderA] SG-01")
	}

	// Scenario B: Same-engine reload starts while Epoch N's PUT /proxies/GroupOk is IN-FLIGHT under restoreMu.RLock!
	setLiveGroupSelection("[ProviderA] JP-01")
	_ = os.WriteFile(eventsFile, nil, 0644)
	putStarted := make(chan uint64, 1)
	var hookedPut atomic.Bool
	mgr.setEpochTestHooks(nil, nil, func(epoch uint64, group, node string) {
		if group == "GroupOk" && hookedPut.CompareAndSwap(false, true) {
			putStarted <- epoch
		}
	})

	chB1 := make(chan switchRes, 1)
	irB1 := mgr.GetIR()
	irB1.Proxies[0].Server = "198.51.100.95"
	if err := mgr.UpdateIRWithErr(irB1); err != nil {
		t.Fatal(err)
	}
	go func() {
		r, e := mgr.SwitchEngine(schema.EngineMihomo)
		chB1 <- switchRes{r, e}
	}()

	select {
	case <-putStarted:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for in-flight restore PUT")
	}
	mgr.setEpochTestHooks(nil, nil, nil)

	// Give the HTTP PUT 10ms so it is genuinely mid-flight inside the 60ms server handler delay,
	// then trigger Epoch N+1 where JP-01 is replaced by US-01 and GroupOk defaults to SG-01!
	time.Sleep(10 * time.Millisecond)
	irB2 := mgr.GetIR()
	irB2.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.92", Port: 8388, Cipher: "aes-128-gcm", Password: "pw2"},
		{Name: "[ProviderA] US-01", Type: "ss", Server: "198.51.100.96", Port: 8388, Cipher: "aes-128-gcm", Password: "pw3"},
	}
	irB2.Groups = []schema.StrategyGroup{
		{Name: "GroupOk", Type: "select", Proxies: []string{"[ProviderA] SG-01", "[ProviderA] US-01"}, Now: "[ProviderA] SG-01"},
	}
	if err := mgr.UpdateIRWithErr(irB2); err != nil {
		t.Fatal(err)
	}
	resB2, errB2 := mgr.SwitchEngine(schema.EngineMihomo)
	if errB2 != nil || !resB2.Success {
		t.Fatalf("superseding SwitchEngine during in-flight PUT failed: err=%v res=%+v", errB2, resB2)
	}
	outB1 := <-chB1
	if outB1.err != nil || outB1.res.RestoredGroups != 0 {
		t.Fatalf("expected in-flight superseded epoch to report RestoredGroups=0, got err=%v res=%+v", outB1.err, outB1.res)
	}
	if got := readLiveGroupSelection(); got != "[ProviderA] SG-01" {
		t.Fatalf("stale in-flight PUT mutated superseded core selection: got %q, want %q", got, "[ProviderA] SG-01")
	}
	evRaw, _ := os.ReadFile(eventsFile)
	evLines := strings.Split(strings.TrimSpace(string(evRaw)), "\n")
	// Epoch B1's RESTORE_PROXY:GroupOk=[ProviderA] JP-01 MUST appear strictly BEFORE Epoch B2's PUT_CONFIGS:mihomo!
	lastPutConfigsIdx := -1
	staleRestoreIdx := -1
	for i, ln := range evLines {
		if ln == "PUT_CONFIGS:mihomo" {
			lastPutConfigsIdx = i
		}
		if ln == "RESTORE_PROXY:GroupOk=[ProviderA] JP-01" {
			staleRestoreIdx = i
		}
	}
	if lastPutConfigsIdx < 0 || staleRestoreIdx > lastPutConfigsIdx {
		t.Fatalf("stale in-flight PUT landed AFTER superseding PUT_CONFIGS! events:\n%s", string(evRaw))
	}
}

func TestMBBSharedPoolSameCoreAndCustomOverlapPreserveLiveForwardingBeforeCutover(t *testing.T) {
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
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "25")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	clashBase := config.ResolveClashAPIBase(clashPort)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.131", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()

	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatalf("ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatalf("initial sing-box boot failed: err=%v res=%+v", err, res)
	}
	pidA := mgr.GetCurrentProcPID()
	mgr.mbbMu.Lock()
	tunA := mgr.activeTunIface
	mgr.mbbMu.Unlock()

	// 1. Same-core sing-box -> sing-box (shared 198.19.0.0/16): open active flow, verify packets keep
	// forwarding exclusively to tunA while active, then close flow and verify clean cutover to tunB!
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "1500")
	respOpen, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"shared-sb-flow"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respOpen.Body.Close()

	var flowStillOpen atomic.Bool
	flowStillOpen.Store(true)
	var stolenDuringActive atomic.Int32
	stopForwardProbe := make(chan struct{})
	forwardProbeDone := make(chan struct{})
	go func() {
		defer close(forwardProbeDone)
		for {
			select {
			case <-stopForwardProbe:
				return
			default:
			}
			dev := rt.LookupForwardDev("198.19.0.42")
			if flowStillOpen.Load() && dev != tunA {
				stolenDuringActive.Add(1)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	type mbbOut struct {
		res *SwitchResult
		err error
	}
	swCh := make(chan mbbOut, 1)
	nextIR := mgr.GetIR()
	nextIR.Proxies[0].Server = "198.51.100.132"
	if err := mgr.UpdateIRWithErr(nextIR); err != nil {
		t.Fatal(err)
	}
	go func() {
		r, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		swCh <- mbbOut{r, e}
	}()

	// Keep flow active for 160ms while candidate warms up; switch MUST defer FIB replacement until flow closes.
	time.Sleep(160 * time.Millisecond)
	select {
	case unexpected := <-swCh:
		close(stopForwardProbe)
		<-forwardProbeDone
		t.Fatalf("shared-pool switch cut over prematurely while old slot still had active flow: %+v err=%v", unexpected.res, unexpected.err)
	default:
	}
	if gotDev := rt.LookupForwardDev("198.19.0.42"); gotDev != tunA {
		close(stopForwardProbe)
		<-forwardProbeDone
		t.Fatalf("expected active shared-pool packets still routed to %s, got %s", tunA, gotDev)
	}

	// Mark flow finished on outgoing slot-a so drain check sees slotConnIdle.
	flowStillOpen.Store(false)
	delReq, _ := http.NewRequest(http.MethodDelete, clashBase+"/connections", nil)
	if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
		_ = delResp.Body.Close()
	}

	var out1 mbbOut
	select {
	case out1 = <-swCh:
	case <-time.After(4 * time.Second):
		close(stopForwardProbe)
		<-forwardProbeDone
		t.Fatalf("timed out waiting for shared-pool switch to complete after flow drained")
	}
	close(stopForwardProbe)
	<-forwardProbeDone

	if out1.err != nil || !out1.res.Success || out1.res.MBBDraining {
		t.Fatalf("expected shared-pool switch to succeed after drain with MBBDraining=false: err=%v res=%+v", out1.err, out1.res)
	}
	if stolenDuringActive.Load() != 0 {
		t.Fatalf("shared-pool FIB route stole %d active packets before old flow finished", stolenDuringActive.Load())
	}
	pidB := mgr.GetCurrentProcPID()
	mgr.mbbMu.Lock()
	tunB := mgr.activeTunIface
	mgr.mbbMu.Unlock()
	if pidB == pidA || tunB == tunA || rt.LookupForwardDev("198.19.0.42") != tunB {
		t.Fatalf("expected post-drain traffic on new slot (%s, pid=%d), got dev=%s pid=%d",
			tunB, pidB, rt.LookupForwardDev("198.19.0.42"), pidB)
	}

	// 2. Non-draining active flow beyond budget MUST defer replacement and preserve old core + FIB route!
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "90")
	respBusy, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"pinned-flow"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respBusy.Body.Close()
	busyIR := mgr.GetIR()
	busyIR.Proxies[0].Server = "198.51.100.133"
	if err := mgr.UpdateIRWithErr(busyIR); err != nil {
		t.Fatal(err)
	}
	if _, busyErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); busyErr == nil {
		t.Fatalf("expected shared-pool switch to defer when active flow remained open past drain window")
	}
	if mgr.GetCurrentProcPID() != pidB || rt.LookupForwardDev("198.19.0.42") != tunB {
		t.Fatalf("expected active core PID %d and route %s preserved after deferred switch", pidB, tunB)
	}
	delReq2, _ := http.NewRequest(http.MethodDelete, clashBase+"/connections", nil)
	if delResp2, dErr := mgr.httpClient.Do(delReq2); dErr == nil && delResp2 != nil {
		_ = delResp2.Body.Close()
	}

	// 3. Cross-engine switch (sing-box -> Mihomo) with custom overlapping FakeIPRange "198.19.0.0/17":
	// must NOT guess 198.18.0.0/16 vs 198.19.0.0/16; must route 198.19.0.25 to Mihomo's new TUN after cutover!
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "1000")
	overlapIR := mgr.GetIR()
	overlapIR.DNS.FakeIPRange = "198.19.0.0/17"
	overlapIR.Proxies[0].Server = "198.51.100.134"
	if err := mgr.UpdateIRWithErr(overlapIR); err != nil {
		t.Fatal(err)
	}
	if resCustomSB, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !resCustomSB.Success {
		t.Fatalf("sing-box reload into custom 198.19.0.0/17 failed: err=%v res=%+v", err, resCustomSB)
	}
	resCrossOverlap, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if err != nil || !resCrossOverlap.Success || resCrossOverlap.MBBDraining {
		t.Fatalf("cross-engine switch with shared custom 198.19.0.0/17 failed: err=%v res=%+v", err, resCrossOverlap)
	}
	mgr.mbbMu.Lock()
	mhTun := mgr.activeTunIface
	mgr.mbbMu.Unlock()
	if gotDev := rt.LookupForwardDev("198.19.0.25"); gotDev != mhTun {
		v4, _ := rt.Snapshot()
		t.Fatalf("new Mihomo custom Fake-IP 198.19.0.25 routed to %q instead of active %q (FIB=%v)", gotDev, mhTun, v4)
	}
}

func TestMBBFakeIPRouteScopeAndUnmanagedGatewayProtection(t *testing.T) {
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

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Network.IPv6 = true
	// Start with Fake-IP disabled while DNS.FakeIPRange retains a leftover custom RFC 5737 TEST-NET-3 CIDR.
	ir.DNS.EnableFakeIP = false
	ir.DNS.FakeIPRange = "203.0.113.0/24"
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.181", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatalf("ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
	}

	// 1. Disabled Fake-IP with leftover custom FakeIPRange must install ZERO Fake-IP IPv4/IPv6 routes.
	resNoFake, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
	if err != nil || !resNoFake.Success || resNoFake.NewFakeIPCIDR != "" {
		t.Fatalf("boot with EnableFakeIP=false failed: err=%v res=%+v", err, resNoFake)
	}
	v4, v6 := rt.Snapshot()
	if len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("expected 0 Fake-IP routes when EnableFakeIP=false (even with leftover FakeIPRange), got v4=%v v6=%v", v4, v6)
	}

	// 2. Enable Fake-IP with an unmasked prefix "198.18.0.77/17" -> must normalize to masked "198.18.0.0/17",
	// and subsequently disabling Fake-IP must detach all CubeX-owned Fake-IP routes cleanly.
	enIR := mgr.GetIR()
	enIR.DNS.EnableFakeIP = true
	enIR.DNS.FakeIPRange = "198.18.0.77/17"
	if err := mgr.UpdateIRWithErr(enIR); err != nil {
		t.Fatal(err)
	}
	resMasked, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
	if err != nil || !resMasked.Success || resMasked.NewFakeIPCIDR != "198.18.0.0/17" {
		t.Fatalf("expected normalized masked Fake-IP CIDR 198.18.0.0/17, got err=%v res=%+v", err, resMasked)
	}
	mgr.mbbMu.Lock()
	tunMasked := mgr.activeTunIface
	mgr.mbbMu.Unlock()
	v4, v6 = rt.Snapshot()
	if v4["198.18.0.0/17"] != tunMasked || v4["198.18.0.0/15"] != tunMasked || v6["fc00::/18"] != tunMasked {
		t.Fatalf("expected normalized Fake-IP routes on %s, got v4=%v v6=%v", tunMasked, v4, v6)
	}

	// 3. Out-of-scope / dangerous FakeIPRange values (default route, broad supernet, RFC1918 LAN/management, TUN subnet) MUST be rejected
	// before touching host FIB or stopping the active core!
	pidStable := mgr.GetCurrentProcPID()
	lanMgmtCIDR := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 16).String()
	tunOverlapCIDR := mgr.GetIR().Network.TunIPv4
	for _, badCIDR := range []string{"0.0.0.0/0", "192.0.2.0/14", "192.0.2.0/30", lanMgmtCIDR, tunOverlapCIDR} {
		badIR := mgr.GetIR()
		badIR.DNS.EnableFakeIP = true
		badIR.DNS.FakeIPRange = badCIDR
		if err := mgr.UpdateIRWithErr(badIR); err != nil {
			t.Fatal(err)
		}
		if _, badErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); badErr == nil {
			t.Fatalf("expected dangerous FakeIPRange %q to be rejected before host route installation", badCIDR)
		}
		if mgr.GetCurrentProcPID() != pidStable {
			t.Fatalf("dangerous FakeIPRange %q disturbed active core PID (want %d, got %d)", badCIDR, pidStable, mgr.GetCurrentProcPID())
		}
		v4Chk, _ := rt.Snapshot()
		if _, leaked := v4Chk[badCIDR]; leaked {
			t.Fatalf("dangerous FakeIPRange %q leaked into host FIB: %v", badCIDR, v4Chk)
		}
	}

	// 4. Pre-existing unmanaged gateway route ("via 192.0.2.1 dev eth0 proto static metric 100") MUST NOT be overwritten
	// and MUST NOT lose its gateway/metric attributes on refusal or rollback!
	const gwRouteLine = "203.0.113.0/24 via 192.0.2.1 dev eth0 proto static metric 100"
	rt.SeedRawHostRoute(false, "203.0.113.0/24", gwRouteLine)
	conflictIR := mgr.GetIR()
	conflictIR.DNS.EnableFakeIP = true
	conflictIR.DNS.FakeIPRange = "203.0.113.0/24"
	if err := mgr.UpdateIRWithErr(conflictIR); err != nil {
		t.Fatal(err)
	}
	if _, cErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); cErr == nil {
		t.Fatalf("expected unmanaged gateway route on 203.0.113.0/24 to block overwrite")
	}
	if gotRaw := rt.RawHostRoute(false, "203.0.113.0/24"); gotRaw != gwRouteLine {
		t.Fatalf("unmanaged gateway route attributes were altered!\ngot:  %q\nwant: %q", gotRaw, gwRouteLine)
	}
	if mgr.GetCurrentProcPID() != pidStable {
		t.Fatalf("expected running core PID %d preserved after unmanaged route conflict, got %d", pidStable, mgr.GetCurrentProcPID())
	}

	// 5. Turning Fake-IP back off (with leftover FakeIPRange "203.0.113.0/24") detaches CubeX TUN routes
	// while leaving the unmanaged 203.0.113.0/24 gateway route completely untouched!
	offAgain := mgr.GetIR()
	offAgain.DNS.EnableFakeIP = false
	offAgain.DNS.FakeIPRange = "203.0.113.0/24"
	if err := mgr.UpdateIRWithErr(offAgain); err != nil {
		t.Fatal(err)
	}
	if resOff, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !resOff.Success {
		t.Fatalf("switch back to EnableFakeIP=false failed: err=%v res=%+v", err, resOff)
	}
	if gotRaw := rt.RawHostRoute(false, "203.0.113.0/24"); gotRaw != gwRouteLine {
		t.Fatalf("unmanaged gateway route disturbed when disabling Fake-IP: got %q, want %q", gotRaw, gwRouteLine)
	}
	v4End, v6End := rt.Snapshot()
	if _, ok := v4End["198.18.0.0/15"]; ok {
		t.Fatalf("expected 198.18.0.0/15 detached when Fake-IP disabled, got v4=%v", v4End)
	}
	if _, ok := v4End["198.18.0.0/17"]; ok {
		t.Fatalf("expected 198.18.0.0/17 detached when Fake-IP disabled, got v4=%v", v4End)
	}
	if len(v6End) != 0 {
		t.Fatalf("expected fc00::/18 detached when Fake-IP disabled, got v6=%v", v6End)
	}
}

func TestMBBSharedPoolDrainConcurrentUpdateIRPreservesAndAppliesLatestVersion(t *testing.T) {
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
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "25")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	clashBase := config.ResolveClashAPIBase(clashPort)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.140", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatalf("initial boot v0 failed: err=%v res=%+v", err, res)
	}
	layout := mgr.storageLayout()

	// Timing A: UpdateIR(v1) starts switch -> concurrent UpdateIR(v2) arrives during drain wait -> flow drains.
	// Commit MUST recompile and run v2 (198.51.100.142), keeping disk IR, slot config, canonical config, and LKG all at v2!
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2500")
	respFlow, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"ir-race-drain"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respFlow.Body.Close()

	irV1 := mgr.GetIR()
	irV1.Proxies[0].Server = "198.51.100.141"
	if err := mgr.UpdateIRWithErr(irV1); err != nil {
		t.Fatal(err)
	}
	type swRes struct {
		res *SwitchResult
		err error
	}
	doneA := make(chan swRes, 1)
	go func() {
		r, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		doneA <- swRes{r, e}
	}()

	time.Sleep(110 * time.Millisecond)
	irV2 := irV1.Clone()
	irV2.Proxies[0].Server = "198.51.100.142"
	if err := mgr.UpdateIRWithErr(irV2); err != nil {
		t.Fatalf("concurrent UpdateIRWithErr(v2) failed: %v", err)
	}

	// Now drain outgoing active flow so candidate cutover proceeds.
	delReq, _ := http.NewRequest(http.MethodDelete, clashBase+"/connections", nil)
	if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
		_ = delResp.Body.Close()
	}
	outA := <-doneA
	if outA.err != nil || !outA.res.Success {
		t.Fatalf("expected drain after concurrent UpdateIR(v2) to recompile and succeed: err=%v res=%+v", outA.err, outA.res)
	}
	mgr.mbbMu.Lock()
	slotAfterA := mgr.activeSlot
	mgr.mbbMu.Unlock()
	for _, checkPath := range []string{
		filepath.Join(layout.DataDir, "config.ir.json"),
		filepath.Join(layout.DataDir, "config.last-known-good.json"),
		filepath.Join(layout.EtcDir, "config.json"),
		filepath.Join(layout.EtcDir, fmt.Sprintf("config.slot-%s.json", slotAfterA)),
	} {
		raw, rErr := os.ReadFile(checkPath)
		if rErr != nil {
			t.Fatalf("read %s failed: %v", checkPath, rErr)
		}
		text := string(raw)
		if !strings.Contains(text, "198.51.100.142") || strings.Contains(text, "198.51.100.141") {
			t.Fatalf("expected %s to match latest v2 (198.51.100.142) without stale v1 (198.51.100.141):\n%s", filepath.Base(checkPath), text)
		}
	}

	// Timing B: UpdateIR(v2_cand) starts switch -> concurrent UpdateIR(v3) arrives during drain wait -> drain times out!
	// Live slot config & LKG MUST stay at v2 (198.51.100.142), while disk config.ir.json & mgr.GetIR() MUST preserve v3 (198.51.100.144)!
	pidV2 := mgr.GetCurrentProcPID()
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "180")
	respHold, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"ir-race-timeout"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respHold.Body.Close()

	irV2Cand := mgr.GetIR()
	irV2Cand.Proxies[0].Server = "198.51.100.143"
	if err := mgr.UpdateIRWithErr(irV2Cand); err != nil {
		t.Fatal(err)
	}
	doneB := make(chan swRes, 1)
	go func() {
		r, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		doneB <- swRes{r, e}
	}()

	time.Sleep(85 * time.Millisecond)
	irV3 := irV2Cand.Clone()
	irV3.Proxies[0].Server = "198.51.100.144"
	if err := mgr.UpdateIRWithErr(irV3); err != nil {
		t.Fatalf("concurrent UpdateIRWithErr(v3) failed: %v", err)
	}

	outB := <-doneB
	if outB.err == nil {
		t.Fatalf("expected timeout deferral while flow remained pinned, got %+v", outB.res)
	}
	if mgr.GetCurrentProcPID() != pidV2 {
		t.Fatalf("expected running core PID %d preserved on timeout, got %d", pidV2, mgr.GetCurrentProcPID())
	}
	if gotMem := mgr.GetIR().Proxies[0].Server; gotMem != "198.51.100.144" {
		t.Fatalf("in-memory pending IR was overwritten on timeout: got %q, want 198.51.100.144", gotMem)
	}
	diskIRRaw, err := os.ReadFile(filepath.Join(layout.DataDir, "config.ir.json"))
	if err != nil || !strings.Contains(string(diskIRRaw), "198.51.100.144") {
		t.Fatalf("disk config.ir.json lost concurrent v3 write (198.51.100.144): err=%v", err)
	}
	for _, livePath := range []string{
		filepath.Join(layout.DataDir, "config.last-known-good.json"),
		filepath.Join(layout.EtcDir, fmt.Sprintf("config.slot-%s.json", slotAfterA)),
	} {
		raw, rErr := os.ReadFile(livePath)
		if rErr != nil || !strings.Contains(string(raw), "198.51.100.142") {
			t.Fatalf("expected %s to remain at running LKG v2 (198.51.100.142), err=%v", filepath.Base(livePath), rErr)
		}
	}

	// Clean up pinned flow and verify subsequent switch applies preserved v3 (198.51.100.144).
	delReq2, _ := http.NewRequest(http.MethodDelete, clashBase+"/connections", nil)
	if delResp2, dErr := mgr.httpClient.Do(delReq2); dErr == nil && delResp2 != nil {
		_ = delResp2.Body.Close()
	}
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "1500")
	if resV3, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !resV3.Success {
		t.Fatalf("subsequent apply of preserved v3 failed: err=%v res=%+v", err, resV3)
	}
	lkgV3, _ := os.ReadFile(filepath.Join(layout.DataDir, "config.last-known-good.json"))
	if !strings.Contains(string(lkgV3), "198.51.100.144") {
		t.Fatalf("expected LKG to advance to v3 (198.51.100.144) after retry succeeded")
	}
}

func TestMBBSharedPoolReprobesCandidateExitAndHangAfterWait(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	for _, tc := range []struct {
		name       string
		disableTun string
		fault      string
	}{
		{name: "candidate_exits_during_last_sleep_tun_disabled", disableTun: "1", fault: "exit"},
		{name: "candidate_hangs_during_last_sleep_tun_enabled", disableTun: "", fault: "hang_version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newStatefulFakeIPRouteTable()
			setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

			workDir := t.TempDir()
			setupFakeCoreBinaries(t, workDir)
			t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
			t.Setenv("CUBEX_DISABLE_MBB", "")
			t.Setenv("CUBEX_DISABLE_TUN", tc.disableTun)
			t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "45")
			t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2500")

			dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
			clashBase := config.ResolveClashAPIBase(clashPort)
			ir := schema.NewDefaultIR()
			ir.Meta.ActiveEngine = schema.EngineSingbox
			ir.Network.DNSPort = dnsPort
			ir.Network.MixedPort = mixedPort
			ir.Network.ClashAPIPort = clashPort
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.145", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
			}
			schema.SyncAllStrategyGroups(ir)

			mgr := NewManager(workDir, ir.Clone())
			defer mgr.Stop()
			if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
				t.Fatal(err)
			}
			if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
				t.Fatalf("initial sing-box boot failed: err=%v res=%+v", err, res)
			}
			pidOld := mgr.GetCurrentProcPID()
			mgr.mbbMu.Lock()
			oldSlot := mgr.activeSlot
			oldTun := mgr.activeTunIface
			mgr.mbbMu.Unlock()
			candSlot := "b"
			if oldSlot == "b" {
				candSlot = "a"
			}
			candClashURL := fmt.Sprintf("http://127.0.0.1:%d", compiler.DefaultSlotOptions(candSlot).ClashAPIPort)

			// Hold an active connection on old slot so candidate spawns, passes initial probe, and enters shared-pool wait.
			respOpen, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"wait-before-fault"}`))
			if err != nil {
				t.Fatal(err)
			}
			_ = respOpen.Body.Close()

			// Use sharedPreRouteHook to deterministically inject the candidate fault right before pre-cutover health re-check,
			// simulating candidate crashing or hanging during the final poll sleep just as old slot became idle.
			mgr.setSharedPreRouteHook(func() {
				fResp, fErr := http.Post(candClashURL+"/fault", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"action":%q}`, tc.fault)))
				if fErr == nil && fResp != nil {
					_ = fResp.Body.Close()
				}
				if tc.fault == "exit" {
					time.Sleep(45 * time.Millisecond)
				}
			})
			defer mgr.setSharedPreRouteHook(nil)

			nextIR := mgr.GetIR()
			nextIR.Proxies[0].Server = "198.51.100.146"
			if err := mgr.UpdateIRWithErr(nextIR); err != nil {
				t.Fatal(err)
			}
			doneCh := make(chan error, 1)
			go func() {
				_, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
				doneCh <- e
			}()

			// Wait until candidate slot's Clash API is up (meaning candidate already passed initial Step-4 probe!).
			candUpDeadline := time.Now().Add(2 * time.Second)
			candSawHealthy := false
			for time.Now().Before(candUpDeadline) {
				vResp, vErr := mgr.httpClient.Get(candClashURL + "/version")
				if vErr == nil && vResp != nil {
					_ = vResp.Body.Close()
					if vResp.StatusCode == http.StatusOK {
						candSawHealthy = true
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
			}
			if !candSawHealthy {
				t.Fatalf("candidate slot-%s never became healthy before fault injection", candSlot)
			}

			// Now drain old slot so shared-pool loop reaches pre-cutover verification with dead/hung candidate.
			delReq, _ := http.NewRequest(http.MethodDelete, clashBase+"/connections", nil)
			if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
				_ = delResp.Body.Close()
			}

			select {
			case swErr := <-doneCh:
				if swErr == nil {
					t.Fatalf("expected pre-cutover candidate %s fault to reject cutover and preserve old core", tc.fault)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for candidate %s fault rejection", tc.fault)
			}

			if mgr.GetCurrentProcPID() != pidOld {
				t.Fatalf("expected healthy old core PID %d preserved, got %d", pidOld, mgr.GetCurrentProcPID())
			}
			if tc.disableTun == "" {
				if gotDev := rt.LookupForwardDev("198.19.0.42"); gotDev != oldTun {
					t.Fatalf("expected FIB route preserved on %s after candidate %s fault, got %s", oldTun, tc.fault, gotDev)
				}
			}
			// Verify FrontDispatcher still routes traffic to healthy old core!
			vResp, vErr := mgr.httpClient.Get(clashBase + "/version")
			if vErr != nil || vResp.StatusCode != http.StatusOK {
				t.Fatalf("expected FrontDispatcher Clash API still healthy on old core: err=%v resp=%+v", vErr, vResp)
			}
			_ = vResp.Body.Close()
		})
	}
}

func TestMBBSharedPoolPreRouteBarrierProtectsLateTUNAndHoldsNewDispatcherFlows(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	t.Run("held_mixed_tcp_and_dns_udp_during_barrier_land_on_new_slot_while_existing_stream_survives", func(t *testing.T) {
		rt := newStatefulFakeIPRouteTable()
		setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

		workDir := t.TempDir()
		setupFakeCoreBinaries(t, workDir)
		t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
		t.Setenv("CUBEX_DISABLE_MBB", "")
		t.Setenv("CUBEX_DISABLE_TUN", "")
		t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
		t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2000")

		dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
		ir := schema.NewDefaultIR()
		ir.Meta.ActiveEngine = schema.EngineSingbox
		ir.Network.DNSPort = dnsPort
		ir.Network.MixedPort = mixedPort
		ir.Network.ClashAPIPort = clashPort
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.147", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		}
		schema.SyncAllStrategyGroups(ir)

		mgr := NewManager(workDir, ir.Clone())
		defer mgr.Stop()
		if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
			t.Fatal(err)
		}
		if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
			t.Fatal(err)
		}
		pidA := mgr.GetCurrentProcPID()

		// Open a brand-new MixedPort TCP connection and UDP DNS query right inside the pre-route barrier
		// (when data admission is paused after idle confirmation and before FIB / SetUpstreams switch).
		newConnPIDCh := make(chan string, 1)
		dnsOKCh := make(chan bool, 1)
		var hookOnce sync.Once
		mgr.setSharedPreRouteHook(func() {
			hookOnce.Do(func() {
				startedDial := make(chan struct{})
				go func() {
					close(startedDial)
					c, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort), 1500*time.Millisecond)
					if dErr != nil {
						newConnPIDCh <- "dial_err:" + dErr.Error()
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
					if _, wErr := c.Write([]byte("IDENT\n")); wErr != nil {
						newConnPIDCh <- "write_err:" + wErr.Error()
						return
					}
					buf := make([]byte, 64)
					n, rErr := c.Read(buf)
					if rErr != nil && n == 0 {
						newConnPIDCh <- "read_err:" + rErr.Error()
						return
					}
					newConnPIDCh <- strings.TrimSpace(string(buf[:n]))
				}()
				go func() {
					dnsOKCh <- probeInternalDNS(fmt.Sprintf("127.0.0.1:%d", dnsPort), 1200*time.Millisecond)
				}()
				<-startedDial
				time.Sleep(35 * time.Millisecond)
			})
		})
		defer mgr.setSharedPreRouteHook(nil)

		nextIR := mgr.GetIR()
		nextIR.Proxies[0].Server = "198.51.100.148"
		if err := mgr.UpdateIRWithErr(nextIR); err != nil {
			t.Fatal(err)
		}
		res2, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		if err != nil || !res2.Success {
			t.Fatalf("switch with pre-route barrier failed: err=%v res=%+v", err, res2)
		}
		pidB := mgr.GetCurrentProcPID()
		if pidB == pidA {
			t.Fatalf("expected new PID after sing-box slot switch, still got %d", pidA)
		}
		gotIdent := <-newConnPIDCh
		wantIdent := fmt.Sprintf("PID=%d", pidB)
		if gotIdent != wantIdent {
			t.Fatalf("new MixedPort TCP connection arriving during pre-route barrier was not held for new slot: got %q, want %q (old PID=%d)",
				gotIdent, wantIdent, pidA)
		}
		if !<-dnsOKCh {
			t.Fatalf("UDP DNS query arriving during pre-route barrier failed instead of completing on new slot")
		}
	})

	t.Run("late_tun_connection_between_idle_sample_and_fib_switch_rolls_back_route_and_preserves_old_core", func(t *testing.T) {
		rt := newStatefulFakeIPRouteTable()
		setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

		workDir := t.TempDir()
		setupFakeCoreBinaries(t, workDir)
		t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
		t.Setenv("CUBEX_DISABLE_MBB", "")
		t.Setenv("CUBEX_DISABLE_TUN", "")
		t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "25")
		t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "140")

		dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
		ir := schema.NewDefaultIR()
		ir.Meta.ActiveEngine = schema.EngineSingbox
		ir.Network.DNSPort = dnsPort
		ir.Network.MixedPort = mixedPort
		ir.Network.ClashAPIPort = clashPort
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.149", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		}
		schema.SyncAllStrategyGroups(ir)

		mgr := NewManager(workDir, ir.Clone())
		defer mgr.Stop()
		if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
			t.Fatal(err)
		}
		if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
			t.Fatal(err)
		}
		pidA := mgr.GetCurrentProcPID()
		mgr.mbbMu.Lock()
		oldSlot := mgr.activeSlot
		tunA := mgr.activeTunIface
		mgr.mbbMu.Unlock()
		oldSlotClashURL := fmt.Sprintf("http://127.0.0.1:%d", compiler.DefaultSlotOptions(oldSlot).ClashAPIPort)

		// Inject a late TUN flow directly onto oldSlot right AFTER the pre-route idle sample passed!
		var injected atomic.Bool
		mgr.setSharedPreRouteHook(func() {
			if injected.CompareAndSwap(false, true) {
				resp, pErr := http.Post(oldSlotClashURL+"/connections", "application/json", bytes.NewBufferString(`{"id":"late-tun-flow"}`))
				if pErr == nil && resp != nil {
					_ = resp.Body.Close()
				}
			}
		})
		defer mgr.setSharedPreRouteHook(nil)

		nextIR := mgr.GetIR()
		nextIR.Proxies[0].Server = "198.51.100.150"
		if err := mgr.UpdateIRWithErr(nextIR); err != nil {
			t.Fatal(err)
		}
		if _, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); swErr == nil {
			t.Fatalf("expected late TUN connection arriving before FIB replace to roll back FIB and defer switch")
		}
		if !injected.Load() {
			t.Fatalf("pre-route barrier hook did not fire")
		}
		if mgr.GetCurrentProcPID() != pidA {
			t.Fatalf("expected old core PID %d kept alive for late TUN flow, got %d", pidA, mgr.GetCurrentProcPID())
		}
		if gotDev := rt.LookupForwardDev("198.19.0.42"); gotDev != tunA {
			t.Fatalf("expected FIB route rolled back to %s for late TUN flow, got %s", tunA, gotDev)
		}
		// Confirm the late TUN flow is STILL alive on oldSlot!
		cResp, cErr := mgr.httpClient.Get(oldSlotClashURL + "/connections")
		if cErr != nil {
			t.Fatalf("query oldSlot /connections failed: %v", cErr)
		}
		rawConns, _ := io.ReadAll(cResp.Body)
		_ = cResp.Body.Close()
		if !strings.Contains(string(rawConns), "late-tun-flow") {
			t.Fatalf("expected late-tun-flow still open on old core, got %s", string(rawConns))
		}
	})
}

func TestMBBDrainingSlotReuseDefersWhileActiveFlowsRemain(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	rt := newStatefulFakeIPRouteTable()
	setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	eventsFile := filepath.Join(workDir, "reuse-events.log")
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_EVENTS_FILE", eventsFile)
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "")
	t.Setenv("CUBEX_MBB_DRAIN_SEC", "20")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	clashBase := config.ResolveClashAPIBase(clashPort)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.155", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	// 1. Boot Mihomo in slot-a (198.18.0.0/16) and open an active long-lived flow.
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo); err != nil || !res.Success {
		t.Fatal(err)
	}
	mgr.mbbMu.Lock()
	slotA := mgr.activeSlot
	tunA := mgr.activeTunIface
	mgr.mbbMu.Unlock()
	slotAClashURL := fmt.Sprintf("http://127.0.0.1:%d", compiler.DefaultSlotOptions(slotA).ClashAPIPort)
	respA, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"draining-mihomo-flow"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respA.Body.Close()

	// 2. Cross-pool switch Mihomo (slot-a, 198.18.0.0/16) -> sing-box (slot-b, 198.19.0.0/16):
	// slot-a enters parallel draining while keeping its active flow.
	resAB, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
	if err != nil || !resAB.Success || !resAB.MBBDraining {
		t.Fatalf("expected disjoint cross-pool A->B switch to enter MBBDraining: err=%v res=%+v", err, resAB)
	}
	pidB := mgr.GetCurrentProcPID()
	mgr.mbbMu.Lock()
	tunB := mgr.activeTunIface
	drBefore := mgr.draining
	hasTimerBefore := drBefore != nil && drBefore.timer != nil
	mgr.mbbMu.Unlock()
	if drBefore == nil || !hasTimerBefore {
		t.Fatalf("expected draining slot-a with active timer")
	}

	// 3. Immediately reload sing-box -> sing-box (which requires reusing slot-a!) while slot-a STILL has active flow.
	// Switch MUST defer WITHOUT stopping dr.timer, detaching cubex-tun-a routes, or flushing/killing slot-a!
	_ = os.WriteFile(eventsFile, nil, 0644)
	reloadIR := mgr.GetIR()
	reloadIR.Proxies[0].Server = "198.51.100.156"
	if err := mgr.UpdateIRWithErr(reloadIR); err != nil {
		t.Fatal(err)
	}
	if _, bbErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); bbErr == nil {
		t.Fatalf("expected B->B reload to defer while opposite draining slot-a still carried active flows")
	}

	mgr.mbbMu.Lock()
	drAfter := mgr.draining
	hasTimerAfter := drAfter != nil && drAfter.timer != nil
	mgr.mbbMu.Unlock()
	if drAfter != drBefore || !hasTimerAfter {
		t.Fatalf("draining slot-a state or timer was lost on deferred slot reuse: drAfter=%+v hasTimer=%v", drAfter, hasTimerAfter)
	}
	if mgr.GetCurrentProcPID() != pidB {
		t.Fatalf("expected active sing-box PID %d unchanged, got %d", pidB, mgr.GetCurrentProcPID())
	}
	if rt.LookupForwardDev("198.18.0.55") != tunA || rt.LookupForwardDev("198.19.0.55") != tunB {
		v4, _ := rt.Snapshot()
		t.Fatalf("expected both draining %s (198.18.*) and active %s (198.19.*) FIB routes preserved, got %v", tunA, tunB, v4)
	}
	evRaw, _ := os.ReadFile(eventsFile)
	if strings.Contains(string(evRaw), "DELETE_CONNS:") {
		t.Fatalf("expected 0 DELETE /connections against draining slot-a, got:\n%s", string(evRaw))
	}
	cResp, cErr := mgr.httpClient.Get(slotAClashURL + "/connections")
	if cErr != nil {
		t.Fatalf("draining slot-a process died prematurely: %v", cErr)
	}
	bodyA, _ := io.ReadAll(cResp.Body)
	_ = cResp.Body.Close()
	if !strings.Contains(string(bodyA), "draining-mihomo-flow") {
		t.Fatalf("draining slot-a lost active connection: %s", string(bodyA))
	}

	// 4. Once draining slot-a's connection finishes naturally, B->B slot reuse succeeds cleanly!
	delReq, _ := http.NewRequest(http.MethodDelete, slotAClashURL+"/connections", nil)
	if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
		_ = delResp.Body.Close()
	}
	if err := mgr.UpdateIRWithErr(reloadIR); err != nil {
		t.Fatal(err)
	}
	resBB, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
	if err != nil || !resBB.Success {
		t.Fatalf("expected B->B reload to succeed once draining slot-a went idle: err=%v res=%+v", err, resBB)
	}
}

func TestMBBSerialSharedPoolDefersWhenActiveFlowsExist(t *testing.T) {
	origProbe := tunProbeFunc
	origTotalRAM := detectTotalRAMMbFunc
	origAvailRAM := detectAvailableRAMMbFunc
	defer func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotalRAM
		detectAvailableRAMMbFunc = origAvailRAM
	}()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	for _, tc := range []struct {
		name        string
		engine      schema.EngineType
		fakeVersion string
		ramMiB      int64
		availMiB    int64
	}{
		{
			name:        "mihomo_1_19_28_without_inplace_reload_serial_relay",
			engine:      schema.EngineMihomo,
			fakeVersion: "v1.19.28",
			ramMiB:      2048,
			availMiB:    1024,
		},
		{
			name:        "low_memory_256mb_singbox_serial_relay",
			engine:      schema.EngineSingbox,
			fakeVersion: "v1.19.35",
			ramMiB:      256,
			availMiB:    128,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detectTotalRAMMbFunc = func() int64 { return tc.ramMiB }
			detectAvailableRAMMbFunc = func() int64 { return tc.availMiB }

			rt := newStatefulFakeIPRouteTable()
			setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

			workDir := t.TempDir()
			setupFakeCoreBinaries(t, workDir)
			eventsFile := filepath.Join(workDir, "serial-events.log")
			t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
			t.Setenv("CUBEX_FAKE_VERSION", tc.fakeVersion)
			t.Setenv("CUBEX_FAKE_EVENTS_FILE", eventsFile)
			t.Setenv("CUBEX_DISABLE_MBB", "")
			t.Setenv("CUBEX_DISABLE_TUN", "")
			t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
			t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "90")

			dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
			clashBase := config.ResolveClashAPIBase(clashPort)
			ir := schema.NewDefaultIR()
			ir.Meta.ActiveEngine = tc.engine
			ir.Network.DNSPort = dnsPort
			ir.Network.MixedPort = mixedPort
			ir.Network.ClashAPIPort = clashPort
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.165", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
			}
			schema.SyncAllStrategyGroups(ir)

			mgr := NewManager(workDir, ir.Clone())
			defer mgr.Stop()
			if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
				t.Fatal(err)
			}
			if res, err := runMBBSwitchForPlatformTest(mgr, tc.engine); err != nil || !res.Success {
				t.Fatalf("initial %s boot failed: err=%v res=%+v", tc.engine, err, res)
			}
			pid1 := mgr.GetCurrentProcPID()

			// Open active flow on old core -> serial normal replacement MUST defer without DELETE /connections or stopping old core!
			respOpen, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"serial-live-flow"}`))
			if err != nil {
				t.Fatal(err)
			}
			_ = respOpen.Body.Close()
			_ = os.WriteFile(eventsFile, nil, 0644)

			nextIR := mgr.GetIR()
			nextIR.Proxies[0].Server = "198.51.100.166"
			if err := mgr.UpdateIRWithErr(nextIR); err != nil {
				t.Fatal(err)
			}
			if _, sErr := runMBBSwitchForPlatformTest(mgr, tc.engine); sErr == nil {
				t.Fatalf("expected serial %s replacement to defer while active flow remained open", tc.engine)
			}
			if mgr.GetCurrentProcPID() != pid1 {
				t.Fatalf("serial replacement killed active core PID %d (got %d)", pid1, mgr.GetCurrentProcPID())
			}
			evBytes, _ := os.ReadFile(eventsFile)
			if strings.Contains(string(evBytes), "DELETE_CONNS:") {
				t.Fatalf("serial replacement issued DELETE /connections while deferring:\n%s", string(evBytes))
			}

			// Close active flow -> serial replacement now drains immediately and replaces cleanly with 0 DELETE_CONNS!
			delReq, _ := http.NewRequest(http.MethodDelete, clashBase+"/connections", nil)
			if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
				_ = delResp.Body.Close()
			}
			_ = os.WriteFile(eventsFile, nil, 0644)
			t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "1200")
			if err := mgr.UpdateIRWithErr(nextIR); err != nil {
				t.Fatal(err)
			}
			res2, err := runMBBSwitchForPlatformTest(mgr, tc.engine)
			if err != nil || !res2.Success || res2.InPlaceReloaded {
				t.Fatalf("expected serial %s replacement to succeed after flow closed: err=%v res=%+v", tc.engine, err, res2)
			}
			if mgr.GetCurrentProcPID() == pid1 {
				t.Fatalf("expected new PID after serial replacement once idle, still got %d", pid1)
			}
			evBytesAfter, _ := os.ReadFile(eventsFile)
			if strings.Contains(string(evBytesAfter), "DELETE_CONNS:") {
				t.Fatalf("expected 0 DELETE_CONNS after clean idle serial drain, got:\n%s", string(evBytesAfter))
			}
		})
	}
}

func TestRouteInspectionFailureFailsClosedAcrossInstallDrainAndPrewarm(t *testing.T) {
	t.Setenv("CUBEX_DISABLE_TUN", "")
	rt := newStatefulFakeIPRouteTable()
	const gwSuper = "198.18.0.0/15 via 192.0.2.1 dev eth0 proto static metric 100"
	const gwSub = "203.0.113.0/24 via 192.0.2.1 dev eth0 proto static metric 100"
	rt.SeedRawHostRoute(false, "198.18.0.0/15", gwSuper)
	rt.SeedRawHostRoute(false, "203.0.113.0/24", gwSub)

	var replaceCalls atomic.Int32
	setEngineLinuxRouteHooksForTest(
		t,
		func(args ...string) error {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "route replace") {
				replaceCalls.Add(1)
			}
			return rt.RunCmd(args...)
		},
		func(args ...string) (string, error) {
			return "", fmt.Errorf("synthetic netlink dump failure for %v", args)
		},
		nil,
	)

	// 1. applyMBBFakeIPRoutesWithPools MUST fail-closed when ip route show fails even though ip route replace would succeed!
	if err, _ := applyMBBFakeIPRoutesWithPools("203.0.113.0/24", "198.18.0.0/16", "cubex-tun-b", "cubex-tun-a", false, true); err == nil {
		t.Fatalf("expected applyMBBFakeIPRoutesWithPools to fail-closed when route ownership query fails")
	}
	if replaceCalls.Load() != 0 {
		t.Fatalf("expected 0 route replace calls on route inspection failure, got %d", replaceCalls.Load())
	}

	// 2. detachDrainingSlotRoutesForOS, cleanupDrainingSlotLinkForOS, and prewarmEngineForEpoch MUST also skip route replace!
	mgr := &Manager{
		httpClient:     &http.Client{Timeout: time.Second},
		activeEngine:   schema.EngineMihomo,
		activeSlot:     "b",
		activeTunIface: "cubex-tun-b",
		stopCh:         make(chan struct{}),
	}
	mgr.coreReady.Store(true)
	epoch := mgr.switchSeq.Add(1)
	dr := &drainingSlotState{
		gen:      1,
		slot:     "a",
		engine:   schema.EngineSingbox,
		binName:  "sing-box",
		tunIface: "cubex-tun-a",
		poolCIDR: "198.19.0.0/16",
	}
	if dErr := mgr.detachDrainingSlotRoutesForOS(dr, "linux"); dErr == nil {
		t.Fatalf("expected detachDrainingSlotRoutesForOS to fail-closed on route inspection error")
	}
	mgr.cleanupDrainingSlotLinkForOS(dr, "linux")
	mgr.prewarmEngineForEpoch(schema.EngineMihomo, epoch)

	if replaceCalls.Load() != 0 {
		t.Fatalf("expected 0 route replace calls across detach/cleanup/prewarm when ownership query failed, got %d", replaceCalls.Load())
	}
	if rt.RawHostRoute(false, "198.18.0.0/15") != gwSuper || rt.RawHostRoute(false, "203.0.113.0/24") != gwSub {
		t.Fatalf("unmanaged gateway routes were modified despite route query error")
	}
}

func TestMBBSharedPoolLateFlowReverseRouteFailurePreservesForwardingAndReportsDegraded(t *testing.T) {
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
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "25")
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "300")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.191", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatal(err)
	}
	pidOld := mgr.GetCurrentProcPID()
	mgr.mbbMu.Lock()
	oldSlot := mgr.activeSlot
	oldTun := mgr.activeTunIface
	mgr.mbbMu.Unlock()
	oldSlotClashURL := fmt.Sprintf("http://127.0.0.1:%d", compiler.DefaultSlotOptions(oldSlot).ClashAPIPort)

	// Inject late TUN flow on oldSlot AND fail "link set dev <oldTun> up" on the reverse restore
	// (so applyMBBFakeIPRoutesWithPools returns (err != nil, rbFailed == false) while FIB still points to candidate!).
	var injected atomic.Bool
	mgr.setSharedPreRouteHook(func() {
		if injected.CompareAndSwap(false, true) {
			resp, pErr := http.Post(oldSlotClashURL+"/connections", "application/json", bytes.NewBufferString(`{"id":"late-reverse-fail"}`))
			if pErr == nil && resp != nil {
				_ = resp.Body.Close()
			}
			rt.SetFailInjector(func(cmd string) error {
				if cmd == fmt.Sprintf("link set dev %s up", oldTun) {
					return fmt.Errorf("synthetic old TUN bring-up failure")
				}
				return nil
			})
		}
	})
	defer mgr.setSharedPreRouteHook(nil)

	nextIR := mgr.GetIR()
	nextIR.Proxies[0].Server = "198.51.100.192"
	if err := mgr.UpdateIRWithErr(nextIR); err != nil {
		t.Fatal(err)
	}
	resDeg, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
	rt.SetFailInjector(nil)
	if swErr == nil || resDeg == nil || resDeg.LifecycleState != LifecycleDegraded || mgr.GetLifecycleState() != LifecycleDegraded {
		t.Fatalf("expected explicit LifecycleDegraded error when reverse route restore failed: err=%v res=%+v state=%s",
			swErr, resDeg, mgr.GetLifecycleState())
	}

	// Candidate slot MUST remain alive as the working forwarding path (never killed to leave a Fake-IP blackhole!).
	pidActive := mgr.GetCurrentProcPID()
	mgr.mbbMu.Lock()
	activeTun := mgr.activeTunIface
	mgr.mbbMu.Unlock()
	if pidActive == pidOld || activeTun == oldTun {
		t.Fatalf("expected healthy candidate slot preserved as forwarding path when oldTun route restore failed, pid=%d tun=%s", pidActive, activeTun)
	}
	if gotDev := rt.LookupForwardDev("198.19.0.42"); gotDev != activeTun {
		t.Fatalf("expected 198.19.0.42 routed to surviving candidate %s, got %q", activeTun, gotDev)
	}
	conn, dErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort), time.Second)
	if dErr != nil {
		t.Fatalf("MixedPort forwarding broken after degraded cutover: %v", dErr)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write([]byte("IDENT\n"))
	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	_ = conn.Close()
	if strings.TrimSpace(string(buf[:n])) != fmt.Sprintf("PID=%d", pidActive) {
		t.Fatalf("expected MixedPort traffic forwarded to surviving candidate PID %d, got %q", pidActive, string(buf[:n]))
	}
}

func TestMBBSharedPoolQuiesceWaitsForSlowInFlightUDPQueryWithEmptyClashConnections(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	for _, tc := range []struct {
		name      string
		drainMs   string
		wantDefer bool
	}{
		{name: "adequate_budget_waits_past_250ms_and_completes_dns_before_stopping_old", drainMs: "1500", wantDefer: false},
		{name: "short_budget_defers_switch_without_dropping_inflight_dns", drainMs: "110", wantDefer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newStatefulFakeIPRouteTable()
			setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

			workDir := t.TempDir()
			setupFakeCoreBinaries(t, workDir)
			t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
			t.Setenv("CUBEX_DISABLE_MBB", "")
			t.Setenv("CUBEX_DISABLE_TUN", "")
			t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
			t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", tc.drainMs)

			dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
			ir := schema.NewDefaultIR()
			ir.Meta.ActiveEngine = schema.EngineSingbox
			ir.Network.DNSPort = dnsPort
			ir.Network.MixedPort = mixedPort
			ir.Network.ClashAPIPort = clashPort
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.193", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
			}
			schema.SyncAllStrategyGroups(ir)

			mgr := NewManager(workDir, ir.Clone())
			defer mgr.Stop()
			if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
				t.Fatal(err)
			}
			if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
				t.Fatal(err)
			}
			pidOld := mgr.GetCurrentProcPID()
			mgr.mbbMu.Lock()
			oldSlot := mgr.activeSlot
			mgr.mbbMu.Unlock()
			oldSlotClashURL := fmt.Sprintf("http://127.0.0.1:%d", compiler.DefaultSlotOptions(oldSlot).ClashAPIPort)

			// Configure oldSlot UDP DNS responder to delay 380ms (>250ms) while Clash /connections remains empty ([]).
			fResp, fErr := http.Post(oldSlotClashURL+"/fault", "application/json", bytes.NewBufferString(`{"action":"dns_delay_ms","ms":380}`))
			if fErr != nil {
				t.Fatal(fErr)
			}
			_ = fResp.Body.Close()

			nextIR := mgr.GetIR()
			nextIR.Proxies[0].Server = "198.51.100.194"
			if err := mgr.UpdateIRWithErr(nextIR); err != nil {
				t.Fatal(err)
			}

			// Synchronize with an actual in-flight query. Candidate startup can finish
			// before any fixed delay on a fast machine.
			dnsResultCh := make(chan bool, 1)
			go func() {
				dnsResultCh <- probeInternalDNS(fmt.Sprintf("127.0.0.1:%d", dnsPort), 1400*time.Millisecond)
			}()
			disp := mgr.currentFrontDispatcher()
			deadline := time.Now().Add(time.Second)
			for disp.InFlightDataDials() == 0 {
				select {
				case <-dnsResultCh:
					t.Fatal("delayed DNS query finished before the switch")
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("no in-flight DNS query on the old slot")
				}
				time.Sleep(time.Millisecond)
			}
			_, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
			if tc.wantDefer && swErr == nil {
				t.Fatalf("expected short drain budget to defer while 380ms UDP DNS request remained in-flight")
			}
			if !tc.wantDefer && swErr != nil {
				t.Fatalf("expected adequate drain budget to wait for 380ms in-flight UDP DNS and succeed: %v", swErr)
			}
			if !<-dnsResultCh {
				t.Fatalf("in-flight >250ms UDP DNS request to old slot was dropped during switch!")
			}
			if tc.wantDefer && mgr.GetCurrentProcPID() != pidOld {
				t.Fatalf("expected old core PID %d preserved on quiesce timeout deferral, got %d", pidOld, mgr.GetCurrentProcPID())
			}
		})
	}
}

func TestMBBSerialRecompileAndPreStopIsolateLateTUNFlows(t *testing.T) {
	origProbe := tunProbeFunc
	origTotalRAM := detectTotalRAMMbFunc
	origAvailRAM := detectAvailableRAMMbFunc
	defer func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotalRAM
		detectAvailableRAMMbFunc = origAvailRAM
	}()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
	detectTotalRAMMbFunc = func() int64 { return 256 }
	detectAvailableRAMMbFunc = func() int64 { return 128 }

	rt := newStatefulFakeIPRouteTable()
	setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	eventsFile := filepath.Join(workDir, "serial-tun-window.log")
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_EVENTS_FILE", eventsFile)
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "")
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "220")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	clashBase := config.ResolveClashAPIBase(clashPort)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.195", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatal(err)
	}
	pidOld := mgr.GetCurrentProcPID()
	mgr.mbbMu.Lock()
	oldSlot := mgr.activeSlot
	oldTun := mgr.activeTunIface
	mgr.mbbMu.Unlock()
	oldSlotClashURL := fmt.Sprintf("http://127.0.0.1:%d", compiler.DefaultSlotOptions(oldSlot).ClashAPIPort)

	// Hold an initial flow so serial switch enters drain wait, update IR to trigger recompile once idle,
	// and inject a brand-new TUN flow DURING recompileHook (after the initial idle sample!).
	respInit, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"init-serial-flow"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respInit.Body.Close()

	var recompileInjected atomic.Bool
	mgr.setRecompileHook(func() {
		if recompileInjected.CompareAndSwap(false, true) {
			_ = os.WriteFile(eventsFile, nil, 0644)
			resp, pErr := http.Post(oldSlotClashURL+"/connections", "application/json", bytes.NewBufferString(`{"id":"tun-flow-during-recompile"}`))
			if pErr == nil && resp != nil {
				_ = resp.Body.Close()
			}
		}
	})
	defer mgr.setRecompileHook(nil)

	irV1 := mgr.GetIR()
	irV1.Proxies[0].Server = "198.51.100.196"
	if err := mgr.UpdateIRWithErr(irV1); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(eventsFile, nil, 0644)
	swDone := make(chan error, 1)
	go func() {
		_, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		swDone <- e
	}()

	time.Sleep(45 * time.Millisecond)
	irV2 := irV1.Clone()
	irV2.Proxies[0].Server = "198.51.100.197"
	if err := mgr.UpdateIRWithErr(irV2); err != nil {
		t.Fatal(err)
	}
	// Close initial flow so serial drain sees idle -> runs recompile -> recompileHook injects late TUN flow!
	delReq, _ := http.NewRequest(http.MethodDelete, oldSlotClashURL+"/connections", nil)
	if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
		_ = delResp.Body.Close()
	}

	if swErr := <-swDone; swErr == nil {
		t.Fatalf("expected serial switch to catch new TUN flow opened during recompile and defer instead of stopping old core")
	}
	if !recompileInjected.Load() {
		t.Fatalf("recompileHook did not fire")
	}
	if mgr.GetCurrentProcPID() != pidOld || rt.LookupForwardDev("198.19.0.42") != oldTun {
		t.Fatalf("expected old core PID %d and FIB route on %s preserved, got pid=%d dev=%q",
			pidOld, oldTun, mgr.GetCurrentProcPID(), rt.LookupForwardDev("198.19.0.42"))
	}
	evRaw, _ := os.ReadFile(eventsFile)
	if strings.Contains(string(evRaw), "DELETE_CONNS:") {
		t.Fatalf("unexpected DELETE /connections on deferred serial switch:\n%s", string(evRaw))
	}
}

func TestMBBPreviousSwitchReturnDuringBlockedRestoreNeverUnpausesNextSwitchOrRacesRebind(t *testing.T) {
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
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2000")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.198", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		{Name: "[ProviderB] SG-02", Type: "ss", Server: "198.51.100.199", Port: 8388, Cipher: "aes-128-gcm", Password: "pw2"},
	}
	ir.Groups = append(ir.Groups, schema.StrategyGroup{
		Name:     "ManualTestSelect",
		Type:     "select",
		Proxies:  []string{"[ProviderA] SG-01", "[ProviderB] SG-02"},
		Now:      "[ProviderB] SG-02",
		IsCustom: true,
	})
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatal(err)
	}

	// Phase A: Block Switch #1 inside post-publish selection restore (after releaseSwitchState already unlocked m.mu & m.switchMu).
	// Pause FrontDispatcher data admission (simulating Switch #2 entering pause), then let Switch #1 finish and return from
	// switchEngineMBBLocked — Switch #1's defer MUST NOT unpause FrontDispatcher!
	sw1InRestore := make(chan struct{})
	releaseSw1Restore := make(chan struct{})
	var sw1HookOnce sync.Once
	mgr.setEpochTestHooks(
		func(epoch uint64) {
			sw1HookOnce.Do(func() {
				close(sw1InRestore)
				<-releaseSw1Restore
			})
		},
		nil,
		nil,
	)

	ir1 := mgr.GetIR()
	ir1.Proxies[0].Server = "198.51.100.201"
	if err := mgr.UpdateIRWithErr(ir1); err != nil {
		t.Fatal(err)
	}
	sw1Done := make(chan error, 1)
	go func() {
		_, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		sw1Done <- e
	}()
	select {
	case <-sw1InRestore:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for Switch #1 to enter selection restore")
	}

	dispDuringSw1Restore := mgr.currentFrontDispatcher()
	dispDuringSw1Restore.SetDataAdmissionPaused(true)
	close(releaseSw1Restore)
	if err1 := <-sw1Done; err1 != nil {
		dispDuringSw1Restore.SetDataAdmissionPaused(false)
		t.Fatalf("Switch #1 failed: %v", err1)
	}
	if !dispDuringSw1Restore.IsDataAdmissionPaused() {
		t.Fatalf("Switch #1 return from switchEngineMBBLocked cleared a newer active FrontDispatcher pause!")
	}
	dispDuringSw1Restore.SetDataAdmissionPaused(false)

	// Phase B: Interleave Switch #2 (with a listener port rebind!) concurrently while an earlier Switch #1B is unwinding
	// selection restore under -race, verifying 0 data races on m.frontDisp and clean completion of both switches.
	sw1BInRestore := make(chan struct{})
	releaseSw1BRestore := make(chan struct{})
	var sw1BOnce sync.Once
	mgr.setEpochTestHooks(
		func(epoch uint64) {
			sw1BOnce.Do(func() {
				close(sw1BInRestore)
				<-releaseSw1BRestore
			})
		},
		nil,
		nil,
	)
	defer mgr.setEpochTestHooks(nil, nil, nil)

	ir1B := mgr.GetIR()
	ir1B.Proxies[0].Server = "198.51.100.202"
	if err := mgr.UpdateIRWithErr(ir1B); err != nil {
		t.Fatal(err)
	}
	sw1BDone := make(chan error, 1)
	go func() {
		_, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		sw1BDone <- e
	}()
	select {
	case <-sw1BInRestore:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for Switch #1B to enter selection restore")
	}

	_, newMixedPort, _ := reserveDispatcherPorts(t)
	rebindIR := mgr.GetIR()
	rebindIR.Network.MixedPort = newMixedPort
	rebindIR.Proxies[0].Server = "198.51.100.203"
	if err := mgr.UpdateIRWithErr(rebindIR); err != nil {
		t.Fatal(err)
	}
	sw2Done := make(chan error, 1)
	go func() {
		if ok, rErr := mgr.ensureFrontDispatcherForOS(rebindIR, "linux"); !ok || rErr != nil {
			sw2Done <- fmt.Errorf("rebind failed: ok=%v err=%v", ok, rErr)
			return
		}
		_, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		sw2Done <- e
	}()
	time.Sleep(20 * time.Millisecond)
	close(releaseSw1BRestore)

	if err1B := <-sw1BDone; err1B != nil {
		t.Fatalf("Switch #1B failed: %v", err1B)
	}
	if err2 := <-sw2Done; err2 != nil {
		t.Fatalf("Switch #2 with concurrent listener rebind failed: %v", err2)
	}
}

func TestMBBDrainRecompileRebindsFrontDispatcherOnAllowLANAndPortChange(t *testing.T) {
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
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "25")
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2500")

	dnsPort, mixedPort1, clashPort := reserveDispatcherPorts(t)
	clashBase := config.ResolveClashAPIBase(clashPort)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.AllowLAN = true
	ir.Network.IPv6 = false
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort1
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.210", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatal(err)
	}
	_, cfgMixedBefore, _ := mgr.currentFrontDispatcher().ConfiguredAddrs()
	if !strings.HasPrefix(cfgMixedBefore, "0.0.0.0:") {
		t.Fatalf("expected initial AllowLAN=true Mixed listener on 0.0.0.0, got %q", cfgMixedBefore)
	}

	// Hold an active flow on oldSlot while SwitchEngine enters shared-pool drain wait.
	respHold, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"rebind-wait-flow"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respHold.Body.Close()

	irV1 := mgr.GetIR()
	irV1.Proxies[0].Server = "198.51.100.211"
	if err := mgr.UpdateIRWithErr(irV1); err != nil {
		t.Fatal(err)
	}
	swDone := make(chan error, 1)
	go func() {
		_, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		swDone <- e
	}()

	time.Sleep(100 * time.Millisecond)
	_, mixedPort2, _ := reserveDispatcherPorts(t)
	irV2 := irV1.Clone()
	irV2.Network.AllowLAN = false
	irV2.Network.MixedPort = mixedPort2
	irV2.Proxies[0].Server = "198.51.100.212"
	if err := mgr.UpdateIRWithErr(irV2); err != nil {
		t.Fatal(err)
	}

	delReq, _ := http.NewRequest(http.MethodDelete, clashBase+"/connections", nil)
	if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
		_ = delResp.Body.Close()
	}
	if swErr := <-swDone; swErr != nil {
		t.Fatalf("expected drain recompile with AllowLAN=false & new MixedPort to rebind and succeed: %v", swErr)
	}

	dispAfter := mgr.currentFrontDispatcher()
	cfgDNSAfter, cfgMixedAfter, _ := dispAfter.ConfiguredAddrs()
	wantDNS := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	wantMixed := fmt.Sprintf("127.0.0.1:%d", mixedPort2)
	if cfgDNSAfter != wantDNS || cfgMixedAfter != wantMixed {
		t.Fatalf("expected FrontDispatcher rebound to loopback (%s, %s), got (%s, %s)",
			wantDNS, wantMixed, cfgDNSAfter, cfgMixedAfter)
	}
	// Actual TCP dial to new loopback MixedPort MUST succeed and old MixedPort MUST be closed!
	cNew, errNew := net.DialTimeout("tcp", wantMixed, time.Second)
	if errNew != nil {
		t.Fatalf("expected new loopback MixedPort %s reachable: %v", wantMixed, errNew)
	}
	_ = cNew.Close()
	if cOld, errOld := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort1), 150*time.Millisecond); errOld == nil {
		_ = cOld.Close()
		t.Fatalf("expected old MixedPort %d closed after port rebind", mixedPort1)
	}
}

func TestMBBSerialRollbackAfterConcurrentSavePreservesPendingIRAndRecoversLKG(t *testing.T) {
	origProbe := tunProbeFunc
	origTotalRAM := detectTotalRAMMbFunc
	origAvailRAM := detectAvailableRAMMbFunc
	defer func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotalRAM
		detectAvailableRAMMbFunc = origAvailRAM
	}()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
	detectTotalRAMMbFunc = func() int64 { return 256 }
	detectAvailableRAMMbFunc = func() int64 { return 128 }

	rt := newStatefulFakeIPRouteTable()
	setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_FAIL_CANDIDATE_SERVER", "198.51.100.222")
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "")
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2000")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	clashBase := config.ResolveClashAPIBase(clashPort)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.220", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatal(err)
	}
	layout := mgr.storageLayout()

	// Hold an active flow so serial switch enters drain wait.
	respHold, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"serial-rb-flow"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respHold.Body.Close()

	irV1 := mgr.GetIR()
	irV1.Proxies[0].Server = "198.51.100.221"
	if err := mgr.UpdateIRWithErr(irV1); err != nil {
		t.Fatal(err)
	}
	type swOut struct {
		res *SwitchResult
		err error
	}
	doneCh := make(chan swOut, 1)
	go func() {
		r, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		doneCh <- swOut{r, e}
	}()

	time.Sleep(55 * time.Millisecond)
	irV2 := irV1.Clone()
	irV2.Proxies[0].Server = "198.51.100.222"
	if err := mgr.UpdateIRWithErr(irV2); err != nil {
		t.Fatal(err)
	}
	verV2 := mgr.IRVersion()

	// Drain outgoing flow -> serial mode recompiles v2, stops oldProc, v2 candidate fails startup, and rollbackMBBLocked recovers LKG (198.51.100.220)!
	delReq, _ := http.NewRequest(http.MethodDelete, clashBase+"/connections", nil)
	if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
		_ = delResp.Body.Close()
	}

	out := <-doneCh
	if out.err == nil || out.res == nil || !out.res.RolledBack || !mgr.IsCoreReady() {
		t.Fatalf("expected serial candidate failure to roll back to LKG core cleanly: err=%v res=%+v ready=%v",
			out.err, out.res, mgr.IsCoreReady())
	}
	// Pending v2 IR (198.51.100.222) and its IRVersion MUST be preserved in memory and on disk config.ir.json!
	if gotMem := mgr.GetIR().Proxies[0].Server; gotMem != "198.51.100.222" {
		t.Fatalf("serial rollback overwrote concurrent pending IR in memory: got %q, want 198.51.100.222", gotMem)
	}
	if mgr.IRVersion() != verV2 {
		t.Fatalf("expected pending IRVersion %d preserved across serial rollback, got %d", verV2, mgr.IRVersion())
	}
	diskIR, err := os.ReadFile(filepath.Join(layout.DataDir, "config.ir.json"))
	if err != nil || !strings.Contains(string(diskIR), "198.51.100.222") {
		t.Fatalf("serial rollback overwrote disk config.ir.json (expected 198.51.100.222): err=%v", err)
	}
	// Meanwhile, LKG and the recovered running slot config MUST remain at 198.51.100.220!
	mgr.mbbMu.Lock()
	rbSlot := mgr.activeSlot
	mgr.mbbMu.Unlock()
	for _, p := range []string{
		filepath.Join(layout.DataDir, "config.last-known-good.json"),
		filepath.Join(layout.EtcDir, fmt.Sprintf("config.slot-%s.json", rbSlot)),
	} {
		raw, rErr := os.ReadFile(p)
		if rErr != nil || !strings.Contains(string(raw), "198.51.100.220") {
			t.Fatalf("expected %s to match recovered LKG (198.51.100.220), err=%v", filepath.Base(p), rErr)
		}
	}
}

func TestMBBMihomoColdBootPausedThenResumeAndPauseUpdatesKernelFakeIPRoutes(t *testing.T) {
	origProbe := tunProbeFunc
	defer func() { tunProbeFunc = origProbe }()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }

	rt := newStatefulFakeIPRouteTable()
	setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_FAKE_VERSION", "v1.19.35")
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineMihomo
	ir.Meta.ProxyPaused = true
	ir.Meta.ProxyMode = schema.ModeDirect
	ir.Meta.PrePauseMode = schema.ModeRule
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Network.IPv6 = true
	ir.DNS.EnableFakeIP = true
	ir.DNS.FakeIPRange = "198.18.0.0/15"
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.11", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}

	// 1. Cold boot in paused/direct state: 0 Fake-IP routes may exist in kernel FIB.
	resBoot, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if err != nil || !resBoot.Success {
		t.Fatalf("paused cold boot failed: err=%v res=%+v", err, resBoot)
	}
	v4Boot, v6Boot := rt.Snapshot()
	if len(v4Boot) != 0 || len(v6Boot) != 0 {
		t.Fatalf("expected 0 Fake-IP routes on paused cold boot, got v4=%v v6=%v", v4Boot, v6Boot)
	}

	// 2. Resume to rule mode: MUST NOT shortcut via route-less in-place reload, and MUST install 198.18.0.0/15 + 198.18.0.0/16 + fc00::/18!
	irResume := mgr.GetIR()
	irResume.Meta.ProxyPaused = false
	irResume.Meta.ProxyMode = schema.ModeRule
	if err := mgr.UpdateIRWithErr(irResume); err != nil {
		t.Fatal(err)
	}
	resResume, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if err != nil || !resResume.Success || resResume.InPlaceReloaded {
		t.Fatalf("expected full MBB route transaction on resume (InPlaceReloaded=false), got err=%v res=%+v", err, resResume)
	}
	activeTunResume := mgr.GetActiveTunInterface()
	v4Resume, v6Resume := rt.Snapshot()
	if v4Resume["198.18.0.0/15"] != activeTunResume || v4Resume["198.18.0.0/16"] != activeTunResume || v6Resume["fc00::/18"] != activeTunResume {
		t.Fatalf("expected Fake-IP v4/v6 routes installed on %s after resume, got v4=%v v6=%v", activeTunResume, v4Resume, v6Resume)
	}
	pidResume := mgr.GetCurrentProcPID()

	// 2b. While active Fake-IP mode & FIB routes are unchanged, normal node refresh still uses zero-drop in-place reload.
	irNode := mgr.GetIR()
	irNode.Proxies[0].Server = "198.51.100.12"
	if err := mgr.UpdateIRWithErr(irNode); err != nil {
		t.Fatal(err)
	}
	resInPlace, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if err != nil || !resInPlace.Success || !resInPlace.InPlaceReloaded || mgr.GetCurrentProcPID() != pidResume {
		t.Fatalf("expected steady-state Mihomo 1.19.35 in-place reload to preserve PID %d: err=%v res=%+v", pidResume, err, resInPlace)
	}

	// 3. Pause back to direct passthrough: MUST run full route transaction and detach all Fake-IP routes from FIB!
	irPause := mgr.GetIR()
	irPause.Meta.ProxyPaused = true
	irPause.Meta.ProxyMode = schema.ModeDirect
	if err := mgr.UpdateIRWithErr(irPause); err != nil {
		t.Fatal(err)
	}
	resPause, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if err != nil || !resPause.Success || resPause.InPlaceReloaded {
		t.Fatalf("expected full MBB route detachment on pause (InPlaceReloaded=false), got err=%v res=%+v", err, resPause)
	}
	v4Pause, v6Pause := rt.Snapshot()
	if len(v4Pause) != 0 || len(v6Pause) != 0 {
		t.Fatalf("expected all Fake-IP routes detached after pausing proxy, got v4=%v v6=%v", v4Pause, v6Pause)
	}
}

func TestMBBDrainTimeoutWithoutConcurrentWritePreservesSavedPendingIRAndLKG(t *testing.T) {
	for _, serialMode := range []bool{false, true} {
		name := "parallel_shared_pool"
		if serialMode {
			name = "serial_low_ram"
		}
		t.Run(name, func(t *testing.T) {
			origProbe := tunProbeFunc
			origTotalRAM := detectTotalRAMMbFunc
			origAvailRAM := detectAvailableRAMMbFunc
			defer func() {
				tunProbeFunc = origProbe
				detectTotalRAMMbFunc = origTotalRAM
				detectAvailableRAMMbFunc = origAvailRAM
			}()
			tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
			if serialMode {
				detectTotalRAMMbFunc = func() int64 { return 256 }
				detectAvailableRAMMbFunc = func() int64 { return 128 }
			} else {
				detectTotalRAMMbFunc = func() int64 { return 2048 }
				detectAvailableRAMMbFunc = func() int64 { return 1536 }
			}

			rt := newStatefulFakeIPRouteTable()
			setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

			workDir := t.TempDir()
			setupFakeCoreBinaries(t, workDir)
			t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
			t.Setenv("CUBEX_DISABLE_MBB", "")
			t.Setenv("CUBEX_DISABLE_TUN", "")
			t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
			t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "110")

			dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
			clashBase := fmt.Sprintf("http://127.0.0.1:%d", clashPort)
			ir := schema.NewDefaultIR()
			ir.Meta.ActiveEngine = schema.EngineSingbox
			ir.Network.DNSPort = dnsPort
			ir.Network.MixedPort = mixedPort
			ir.Network.ClashAPIPort = clashPort
			ir.Proxies = []schema.ProxyNode{
				{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.20", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
			}
			schema.SyncAllStrategyGroups(ir)

			mgr := NewManager(workDir, ir.Clone())
			defer mgr.Stop()
			if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
				t.Fatal(err)
			}
			if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
				t.Fatal(err)
			}
			pidBefore := mgr.GetCurrentProcPID()
			layout := mgr.storageLayout()

			// Keep a live long-lived connection on the running slot.
			respHold, err := http.Post(clashBase+"/connections", "application/json", bytes.NewBufferString(`{"id":"long-lived-flow"}`))
			if err != nil {
				t.Fatal(err)
			}
			_ = respHold.Body.Close()

			// Save ONCE before reload (exact production ConfigApply sequence: UpdateIRWithErr -> SwitchEngine), with 0 concurrent writes during wait!
			savedIR := mgr.GetIR()
			savedIR.Proxies[0].Server = "198.51.100.99"
			if err := mgr.UpdateIRWithErr(savedIR); err != nil {
				t.Fatal(err)
			}
			savedVer := mgr.IRVersion()

			res, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
			if swErr == nil || res == nil || res.Success || res.RolledBack {
				t.Fatalf("expected busy drain timeout deferral (Success=false, RolledBack=false), got err=%v res=%+v", swErr, res)
			}
			if mgr.GetCurrentProcPID() != pidBefore || mgr.GetLifecycleState() != LifecycleRunning {
				t.Fatalf("expected active core PID %d to continue running uninterrupted, got pid=%d state=%s",
					pidBefore, mgr.GetCurrentProcPID(), mgr.GetLifecycleState())
			}
			// Pending saved IR MUST remain intact in memory and on disk config.ir.json!
			if got := mgr.GetIR().Proxies[0].Server; got != "198.51.100.99" {
				t.Fatalf("drain deferral erased saved pending IR in memory: got %q, want 198.51.100.99", got)
			}
			if mgr.IRVersion() != savedVer {
				t.Fatalf("expected saved IRVersion %d preserved, got %d", savedVer, mgr.IRVersion())
			}
			diskRaw, err := os.ReadFile(filepath.Join(layout.DataDir, "config.ir.json"))
			if err != nil || !strings.Contains(string(diskRaw), "198.51.100.99") {
				t.Fatalf("drain deferral overwrote disk config.ir.json (expected 198.51.100.99): err=%v", err)
			}
			// Runtime snapshot and LKG MUST remain on the actually running 198.51.100.20 configuration!
			if gotRT := mgr.GetRuntimeIR().Proxies[0].Server; gotRT != "198.51.100.20" {
				t.Fatalf("expected runtime IR to stay on running 198.51.100.20, got %q", gotRT)
			}
			lkgRaw, err := os.ReadFile(filepath.Join(layout.DataDir, "config.last-known-good.json"))
			if err != nil || !strings.Contains(string(lkgRaw), "198.51.100.20") {
				t.Fatalf("expected LKG file to stay on 198.51.100.20, err=%v", err)
			}
		})
	}
}

func TestMBBSerialRouteIsolationCompoundDeleteAndRestoreFailureEntersDegraded(t *testing.T) {
	origProbe := tunProbeFunc
	origTotalRAM := detectTotalRAMMbFunc
	origAvailRAM := detectAvailableRAMMbFunc
	defer func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotalRAM
		detectAvailableRAMMbFunc = origAvailRAM
	}()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
	detectTotalRAMMbFunc = func() int64 { return 256 }
	detectAvailableRAMMbFunc = func() int64 { return 128 }

	rt := newStatefulFakeIPRouteTable()
	setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "")
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "600")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.30", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatal(err)
	}
	oldTun := mgr.GetActiveTunInterface()
	v4Before, _ := rt.Snapshot()
	if v4Before["198.19.0.0/16"] != oldTun || v4Before["198.18.0.0/15"] != oldTun {
		t.Fatalf("expected initial routes 198.19.0.0/16 and 198.18.0.0/15 on %s, got %v", oldTun, v4Before)
	}

	// Inject compound fault: 1st delete (198.19.0.0/16) succeeds, 2nd delete (198.18.0.0/15) fails,
	// AND restoring the 1st prefix (route replace 198.19.0.0/16) also fails!
	rt.SetFailInjector(func(cmd string) error {
		if cmd == "route del 198.18.0.0/15 dev "+oldTun {
			return fmt.Errorf("synthetic second delete failure on supernet")
		}
		if cmd == "route replace 198.19.0.0/16 dev "+oldTun {
			return fmt.Errorf("synthetic first prefix restore failure")
		}
		return nil
	})

	nextIR := mgr.GetIR()
	nextIR.Proxies[0].Server = "198.51.100.31"
	if err := mgr.UpdateIRWithErr(nextIR); err != nil {
		t.Fatal(err)
	}
	res, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
	rt.SetFailInjector(nil)

	if swErr == nil || res == nil || res.Success {
		t.Fatalf("expected compound route isolation/restore failure to fail switch, got err=%v res=%+v", swErr, res)
	}
	if res.RolledBack || res.LifecycleState != LifecycleDegraded || mgr.GetLifecycleState() != LifecycleDegraded {
		t.Fatalf("expected unrecovered outgoing pool route to enter LifecycleDegraded with RolledBack=false, got res=%+v state=%s",
			res, mgr.GetLifecycleState())
	}
	if !strings.Contains(swErr.Error(), "second delete failure") || !strings.Contains(swErr.Error(), "first prefix restore failure") {
		t.Fatalf("expected error to surface both delete and restore failures, got: %v", swErr)
	}
}

func newRebindTestManager(t *testing.T) *Manager {
	origProbe := tunProbeFunc
	origTotalRAM := detectTotalRAMMbFunc
	origAvailRAM := detectAvailableRAMMbFunc
	t.Cleanup(func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotalRAM
		detectAvailableRAMMbFunc = origAvailRAM
	})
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
	t.Setenv("CUBEX_MBB_DRAIN_SEC", "15")

	dnsPort1, mixedPort1, clashPort1 := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort1
	ir.Network.MixedPort = mixedPort1
	ir.Network.ClashAPIPort = clashPort1
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.40", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	t.Cleanup(func() { mgr.Stop() })
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatal(err)
	}

	// Open a continuously streaming Mixed TCP session across both operations!
	return mgr
}

func TestMBBDeferredDNSRetainsSavedConfig(t *testing.T) {
	mgr := newRebindTestManager(t)
	d := mgr.currentFrontDispatcher()
	d.mu.Lock()
	session := d.dnsUDPSess
	session.incJob()
	d.mu.Unlock()
	defer session.decJob()
	next := mgr.GetIR()
	want := !next.Network.AllowLAN
	next.Network.AllowLAN = want
	if err := mgr.UpdateIRWithErr(next); err != nil {
		t.Fatal(err)
	}
	res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if !errors.Is(err, ErrDNSRebindDeferred) {
		t.Fatalf("want deferred, got %v", err)
	}
	if res.RolledBack || mgr.GetIR().Network.AllowLAN != want || mgr.GetRuntimeIR().Network.AllowLAN == want {
		t.Fatalf("defer lost pending config or changed live state, rollback=%v", res.RolledBack)
	}
	b, err := os.ReadFile(filepath.Join(mgr.storageLayout().DataDir, "config.ir.json"))
	var stored schema.ConfigIR
	if err != nil || json.Unmarshal(b, &stored) != nil || stored.Network.AllowLAN != want {
		t.Fatal("lost pending disk config")
	}
}

func TestMBBLiveMixedStreamSurvivesDNSPortChangeAndFailedMixedPortRebind(t *testing.T) {
	mgr := newRebindTestManager(t)
	mixedPort1 := mgr.GetIR().Network.MixedPort
	streamConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort1), time.Second)
	if err != nil {
		t.Fatalf("dial MixedPort: %v", err)
	}
	defer streamConn.Close()

	stopStream := make(chan struct{})
	streamErrCh := make(chan error, 1)
	var chunksVerified atomic.Int64
	go func() {
		buf := make([]byte, 64)
		for seq := 0; ; seq++ {
			select {
			case <-stopStream:
				streamErrCh <- nil
				return
			default:
			}
			msg := fmt.Sprintf("STREAM-CHUNK-%05d\n", seq)
			_ = streamConn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			if _, wErr := streamConn.Write([]byte(msg)); wErr != nil {
				streamErrCh <- fmt.Errorf("stream write #%d failed: %w", seq, wErr)
				return
			}
			if _, rErr := io.ReadFull(streamConn, buf[:len(msg)]); rErr != nil {
				streamErrCh <- fmt.Errorf("stream read #%d failed: %w", seq, rErr)
				return
			}
			if string(buf[:len(msg)]) != msg {
				streamErrCh <- fmt.Errorf("stream echo mismatch #%d: got %q, want %q", seq, string(buf[:len(msg)]), msg)
				return
			}
			chunksVerified.Add(1)
			time.Sleep(8 * time.Millisecond)
		}
	}()

	for chunksVerified.Load() < 3 {
		time.Sleep(5 * time.Millisecond)
	}

	// 1. Change ONLY DNSPort while Mixed TCP session is actively transferring bytes (cross-core MBB sing-box -> Mihomo).
	dnsPort2, _, _ := reserveDispatcherPorts(t)
	irDNS := mgr.GetIR()
	irDNS.Network.DNSPort = dnsPort2
	if err := mgr.UpdateIRWithErr(irDNS); err != nil {
		close(stopStream)
		t.Fatal(err)
	}
	beforeDNSChunks := chunksVerified.Load()
	resDNS, errDNS := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if errDNS != nil || resDNS == nil || !resDNS.Success {
		close(stopStream)
		t.Fatalf("expected DNS-only port change to succeed lossless: err=%v res=%+v", errDNS, resDNS)
	}
	if !probeInternalDNS(fmt.Sprintf("127.0.0.1:%d", dnsPort2), 500*time.Millisecond) {
		close(stopStream)
		t.Fatalf("expected new DNSPort %d to answer UDP DNS queries", dnsPort2)
	}

	// 2. Attempt to change MixedPort to an already occupied port while the existing Mixed stream is STILL transferring!
	blocker, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		close(stopStream)
		t.Fatal(err)
	}
	defer blocker.Close()
	occupiedPort := blocker.Addr().(*net.TCPAddr).Port
	if loBlocker, lErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", occupiedPort)); lErr == nil {
		defer loBlocker.Close()
	}

	irOccupied := mgr.GetIR()
	irOccupied.Network.MixedPort = occupiedPort
	if err := mgr.UpdateIRWithErr(irOccupied); err != nil {
		close(stopStream)
		t.Fatal(err)
	}
	resFail, errFail := runMBBSwitchForPlatformTest(mgr, schema.EngineMihomo)
	if errFail == nil || resFail == nil || resFail.Success {
		close(stopStream)
		t.Fatalf("expected occupied MixedPort %d rebind to fail cleanly, got err=%v res=%+v", occupiedPort, errFail, resFail)
	}

	// Let the continuous Mixed stream transfer several more chunks after both operations, then verify 0 errors!
	targetChunks := beforeDNSChunks + 6
	deadline := time.Now().Add(2 * time.Second)
	for chunksVerified.Load() < targetChunks && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	close(stopStream)
	if sErr := <-streamErrCh; sErr != nil {
		t.Fatalf("live Mixed TCP session dropped or corrupted across DNS rebind / failed MixedPort rebind: %v", sErr)
	}
	if chunksVerified.Load() < targetChunks {
		t.Fatalf("expected continuous Mixed stream to advance to >=%d chunks, got %d", targetChunks, chunksVerified.Load())
	}
}

func TestMBBRollbackHandlesOccupiedOldListenerAndTotalListenerFailure(t *testing.T) {
	t.Run("old_listener_occupied_keeps_surviving_listener_and_reports_degraded", func(t *testing.T) {
		origProbe := tunProbeFunc
		origTotalRAM := detectTotalRAMMbFunc
		origAvailRAM := detectAvailableRAMMbFunc
		defer func() {
			tunProbeFunc = origProbe
			detectTotalRAMMbFunc = origTotalRAM
			detectAvailableRAMMbFunc = origAvailRAM
		}()
		tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
		detectTotalRAMMbFunc = func() int64 { return 256 }
		detectAvailableRAMMbFunc = func() int64 { return 128 }

		rt := newStatefulFakeIPRouteTable()
		setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

		workDir := t.TempDir()
		setupFakeCoreBinaries(t, workDir)
		t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
		t.Setenv("CUBEX_FAKE_FAIL_CANDIDATE_SERVER", "198.51.100.59")
		t.Setenv("CUBEX_DISABLE_MBB", "")
		t.Setenv("CUBEX_DISABLE_TUN", "")

		dnsPort1, mixedPort1, clashPort1 := reserveDispatcherPorts(t)
		ir := schema.NewDefaultIR()
		ir.Meta.ActiveEngine = schema.EngineSingbox
		ir.Network.AllowLAN = false
		ir.Network.DNSPort = dnsPort1
		ir.Network.MixedPort = mixedPort1
		ir.Network.ClashAPIPort = clashPort1
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.50", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		}
		schema.SyncAllStrategyGroups(ir)

		mgr := NewManager(workDir, ir.Clone())
		defer mgr.Stop()
		if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
			t.Fatal(err)
		}
		if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
			t.Fatal(err)
		}

		// Grab old mixedPort1 immediately once serial rebind releases it so rollbackMBBLocked cannot re-bind mixedPort1!
		_, mixedPort2, _ := reserveDispatcherPorts(t)
		stopGrabber := make(chan struct{})
		var grabbedLn net.Listener
		var grabMu sync.Mutex
		go func() {
			for {
				select {
				case <-stopGrabber:
					return
				default:
				}
				if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort1)); err == nil {
					grabMu.Lock()
					grabbedLn = ln
					grabMu.Unlock()
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
		defer func() {
			close(stopGrabber)
			grabMu.Lock()
			if grabbedLn != nil {
				_ = grabbedLn.Close()
			}
			grabMu.Unlock()
		}()

		badIR := mgr.GetIR()
		badIR.Network.MixedPort = mixedPort2
		badIR.Proxies[0].Server = "198.51.100.59"
		if err := mgr.UpdateIRWithErr(badIR); err != nil {
			t.Fatal(err)
		}
		res, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		if swErr == nil || res == nil || res.Success {
			t.Fatalf("expected candidate startup failure, got err=%v res=%+v", swErr, res)
		}
		if res.RolledBack || res.LifecycleState != LifecycleDegraded || mgr.GetLifecycleState() != LifecycleDegraded {
			t.Fatalf("expected occupied old port during rollback to report LifecycleDegraded & RolledBack=false, got res=%+v state=%s",
				res, mgr.GetLifecycleState())
		}
		if !mgr.IsCoreReady() || !strings.Contains(res.ErrorMessage, strconv.Itoa(mixedPort2)) {
			t.Fatalf("expected recovered core reachable on surviving listener %d and reported in ErrorMessage=%q (ready=%v)",
				mixedPort2, res.ErrorMessage, mgr.IsCoreReady())
		}
		// Verify recovered core actually answers traffic on the surviving mixedPort2 listener!
		cSurv, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort2), time.Second)
		if err != nil {
			t.Fatalf("expected surviving listener %d reachable: %v", mixedPort2, err)
		}
		_ = cSurv.SetDeadline(time.Now().Add(time.Second))
		_, _ = cSurv.Write([]byte("IDENT\n"))
		reply := make([]byte, 32)
		n, rErr := cSurv.Read(reply)
		_ = cSurv.Close()
		if rErr != nil || !strings.HasPrefix(string(reply[:n]), "PID=") {
			t.Fatalf("expected recovered core response on surviving listener %d, got n=%d err=%v reply=%q",
				mixedPort2, n, rErr, string(reply[:n]))
		}
	})

	t.Run("both_listener_sets_unavailable_marks_core_not_ready_without_orphan", func(t *testing.T) {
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
		ir.Network.DNSPort = dnsPort1
		ir.Network.MixedPort = mixedPort1
		ir.Network.ClashAPIPort = clashPort1
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.60", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		}
		schema.SyncAllStrategyGroups(ir)

		mgr := NewManager(workDir, ir.Clone())
		defer mgr.Stop()

		// Occupy mixedPort1 while FrontDispatcher is nil so rollbackMBBLocked has 0 active external listeners!
		blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort1))
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Close()

		mgr.mu.Lock()
		outcome, detail := mgr.rollbackMBBLocked(schema.EngineSingbox, "a", mgr.storageLayout().EtcDir, mgr.storageLayout(), nil, nil, false)
		if outcome != mbbRollbackFailed {
			mgr.mu.Unlock()
			t.Fatalf("expected mbbRollbackFailed when no external listener can bind, got outcome=%v detail=%q", outcome, detail)
		}
		_ = mgr.markAllCoresDownLocked(detail)
		mgr.mu.Unlock()

		if mgr.IsCoreReady() || mgr.GetCurrentProcPID() != 0 || mgr.GetLifecycleState() != LifecycleDegraded {
			t.Fatalf("expected coreReady=false, PID=0, state=degraded when all listeners failed, got ready=%v pid=%d state=%s",
				mgr.IsCoreReady(), mgr.GetCurrentProcPID(), mgr.GetLifecycleState())
		}
	})
}

func TestSupervisorProbesPublishedRuntimeSnapshotAcrossPendingRollbackAndDegradedTakeover(t *testing.T) {
	t.Run("serial_rollback_with_pending_secret_and_port_change_does_not_false_failover", func(t *testing.T) {
		origProbe := tunProbeFunc
		origTotalRAM := detectTotalRAMMbFunc
		origAvailRAM := detectAvailableRAMMbFunc
		defer func() {
			tunProbeFunc = origProbe
			detectTotalRAMMbFunc = origTotalRAM
			detectAvailableRAMMbFunc = origAvailRAM
		}()
		tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
		detectTotalRAMMbFunc = func() int64 { return 256 }
		detectAvailableRAMMbFunc = func() int64 { return 128 }

		rt := newStatefulFakeIPRouteTable()
		setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

		workDir := t.TempDir()
		setupFakeCoreBinaries(t, workDir)
		t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
		t.Setenv("CUBEX_FAKE_ENFORCE_SECRET", "1")
		t.Setenv("CUBEX_FAKE_FAIL_CANDIDATE_SERVER", "198.51.100.79")
		t.Setenv("CUBEX_DISABLE_MBB", "")
		t.Setenv("CUBEX_DISABLE_TUN", "")
		t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
		t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2000")

		dnsPort1, mixedPort1, clashPort1 := reserveDispatcherPorts(t)
		clashBase1 := fmt.Sprintf("http://127.0.0.1:%d", clashPort1)
		ir := schema.NewDefaultIR()
		ir.Meta.ActiveEngine = schema.EngineSingbox
		ir.Network.AllowLAN = false
		ir.Network.DNSPort = dnsPort1
		ir.Network.MixedPort = mixedPort1
		ir.Network.ClashAPIPort = clashPort1
		ir.Network.ClashSecret = "runtime-secret-v1"
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.70", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		}
		schema.SyncAllStrategyGroups(ir)

		mgr := NewManager(workDir, ir.Clone())
		defer mgr.Stop()
		if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
			t.Fatal(err)
		}
		if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
			t.Fatal(err)
		}

		// Hold flow during serial drain wait, then concurrently update ClashSecret + MixedPort + failing candidate server!
		reqHold, _ := http.NewRequest(http.MethodPost, clashBase1+"/connections", bytes.NewBufferString(`{"id":"sup-rb-flow"}`))
		reqHold.Header.Set("Authorization", "Bearer runtime-secret-v1")
		if respHold, hErr := mgr.httpClient.Do(reqHold); hErr == nil && respHold != nil {
			_ = respHold.Body.Close()
		} else {
			t.Fatalf("seed connection failed: %v", hErr)
		}

		irV1 := mgr.GetIR()
		irV1.Proxies[0].Server = "198.51.100.71"
		if err := mgr.UpdateIRWithErr(irV1); err != nil {
			t.Fatal(err)
		}
		doneCh := make(chan *SwitchResult, 1)
		go func() {
			r, _ := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
			doneCh <- r
		}()

		time.Sleep(55 * time.Millisecond)
		_, mixedPort2, _ := reserveDispatcherPorts(t)
		irV2 := irV1.Clone()
		irV2.Network.ClashSecret = "pending-secret-v2"
		irV2.Network.MixedPort = mixedPort2
		irV2.Proxies[0].Server = "198.51.100.79"
		if err := mgr.UpdateIRWithErr(irV2); err != nil {
			t.Fatal(err)
		}

		delReq, _ := http.NewRequest(http.MethodDelete, clashBase1+"/connections", nil)
		delReq.Header.Set("Authorization", "Bearer runtime-secret-v1")
		if delResp, dErr := mgr.httpClient.Do(delReq); dErr == nil && delResp != nil {
			_ = delResp.Body.Close()
		}
		resRB := <-doneCh
		if resRB == nil || !resRB.RolledBack || !mgr.IsCoreReady() {
			t.Fatalf("expected clean rollback to LKG core: res=%+v ready=%v", resRB, mgr.IsCoreReady())
		}
		if mgr.GetIR().Network.ClashSecret != "pending-secret-v2" || mgr.GetIR().Network.MixedPort != mixedPort2 {
			t.Fatalf("expected pending IR preserved in GetIR(), got %+v", mgr.GetIR().Network)
		}

		// Clear grace deadline and run real Supervisor probe ticks: MUST probe runtime-secret-v1 & mixedPort1 with 0 crashes!
		mgr.SetSwitchingGraceDeadline(time.Time{})
		pidRB := mgr.GetCurrentProcPID()
		var hc int
		for i := 0; i < 3; i++ {
			cont, probed, alive := mgr.runSupervisorProbeTick(&hc)
			if !cont || !probed || !alive {
				t.Fatalf("supervisor probe tick #%d falsely marked rolled-back core unhealthy: cont=%v probed=%v alive=%v",
					i+1, cont, probed, alive)
			}
		}
		if mgr.GetCurrentProcPID() != pidRB || mgr.GetActiveEngine() != schema.EngineSingbox {
			t.Fatalf("supervisor triggered false failover! pid=%d (want %d) engine=%s",
				mgr.GetCurrentProcPID(), pidRB, mgr.GetActiveEngine())
		}
	})

	t.Run("degraded_candidate_takeover_with_new_clash_port_updates_supervisor_probe_target", func(t *testing.T) {
		origProbe := tunProbeFunc
		origTotalRAM := detectTotalRAMMbFunc
		origAvailRAM := detectAvailableRAMMbFunc
		origQuery := slotActiveConnsQueryFunc
		defer func() {
			tunProbeFunc = origProbe
			detectTotalRAMMbFunc = origTotalRAM
			detectAvailableRAMMbFunc = origAvailRAM
			slotActiveConnsQueryFunc = origQuery
		}()
		tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
		detectTotalRAMMbFunc = func() int64 { return 2048 }
		detectAvailableRAMMbFunc = func() int64 { return 1536 }

		rt := newStatefulFakeIPRouteTable()
		setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

		workDir := t.TempDir()
		setupFakeCoreBinaries(t, workDir)
		t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
		t.Setenv("CUBEX_FAKE_ENFORCE_SECRET", "1")
		t.Setenv("CUBEX_DISABLE_MBB", "")
		t.Setenv("CUBEX_DISABLE_TUN", "")

		dnsPort1, mixedPort1, clashPort1 := reserveDispatcherPorts(t)
		ir := schema.NewDefaultIR()
		ir.Meta.ActiveEngine = schema.EngineSingbox
		ir.Network.AllowLAN = false
		ir.Network.DNSPort = dnsPort1
		ir.Network.MixedPort = mixedPort1
		ir.Network.ClashAPIPort = clashPort1
		ir.Network.ClashSecret = "cand-secret-v1"
		ir.Proxies = []schema.ProxyNode{
			{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.80", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
		}
		schema.SyncAllStrategyGroups(ir)

		mgr := NewManager(workDir, ir.Clone())
		defer mgr.Stop()
		if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
			t.Fatal(err)
		}
		if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
			t.Fatal(err)
		}
		oldTun := mgr.GetActiveTunInterface()

		// Trigger degraded candidate takeover: idle before FIB install, late connection on post-FIB check,
		// and reverse route restore back to oldTun fails!
		var postRouteCheck atomic.Bool
		slotActiveConnsQueryFunc = func(clashURL, clashSecret string, timeout time.Duration) (int, slotConnProbeState, error) {
			if postRouteCheck.Load() {
				return 1, slotConnActive, nil
			}
			return 0, slotConnIdle, nil
		}
		rt.SetFailInjector(func(cmd string) error {
			if strings.HasSuffix(cmd, "dev "+oldTun) && strings.HasPrefix(cmd, "route replace ") {
				return fmt.Errorf("synthetic reverse route restore failure to %s", oldTun)
			}
			if strings.HasPrefix(cmd, "route replace 198.19.0.0/16 dev ") && !strings.HasSuffix(cmd, "dev "+oldTun) {
				postRouteCheck.Store(true)
			}
			return nil
		})

		_, _, clashPort2 := reserveDispatcherPorts(t)
		candIR := mgr.GetIR()
		candIR.Network.ClashAPIPort = clashPort2
		candIR.Network.ClashSecret = "cand-secret-v2"
		candIR.Proxies[0].Server = "198.51.100.81"
		if err := mgr.UpdateIRWithErr(candIR); err != nil {
			t.Fatal(err)
		}

		res, swErr := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		rt.SetFailInjector(nil)
		if swErr == nil || res == nil || res.LifecycleState != LifecycleDegraded || !mgr.IsCoreReady() {
			t.Fatalf("expected degraded candidate takeover, got err=%v res=%+v ready=%v", swErr, res, mgr.IsCoreReady())
		}
		if mgr.GetRuntimeIR().Network.ClashAPIPort != clashPort2 || mgr.GetRuntimeIR().Network.ClashSecret != "cand-secret-v2" {
			t.Fatalf("expected runtime IR updated to candidate ClashAPIPort=%d & secret, got %+v",
				clashPort2, mgr.GetRuntimeIR().Network)
		}

		mgr.SetSwitchingGraceDeadline(time.Time{})
		pidCand := mgr.GetCurrentProcPID()
		var hc int
		cont, probed, alive := mgr.runSupervisorProbeTick(&hc)
		if !cont || !probed || !alive || mgr.GetCurrentProcPID() != pidCand {
			t.Fatalf("supervisor failed probing degraded candidate on new ClashAPIPort %d: cont=%v probed=%v alive=%v pid=%d (want %d)",
				clashPort2, cont, probed, alive, mgr.GetCurrentProcPID(), pidCand)
		}
	})
}

func TestMBBEstablishedSilentDataTCPDrainedBeforeStoppingOldSlot(t *testing.T) {
	origProbe := tunProbeFunc
	origTotalRAM := detectTotalRAMMbFunc
	origAvailRAM := detectAvailableRAMMbFunc
	defer func() {
		tunProbeFunc = origProbe
		detectTotalRAMMbFunc = origTotalRAM
		detectAvailableRAMMbFunc = origAvailRAM
	}()
	tunProbeFunc = func() (bool, string) { return true, "mock tun ok" }
	detectTotalRAMMbFunc = func() int64 { return 2048 }
	detectAvailableRAMMbFunc = func() int64 { return 1536 }

	rt := newStatefulFakeIPRouteTable()
	setEngineLinuxRouteHooksForTest(t, rt.RunCmd, rt.RunOutput, nil)

	workDir := t.TempDir()
	setupFakeCoreBinaries(t, workDir)
	t.Setenv("CUBEX_ENGINE_TEST_HELPER", "1")
	t.Setenv("CUBEX_DISABLE_MBB", "")
	t.Setenv("CUBEX_DISABLE_TUN", "")
	t.Setenv("CUBEX_MBB_SHARED_POLL_MS", "20")
	t.Setenv("CUBEX_MBB_SHARED_DRAIN_MS", "2500")

	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Meta.ActiveEngine = schema.EngineSingbox
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "[ProviderA] SG-01", Type: "ss", Server: "198.51.100.90", Port: 8388, Cipher: "aes-128-gcm", Password: "pw1"},
	}
	schema.SyncAllStrategyGroups(ir)

	mgr := NewManager(workDir, ir.Clone())
	defer mgr.Stop()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatal(err)
	}
	if res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox); err != nil || !res.Success {
		t.Fatal(err)
	}
	pidOld := mgr.GetCurrentProcPID()
	mgr.mbbMu.Lock()
	oldSlot := mgr.activeSlot
	mgr.mbbMu.Unlock()
	oldDNSUp, oldMixedUp := slotDataUpstreamAddrs(oldSlot)
	disp := mgr.currentFrontDispatcher()

	// Establish BOTH a Mixed TCP connection AND a DNS-TCP connection BEFORE sending any payload bytes!
	// Core /connections is empty [] and InFlightDataDials() drops back to 0 once net.DialTimeout returns.
	mixedConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer mixedConn.Close()
	dnsTCPConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", dnsPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer dnsTCPConn.Close()

	waitDeadline := time.Now().Add(time.Second)
	for time.Now().Before(waitDeadline) && (disp.ActiveDataConnsForUpstreams(oldDNSUp, oldMixedUp) < 2 || disp.InFlightDataDials() != 0) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := disp.ActiveDataConnsForUpstreams(oldDNSUp, oldMixedUp); got != 2 {
		t.Fatalf("expected 2 established upstream data connections tracked on %s, got %d", oldSlot, got)
	}

	nextIR := mgr.GetIR()
	nextIR.Proxies[0].Server = "198.51.100.91"
	if err := mgr.UpdateIRWithErr(nextIR); err != nil {
		t.Fatal(err)
	}
	swDone := make(chan error, 1)
	go func() {
		_, e := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
		swDone <- e
	}()

	// Wait well into the shared-pool drain phase while keeping both TCP sockets silent: switch MUST NOT stop oldProc!
	time.Sleep(180 * time.Millisecond)
	select {
	case earlyErr := <-swDone:
		t.Fatalf("SwitchEngine completed prematurely while established silent TCP sessions were open (err=%v)", earlyErr)
	default:
	}

	// Now send delayed first requests over BOTH established sockets: both MUST be served by oldProc (pidOld)!
	wantPrefix := fmt.Sprintf("PID=%d\n", pidOld)
	for name, c := range map[string]net.Conn{"mixed": mixedConn, "dns-tcp": dnsTCPConn} {
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, wErr := c.Write([]byte("IDENT\n")); wErr != nil {
			t.Fatalf("%s delayed write failed: %v", name, wErr)
		}
		buf := make([]byte, len(wantPrefix))
		if _, rErr := io.ReadFull(c, buf); rErr != nil {
			t.Fatalf("%s delayed read failed: %v", name, rErr)
		}
		if string(buf) != wantPrefix {
			t.Fatalf("%s served by wrong process: got %q, want %q", name, string(buf), wantPrefix)
		}
		_ = c.Close()
	}

	select {
	case swErr := <-swDone:
		if swErr != nil {
			t.Fatalf("expected SwitchEngine to complete once silent TCP sessions drained and closed: %v", swErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for SwitchEngine to complete after closing silent TCP sessions")
	}
	if mgr.GetCurrentProcPID() == pidOld {
		t.Fatalf("expected new core PID after drain completion, still on %d", pidOld)
	}
}

func TestSlotReloadRejectsUnfrontedPorts(t *testing.T) {
	prev := schema.NewDefaultIR()
	if !canMihomoReloadInPlaceConfigForSlot(prev, prev.Clone(), true) {
		t.Fatal("baseline rejected")
	}
	for i := 0; i < 2; i++ {
		next := prev.Clone()
		if i == 0 {
			next.Network.RedirPort++
		} else {
			next.Network.TProxyPort++
		}
		if canMihomoReloadInPlaceConfigForSlot(prev, next, true) {
			t.Fatalf("accepted unfronted port change %d", i)
		}
	}
}

func TestRebindDeferredAsOldSlotExits(t *testing.T) {
	for _, tc := range []struct {
		mem   int64
		phase string
	}{{256, "bind"}, {4096, "bind"}, {256, "restore"}, {256, "isolate"}, {256, "fatal"}, {256, "live-fatal"}, {256, "live-deferred"}} {
		mem := tc.mem
		live := strings.HasPrefix(tc.phase, "live-")
		fatal := strings.HasSuffix(tc.phase, "fatal")
		t.Run(fmt.Sprintf("ram%d/%s", mem, tc.phase), func(t *testing.T) {
			mgr := newRebindTestManager(t)
			detectTotalRAMMbFunc = func() int64 { return mem }
			detectAvailableRAMMbFunc = func() int64 { return mem / 2 }
			mgr.mu.RLock()
			proc, done := mgr.currentProc, mgr.procDone
			mgr.mu.RUnlock()
			d := mgr.currentFrontDispatcher()
			old := mgr.GetRuntimeIR().Network.DNSPort
			next := mgr.GetIR()
			next.Network.DNSPort, _, _ = reserveDispatcherPorts(t)
			if err := mgr.UpdateIRWithErr(next); err != nil {
				t.Fatal(err)
			}
			kill := func() error {
				if err := proc.Kill(); err != nil {
					return err
				}
				select {
				case <-done:
					return nil
				case <-time.After(3 * time.Second):
					return fmt.Errorf("exit not observed")
				}
			}
			var armed, injected, pausedDuringRollback atomic.Bool
			if tc.phase == "isolate" {
				mgr.setSharedPreRouteHook(func() { armed.Store(true) })
				defer mgr.setSharedPreRouteHook(nil)
			}
			if tc.phase != "bind" {
				conntrackExecMu.Lock()
				saved := ipRouteOutputRunner
				ipRouteOutputRunner = func(args ...string) (string, error) {
					if armed.Load() && mgr.corePID.Load() == int64(proc.Pid) {
						if injected.CompareAndSwap(false, true) && !live {
							if err := kill(); err != nil {
								return "", err
							}
						}
						return "", fmt.Errorf("outgoing link vanished during %s", tc.phase)
					}
					if injected.Load() && (d.IsDataAdmissionPaused() || d.fallbackBuffering.Load()) {
						pausedDuringRollback.Store(true)
					}
					return saved(args...)
				}
				conntrackExecMu.Unlock()
			}
			d.mu.Lock()
			d.listenUDPFunc = func(network string, addr *net.UDPAddr) (*net.UDPConn, error) {
				if addr.Port != next.Network.DNSPort {
					return net.ListenUDP(network, addr)
				}
				if fatal {
					armed.Store(true)
					return nil, errors.New("invalid listener config")
				}
				if tc.phase == "restore" || live {
					armed.Store(true)
				} else if err := kill(); err != nil {
					return nil, err
				}
				return nil, ErrDNSRebindDeferred
			}
			d.mu.Unlock()
			res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
			if tc.phase != "bind" && (!injected.Load() || err == nil || !strings.Contains(err.Error(), "outgoing link vanished")) {
				t.Fatalf("route failure not propagated: %v", err)
			}
			if pausedDuringRollback.Load() {
				t.Error("dispatcher still paused during route rollback")
			}
			if !fatal && tc.phase != "isolate" && !errors.Is(err, ErrDNSRebindDeferred) {
				t.Fatal("lost deferred error")
			}
			if live {
				if res == nil || res.Success || res.RolledBack || res.LifecycleState != LifecycleDegraded || !mgr.IsCoreReady() || mgr.GetCurrentProcPID() != proc.Pid {
					t.Fatalf("expected degraded live slot, err=%v result=%+v", err, res)
				}
			} else if res == nil || res.Success || !res.RolledBack || !mgr.IsCoreReady() || mgr.GetCurrentProcPID() <= 1 || mgr.GetCurrentProcPID() == proc.Pid {
				t.Fatalf("expected old slot recovery, err=%v result=%+v", err, res)
			}
			want := next.Network.DNSPort
			if fatal {
				if !strings.Contains(err.Error(), "invalid listener config") {
					t.Fatal("lost rebind error")
				}
				want = old
			}
			if mgr.GetIR().Network.DNSPort != want || mgr.GetRuntimeIR().Network.DNSPort != old {
				t.Fatal("unexpected saved or runtime DNS port")
			}
			b, e := os.ReadFile(filepath.Join(mgr.storageLayout().DataDir, "config.ir.json"))
			var saved schema.ConfigIR
			if e != nil || json.Unmarshal(b, &saved) != nil || saved.Network.DNSPort != want {
				t.Fatal("unexpected DNS configuration on disk")
			}
		})
	}
}

func TestExitedSlotAfterRouteInstallDoesNotRestoreDeadTun(t *testing.T) {
	mgr := newRebindTestManager(t)
	oldTun := mgr.GetActiveTunInterface()
	mgr.mu.RLock()
	proc, done := mgr.currentProc, mgr.procDone
	mgr.mu.RUnlock()
	origQuery := slotActiveConnsQueryFunc
	var installed, exited, restored atomic.Bool
	conntrackExecMu.Lock()
	origCmd := ipRouteCmdRunner
	ipRouteCmdRunner = func(args ...string) error {
		cmd := strings.Join(args, " ")
		if strings.HasPrefix(cmd, "route replace ") {
			if strings.HasSuffix(cmd, "dev "+oldTun) {
				if exited.Load() {
					restored.Store(true)
				}
			} else {
				installed.Store(true)
			}
		}
		return origCmd(args...)
	}
	conntrackExecMu.Unlock()
	slotActiveConnsQueryFunc = func(url, token string, timeout time.Duration) (int, slotConnProbeState, error) {
		if installed.Load() && exited.CompareAndSwap(false, true) {
			if err := proc.Kill(); err != nil {
				return 0, slotConnUnknown, err
			}
			select {
			case <-done:
				return 0, slotConnUnknown, os.ErrProcessDone
			case <-time.After(3 * time.Second):
				return 0, slotConnUnknown, fmt.Errorf("exit not observed")
			}
		}
		return origQuery(url, token, timeout)
	}
	defer func() { slotActiveConnsQueryFunc = origQuery }()
	res, err := runMBBSwitchForPlatformTest(mgr, schema.EngineSingbox)
	if err != nil || res == nil || !res.Success || !exited.Load() || restored.Load() || !mgr.IsCoreReady() || mgr.GetCurrentProcPID() <= 1 || mgr.GetCurrentProcPID() == proc.Pid || mgr.GetActiveTunInterface() == oldTun {
		t.Fatalf("post-install exit: err=%v exited=%v dead route restored=%v result=%+v", err, exited.Load(), restored.Load(), res)
	}
}
