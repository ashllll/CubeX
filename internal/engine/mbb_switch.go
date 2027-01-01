package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zyeyefyass/CubeX/internal/clashapi"
	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/netenv"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/perf"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

func ipBin() string {
	if p, ok := netenv.FindHostBinary("ip"); ok {
		return p
	}
	return "ip"
}

func conntrackBin() string {
	if p, ok := netenv.FindHostBinary("conntrack"); ok {
		return p
	}
	return "conntrack"
}

var ipRouteCmdRunner = func(args ...string) error {
	return exec.Command(ipBin(), args...).Run()
}

var ipRouteOutputRunner = func(args ...string) (string, error) {
	out, err := exec.Command(ipBin(), args...).CombinedOutput()
	return string(out), err
}

var mbbRouteGOOS = runtime.GOOS

var (
	detectTotalRAMMbFunc     = perf.DetectTotalRAMMb
	detectAvailableRAMMbFunc = perf.DetectAvailableRAMMb
)

type ipRouteOwnership struct {
	devs      []string
	unmanaged bool
	raw       string
}

func (o ipRouteOwnership) hasDev(want string) bool {
	for _, d := range o.devs {
		if d == want {
			return true
		}
	}
	return false
}

func isCubeXManagedTunDev(dev string, extra map[string]bool) bool {
	d := strings.TrimSpace(dev)
	if d == "" {
		return false
	}
	if d == "cubex-tun" || strings.HasPrefix(d, "cubex-tun-") {
		return true
	}
	return extra != nil && extra[d]
}

func inspectIPRouteOwnershipLocked(v6 bool, cidr string, extraManagedDevs map[string]bool) (ipRouteOwnership, error) {
	var args []string
	if v6 {
		args = []string{"-6", "route", "show", cidr}
	} else {
		args = []string{"route", "show", cidr}
	}
	out, err := ipRouteOutputRunner(args...)
	if err != nil {
		return ipRouteOwnership{}, err
	}
	res := ipRouteOwnership{raw: strings.TrimSpace(out)}
	seen := make(map[string]bool, 2)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		lineDev := ""
		hasGatewayOrSpecial := false
		for i := 0; i < len(fields); i++ {
			switch fields[i] {
			case "via", "blackhole", "unreachable", "prohibit", "throw", "nexthop":
				hasGatewayOrSpecial = true
			case "dev":
				if i+1 < len(fields) {
					lineDev = strings.TrimSpace(fields[i+1])
					i++
				}
			}
		}
		if lineDev != "" && !seen[lineDev] {
			seen[lineDev] = true
			res.devs = append(res.devs, lineDev)
		}
		if hasGatewayOrSpecial || lineDev == "" || !isCubeXManagedTunDev(lineDev, extraManagedDevs) {
			res.unmanaged = true
		}
	}
	return res, nil
}

func routeOutputDevs(out string) []string {
	var devs []string
	seen := make(map[string]bool, 2)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				d := strings.TrimSpace(fields[i+1])
				if d != "" && !seen[d] {
					seen[d] = true
					devs = append(devs, d)
				}
				break
			}
		}
	}
	return devs
}

func queryIPRouteDevsLocked(v6 bool, cidr string) ([]string, error) {
	var args []string
	if v6 {
		args = []string{"-6", "route", "show", cidr}
	} else {
		args = []string{"route", "show", cidr}
	}
	out, err := ipRouteOutputRunner(args...)
	if err != nil {
		return nil, err
	}
	return routeOutputDevs(out), nil
}

func routeOwnedByDevLocked(v6 bool, cidr, wantDev string) (bool, []string, error) {
	devs, err := queryIPRouteDevsLocked(v6, cidr)
	if err != nil {
		return false, nil, err
	}
	for _, d := range devs {
		if d == wantDev {
			return true, devs, nil
		}
	}
	return false, devs, nil
}

type slotConnProbeState uint8

const (
	slotConnIdle slotConnProbeState = iota
	slotConnActive
	slotConnUnknown
)

const maxDrainRouteRetries = 3

func isMBBTunDisabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_DISABLE_TUN")))
	return v == "1" || v == "true"
}

var slotActiveConnsQueryFunc = func(clashURL, clashSecret string, timeout time.Duration) (int, slotConnProbeState, error) {
	if strings.TrimSpace(clashURL) == "" {
		return 0, slotConnIdle, nil
	}
	if timeout <= 0 {
		timeout = 400 * time.Millisecond
	}
	cli := clashapi.NewOneShotClient(clashURL, clashSecret, timeout)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resp, err := cli.GetConnections(ctx)
	if err != nil {
		return 0, slotConnUnknown, err
	}
	if resp == nil {
		return 0, slotConnUnknown, fmt.Errorf("nil connections response")
	}
	if len(resp.Connections) > 0 {
		return len(resp.Connections), slotConnActive, nil
	}
	return 0, slotConnIdle, nil
}

// mbbStrategy 描述分级内存下的 Make-Before-Break 热切策略
type mbbStrategy struct {
	Parallel         bool
	DrainDuration    time.Duration
	MaxDrainDuration time.Duration
	Reason           string
}

// drainingSlotState 记录正在排空的旧核槽位进程、网卡与定时器，用于连续重入 (A->B->A) 精准回收
type drainingSlotState struct {
	gen            uint64
	slot           string
	engine         schema.EngineType
	binName        string
	tunIface       string
	poolCIDR       string
	ports          []int
	clashURL       string
	clashSecret    string
	proc           *os.Process
	done           chan struct{}
	timer          *time.Timer
	maxDeadline    time.Time
	pollStep       time.Duration
	routeFailCount int
}

// decideMBBStrategy 按宿主机内存档位与实时可用余量决定是否并行预热及排空时长：
//   - >=512MB: 完整并行预热 + 25s 初始排空（若仍有活跃长连接则按需顺延至最长 90s 自然排空）
//   - 256-512MB: 先 reclaimOSMemory，且 MemAvailable >= 120MiB 才并行（8s 初始排空，最长 25s）；否则退避
//   - <=256MB: 自动退避为「不清 conntrack 极速停旧启新 + :53 微缓冲」，确保 0 OOM
func decideMBBStrategy(totalRAMMiB, availRAMMiB int64) mbbStrategy {
	drainOverrideSec := 0
	if raw := strings.TrimSpace(os.Getenv("CUBEX_MBB_DRAIN_SEC")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 60 {
			drainOverrideSec = v
		}
	}
	maxDrainOverrideSec := 0
	if raw := strings.TrimSpace(os.Getenv("CUBEX_MBB_MAX_DRAIN_SEC")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 300 {
			maxDrainOverrideSec = v
		}
	}
	pickDrain := func(def time.Duration) time.Duration {
		if drainOverrideSec > 0 {
			return time.Duration(drainOverrideSec) * time.Second
		}
		return def
	}
	pickMaxDrain := func(base, defMax time.Duration) time.Duration {
		if maxDrainOverrideSec > 0 {
			d := time.Duration(maxDrainOverrideSec) * time.Second
			if d < base {
				return base
			}
			return d
		}
		if drainOverrideSec > 0 {
			return base
		}
		if defMax < base {
			return base
		}
		return defMax
	}
	if totalRAMMiB <= 256 {
		return mbbStrategy{
			Parallel:         false,
			DrainDuration:    0,
			MaxDrainDuration: 0,
			Reason:           fmt.Sprintf("低内存设备 (%dMiB<=256MiB) 启用 0-OOM 快速接力（不清 conntrack + :53 微缓冲）", totalRAMMiB),
		}
	}
	if totalRAMMiB < 512 {
		if availRAMMiB >= 120 {
			base := pickDrain(8 * time.Second)
			return mbbStrategy{
				Parallel:         true,
				DrainDuration:    base,
				MaxDrainDuration: pickMaxDrain(base, 25*time.Second),
				Reason:           fmt.Sprintf("紧凑内存档 (%dMiB, 可用 %dMiB>=120MiB) 启用短窗并行热切 (%ds 排空)", totalRAMMiB, availRAMMiB, int(base.Seconds())),
			}
		}
		return mbbStrategy{
			Parallel:         false,
			DrainDuration:    0,
			MaxDrainDuration: 0,
			Reason:           fmt.Sprintf("紧凑内存档实时余量不足 (%dMiB<120MiB) 自动退避快速接力保 0-OOM", availRAMMiB),
		}
	}
	base := pickDrain(25 * time.Second)
	return mbbStrategy{
		Parallel:         true,
		DrainDuration:    base,
		MaxDrainDuration: pickMaxDrain(base, 90*time.Second),
		Reason:           fmt.Sprintf("标准/高内存档 (%dMiB) 启用完整 Make-Before-Break 并行热切 (%ds 排空)", totalRAMMiB, int(base.Seconds())),
	}
}

func fakeIPPoolForEngine(eng schema.EngineType) string {
	if schema.NormalizeEngineType(eng) == schema.EngineSingbox {
		return "198.19.0.0/16"
	}
	return "198.18.0.0/16"
}

func areFakeIPPoolsDisjoint(cidrA, cidrB string) bool {
	pA, errA := netip.ParsePrefix(strings.TrimSpace(cidrA))
	pB, errB := netip.ParsePrefix(strings.TrimSpace(cidrB))
	if errA != nil || errB != nil {
		return false
	}
	return !pA.Masked().Overlaps(pB.Masked())
}

func resolveSharedPoolDrainBudget(strategy mbbStrategy) (time.Duration, time.Duration) {
	poll := 60 * time.Millisecond
	if raw := strings.TrimSpace(os.Getenv("CUBEX_MBB_SHARED_POLL_MS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 5 && v <= 5000 {
			poll = time.Duration(v) * time.Millisecond
		}
	}
	budget := strategy.DrainDuration
	if budget <= 0 {
		budget = 8 * time.Second
	}
	if raw := strings.TrimSpace(os.Getenv("CUBEX_MBB_SHARED_DRAIN_MS")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 && v <= 120000 {
			budget = time.Duration(v) * time.Millisecond
		}
	}
	return budget, poll
}

func (m *Manager) nextSlotName() string {
	m.mbbMu.Lock()
	defer m.mbbMu.Unlock()
	if m.activeSlot == "a" {
		return "b"
	}
	return "a"
}

func (m *Manager) hasDrainingSlot() bool {
	m.mbbMu.Lock()
	defer m.mbbMu.Unlock()
	return m.draining != nil
}

// HasDrainingSlot reports whether an outgoing Make-Before-Break slot is still draining live connections.
func (m *Manager) HasDrainingSlot() bool {
	if m == nil {
		return false
	}
	return m.hasDrainingSlot()
}

func (m *Manager) currentFrontDispatcher() *FrontDispatcher {
	if m == nil {
		return nil
	}
	m.mbbMu.Lock()
	disp := m.frontDisp
	m.mbbMu.Unlock()
	return disp
}

func (m *Manager) hasActiveMBBDispatcherForOS(goos string) bool {
	if goos != "linux" && m.currentFrontDispatcher() == nil {
		return false
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_DISABLE_MBB"))); v == "1" || v == "true" {
		return false
	}
	disp := m.currentFrontDispatcher()
	return disp != nil && disp.IsStarted()
}

func (m *Manager) effectiveMBBOS() string {
	if runtime.GOOS == "linux" || m.currentFrontDispatcher() != nil {
		return "linux"
	}
	return runtime.GOOS
}

func slotDataUpstreamAddrs(slotName string) (string, string) {
	if slotName != "a" && slotName != "b" {
		return "", ""
	}
	opts := compiler.DefaultSlotOptions(slotName)
	return fmt.Sprintf("127.0.0.1:%d", opts.DNSPort), fmt.Sprintf("127.0.0.1:%d", opts.MixedPort)
}

func (m *Manager) querySlotDrainState(
	disp *FrontDispatcher,
	slotName, clashURL, clashSecret string,
	timeout time.Duration,
) (int, slotConnProbeState, error) {
	dispConns := 0
	if disp != nil {
		dnsUp, mixedUp := slotDataUpstreamAddrs(slotName)
		dispConns = disp.ActiveDataConnsForUpstreams(dnsUp, mixedUp)
	}
	coreConns, st, err := slotActiveConnsQueryFunc(clashURL, clashSecret, timeout)
	if st == slotConnUnknown {
		if dispConns > coreConns {
			coreConns = dispConns
		}
		return coreConns, slotConnUnknown, err
	}
	if coreConns > 0 || dispConns > 0 {
		total := coreConns
		if dispConns > total {
			total = dispConns
		}
		return total, slotConnActive, nil
	}
	return 0, slotConnIdle, nil
}

func (m *Manager) verifyMBBSlotFakeIPRoutesOnLinux(wantPoolCIDR, activeTun string) bool {
	if mbbRouteGOOS != "linux" || isMBBTunDisabled() {
		return true
	}
	if strings.TrimSpace(activeTun) == "" {
		return wantPoolCIDR == ""
	}
	hasDraining := m.hasDrainingSlot()
	conntrackExecMu.Lock()
	defer conntrackExecMu.Unlock()
	if wantPoolCIDR == "" {
		for _, cidr := range []string{"198.18.0.0/16", "198.18.0.0/15"} {
			owned, _, err := routeOwnedByDevLocked(false, cidr, activeTun)
			if err != nil || owned {
				return false
			}
		}
		return true
	}
	ownedPool, _, poolErr := routeOwnedByDevLocked(false, wantPoolCIDR, activeTun)
	if poolErr != nil || !ownedPool {
		return false
	}
	if !hasDraining && prefixInDefaultFakeIPSupernet(wantPoolCIDR) && wantPoolCIDR != "198.18.0.0/15" {
		ownedSuper, _, superErr := routeOwnedByDevLocked(false, "198.18.0.0/15", activeTun)
		if superErr != nil || !ownedSuper {
			return false
		}
	}
	return true
}

func (m *Manager) frontDispatcherMatchesIR(ir *schema.ConfigIR) bool {
	disp := m.currentFrontDispatcher()
	if disp == nil || !disp.IsStarted() {
		return false
	}
	dnsPort, mixedPort, clashPort := 53, 7890, 9090
	if ir != nil {
		if ir.Network.DNSPort > 0 {
			dnsPort = ir.Network.DNSPort
		}
		if ir.Network.MixedPort > 0 {
			mixedPort = ir.Network.MixedPort
		}
		if ir.Network.ClashAPIPort > 0 {
			clashPort = ir.Network.ClashAPIPort
		}
	}
	wantDNS := fmt.Sprintf("%s:%d", frontDispatcherDataBindHost(ir), dnsPort)
	wantMixed := fmt.Sprintf("%s:%d", frontDispatcherDataBindHost(ir), mixedPort)
	wantClash := fmt.Sprintf("%s:%d", frontDispatcherClashBindHost(ir), clashPort)
	return disp.MatchesConfiguredAddrs(wantDNS, wantMixed, wantClash)
}

func (m *Manager) pauseAndConfirmSlotIdle(
	disp *FrontDispatcher,
	oldSlotName, oldClashURL, oldSecret string,
	drainDeadline time.Time,
) (bool, int, slotConnProbeState, error) {
	if disp != nil {
		disp.SetFallbackBuffering(true)
		quiesceBudget := time.Until(drainDeadline)
		if quiesceBudget > 1600*time.Millisecond {
			quiesceBudget = 1600 * time.Millisecond
		}
		if quiesceBudget <= 0 {
			quiesceBudget = 25 * time.Millisecond
		}
		if !disp.PauseAndQuiesceDataAdmission(quiesceBudget) {
			inFlight := disp.InFlightDataDials()
			disp.SetDataAdmissionPaused(false)
			disp.SetFallbackBuffering(false)
			return false, int(inFlight), slotConnActive, fmt.Errorf("front dispatcher still has %d in-flight data request(s)", inFlight)
		}
	}
	n, st, err := m.querySlotDrainState(disp, oldSlotName, oldClashURL, oldSecret, 250*time.Millisecond)
	if st != slotConnIdle {
		if disp != nil {
			disp.SetDataAdmissionPaused(false)
			disp.SetFallbackBuffering(false)
		}
		return false, n, st, err
	}
	return true, 0, slotConnIdle, nil
}

// ensureFrontDispatcher 在 Linux 下按需启动常驻 :53 / :7890 / :9090 前置零断流分派器（不可绑定时优雅退回经典单槽模式）
func (m *Manager) ensureFrontDispatcher(ir *schema.ConfigIR) bool {
	ok, _ := m.ensureFrontDispatcherWithErr(ir)
	return ok
}

// ensureFrontDispatcherWithErr returns (true, nil) when FrontDispatcher is ready for MBB,
// (false, nil) when falling back cleanly to classic single-slot mode (no live MBB slot),
// and (false, rebindErr) when a live MBB slot was kept on its previous FrontDispatcher after new bind addresses failed.
func (m *Manager) ensureFrontDispatcherWithErr(ir *schema.ConfigIR) (bool, error) {
	return m.ensureFrontDispatcherForOS(ir, runtime.GOOS)
}

func (m *Manager) ensureFrontDispatcherForOS(ir *schema.ConfigIR, goos string) (bool, error) {
	if goos != "linux" {
		return false, nil
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_DISABLE_MBB"))); v == "1" || v == "true" {
		return false, nil
	}
	m.mbbMu.Lock()
	dnsPort, mixedPort, clashPort := 53, 7890, 9090
	if ir != nil {
		if ir.Network.DNSPort > 0 {
			dnsPort = ir.Network.DNSPort
		}
		if ir.Network.MixedPort > 0 {
			mixedPort = ir.Network.MixedPort
		}
		if ir.Network.ClashAPIPort > 0 {
			clashPort = ir.Network.ClashAPIPort
		}
	}
	dataBindHost := frontDispatcherDataBindHost(ir)
	clashBindHost := frontDispatcherClashBindHost(ir)
	wantDNS := fmt.Sprintf("%s:%d", dataBindHost, dnsPort)
	wantMixed := fmt.Sprintf("%s:%d", dataBindHost, mixedPort)
	wantClash := fmt.Sprintf("%s:%d", clashBindHost, clashPort)
	if m.frontDisp != nil && m.frontDisp.IsStarted() {
		if m.frontDisp.MatchesConfiguredAddrs(wantDNS, wantMixed, wantClash) {
			m.mbbMu.Unlock()
			return true, nil
		}
		disp := m.frontDisp
		log.Printf("🔄 [MBB] 监听策略或端口发生变更，无损热重绑前置分派器 -> DNS=%s, Mixed=%s, ClashAPI=%s", wantDNS, wantMixed, wantClash)
		if err := disp.RebindListeners(wantDNS, wantMixed, wantClash); err != nil {
			rebindErr := fmt.Errorf("front dispatcher rebind failed (%s, %s, %s): %w", wantDNS, wantMixed, wantClash, err)
			if !disp.IsStarted() {
				disp.Close()
				m.frontDisp = nil
			}
			m.mbbMu.Unlock()
			return false, rebindErr
		}
		dA, mA, cA := disp.LocalAddrs()
		m.mbbMu.Unlock()
		logFrontDispatcherReady(dA, mA, cA)
		return true, nil
	}
	// 如果外部端口正被已有旧内核直接占用（例如刚从旧版升级首次热切），先跳过待下次冷启动接管
	disp := NewFrontDispatcher()
	if err := disp.StartWithAddrs(wantDNS, wantMixed, wantClash); err != nil {
		log.Printf("ℹ️ [MBB] 前置分派器暂未接管外部端口 (%v)，本次自动回退经典热切模式", err)
		disp.Close()
		hasLiveMBB := m.activeSlot != "" && m.currentProc != nil
		if hasLiveMBB {
			m.mbbMu.Unlock()
			return false, fmt.Errorf("front dispatcher bind failed (%s, %s, %s): %w", wantDNS, wantMixed, wantClash, err)
		}
		m.activeSlot = ""
		m.activeTunIface = ""
		m.activeSlotSecret = ""
		m.mbbMu.Unlock()
		m.reapDrainingSlot("")
		return false, nil
	}
	m.frontDisp = disp
	dA, mA, cA := disp.LocalAddrs()
	m.mbbMu.Unlock()
	logFrontDispatcherReady(dA, mA, cA)
	return true, nil
}

func frontDispatcherDataBindHost(ir *schema.ConfigIR) string {
	if ir != nil && ir.Network.AllowLAN {
		if ir.Network.IPv6 {
			return ""
		}
		return "0.0.0.0"
	}
	return "127.0.0.1"
}

func frontDispatcherClashBindHost(ir *schema.ConfigIR) string {
	var netCfg schema.NetworkConfig
	if ir != nil {
		netCfg = ir.Network
	}
	return compiler.ResolveClashControllerBindHost(netCfg, false)
}

func runIPRouteWithRetry(attempts int, args ...string) error {
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := ipRouteCmdRunner(args...); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if i+1 < attempts {
			time.Sleep(25 * time.Millisecond)
		}
	}
	return lastErr
}

// detachDrainingSlotRoutesForOS 在向排空旧槽发送停止信号前，先把整个 198.18.0.0/15 超网路由归口至当前活跃 TUN
// 并摘除旧槽专属子网路由，彻底消除进程退出销毁虚拟网卡瞬间的本地/转发 FIB 路由空窗（No route to host）。
// 若超网路由替换失败，必须立即返回错误并拒绝摘除旧槽路由/停核。
// 严格遵循全局路由锁序：conntrackExecMu -> m.mbbMu。
func (m *Manager) detachDrainingSlotRoutesForOS(dr *drainingSlotState, goos string) error {
	if goos != "linux" || dr == nil || isMBBTunDisabled() {
		return nil
	}
	maintainSupernet := m.shouldMaintainSupernetFakeIPRoute()
	conntrackExecMu.Lock()
	defer conntrackExecMu.Unlock()
	m.mbbMu.Lock()
	curActiveTun := m.activeTunIface
	stopping := m.stoppingFlag.Load()
	m.mbbMu.Unlock()
	managedDevs := map[string]bool{}
	if curActiveTun != "" {
		managedDevs[curActiveTun] = true
	}
	if dr.tunIface != "" {
		managedDevs[dr.tunIface] = true
	}
	if !stopping {
		if strings.TrimSpace(curActiveTun) == "" {
			return fmt.Errorf("active TUN interface missing while detaching draining slot-%s", dr.slot)
		}
		if maintainSupernet {
			own, sErr := inspectIPRouteOwnershipLocked(false, "198.18.0.0/15", managedDevs)
			if sErr != nil {
				return fmt.Errorf("inspect host route 198.18.0.0/15 ownership failed: %w", sErr)
			}
			if own.unmanaged {
				return fmt.Errorf("refusing to overwrite unmanaged host route 198.18.0.0/15 (%s)", own.raw)
			}
			if err := ipRouteCmdRunner("route", "replace", "198.18.0.0/15", "dev", curActiveTun); err != nil {
				return fmt.Errorf("replace supernet route 198.18.0.0/15 dev %s failed: %w", curActiveTun, err)
			}
		} else if dr.tunIface != "" && dr.tunIface != curActiveTun {
			own, sErr := inspectIPRouteOwnershipLocked(false, "198.18.0.0/15", managedDevs)
			if sErr != nil {
				return fmt.Errorf("inspect host route 198.18.0.0/15 ownership failed: %w", sErr)
			}
			if !own.unmanaged && own.hasDev(dr.tunIface) {
				_ = ipRouteCmdRunner("route", "del", "198.18.0.0/15", "dev", dr.tunIface)
			}
		}
	}
	if dr.tunIface != "" && dr.tunIface != curActiveTun && dr.poolCIDR != "" {
		own, sErr := inspectIPRouteOwnershipLocked(false, dr.poolCIDR, managedDevs)
		if sErr != nil {
			if !stopping {
				return fmt.Errorf("inspect draining route %s ownership failed: %w", dr.poolCIDR, sErr)
			}
			return nil
		}
		if own.unmanaged {
			return nil
		}
		if err := ipRouteCmdRunner("route", "del", dr.poolCIDR, "dev", dr.tunIface); err != nil && !stopping {
			// 旧核提前退出或同池替换时该 /16 可能已不在旧 TUN 上；仅当确认旧路由已不存在且当前活跃 TUN 覆盖有效时才放行。
			stillOnOld, poolDevs, poolErr := routeOwnedByDevLocked(false, dr.poolCIDR, dr.tunIface)
			poolSafe := len(poolDevs) == 0 || (len(poolDevs) == 1 && poolDevs[0] == curActiveTun)
			if maintainSupernet {
				superOnActive, _, superErr := routeOwnedByDevLocked(false, "198.18.0.0/15", curActiveTun)
				if poolErr != nil || stillOnOld || superErr != nil || !superOnActive || !poolSafe {
					return fmt.Errorf("delete draining subnet route %s dev %s failed: %w", dr.poolCIDR, dr.tunIface, err)
				}
			} else if poolErr != nil || stillOnOld || !poolSafe {
				return fmt.Errorf("delete draining subnet route %s dev %s failed: %w", dr.poolCIDR, dr.tunIface, err)
			}
		}
	}
	return nil
}

// cleanupDrainingSlotLinkForOS 在旧槽进程已完全退出后清理残留虚拟网卡并再次兜底确认超网路由。
func (m *Manager) cleanupDrainingSlotLinkForOS(dr *drainingSlotState, goos string) {
	if goos != "linux" || dr == nil || isMBBTunDisabled() {
		return
	}
	maintainSupernet := m.shouldMaintainSupernetFakeIPRoute()
	conntrackExecMu.Lock()
	defer conntrackExecMu.Unlock()
	m.mbbMu.Lock()
	curActiveTun := m.activeTunIface
	stopping := m.stoppingFlag.Load()
	m.mbbMu.Unlock()
	if dr.tunIface != "" && dr.tunIface != curActiveTun {
		_ = ipRouteCmdRunner("link", "del", dr.tunIface)
	}
	if !stopping && curActiveTun != "" && maintainSupernet {
		own, sErr := inspectIPRouteOwnershipLocked(false, "198.18.0.0/15", map[string]bool{curActiveTun: true})
		if sErr == nil && !own.unmanaged {
			_ = ipRouteCmdRunner("route", "replace", "198.18.0.0/15", "dev", curActiveTun)
		}
	}
}

// reapDrainingSlot 在停机或显式强制回收时清理指定槽位（targetSlot=="" 时回收全部排空槽）。
func (m *Manager) reapDrainingSlot(targetSlot string) error {
	return m.reapDrainingSlotWithPolicy(targetSlot, false)
}

// reapDrainingSlotForReuse 在非停机场景复用槽位前先检查排空期限与活跃连接状态：
// 若旧槽在排空截止期前仍有活跃连接或连接状态不可判定，则完整保留计时器、路由和进程并推迟本次切换。
func (m *Manager) reapDrainingSlotForReuse(targetSlot string) error {
	return m.reapDrainingSlotWithPolicy(targetSlot, true)
}

func (m *Manager) reapDrainingSlotWithPolicy(targetSlot string, honorActiveDrain bool) error {
	m.drainOpMu.Lock()
	defer m.drainOpMu.Unlock()
	m.mbbMu.Lock()
	dr := m.draining
	if dr == nil || (targetSlot != "" && dr.slot != targetSlot) {
		m.mbbMu.Unlock()
		return nil
	}
	stopping := m.stoppingFlag.Load()
	clashURL := dr.clashURL
	clashSecret := dr.clashSecret
	maxDeadline := dr.maxDeadline
	procDone := dr.done
	drSlot := dr.slot
	drEngine := dr.engine
	m.mbbMu.Unlock()

	if honorActiveDrain && !stopping {
		procExited := false
		if procDone != nil {
			select {
			case <-procDone:
				procExited = true
			default:
			}
		}
		if !procExited && !maxDeadline.IsZero() && time.Now().Before(maxDeadline) {
			activeConns, probeState, probeErr := m.querySlotDrainState(m.currentFrontDispatcher(), drSlot, clashURL, clashSecret, 400*time.Millisecond)
			if probeState == slotConnActive || probeState == slotConnUnknown {
				return fmt.Errorf("排空槽 slot-%s (%s) 仍有未结束或不可判定会话 (active=%d, err=%v)，已保留原排空计时器与路由并推迟本次切换",
					drSlot, drEngine, activeConns, probeErr)
			}
		}
	}

	m.mbbMu.Lock()
	if m.draining != dr {
		m.mbbMu.Unlock()
		return nil
	}
	if dr.timer != nil {
		dr.timer.Stop()
		dr.timer = nil
	}
	stopping = m.stoppingFlag.Load()
	m.mbbMu.Unlock()

	if !stopping {
		var detachErr error
		for attempt := 0; attempt < maxDrainRouteRetries; attempt++ {
			if err := m.detachDrainingSlotRoutesForOS(dr, mbbRouteGOOS); err == nil {
				detachErr = nil
				break
			} else {
				detachErr = err
			}
			if attempt+1 < maxDrainRouteRetries {
				time.Sleep(25 * time.Millisecond)
			}
		}
		if detachErr != nil && !m.stoppingFlag.Load() {
			errMsg := fmt.Sprintf("回收排空槽 slot-%s 路由移交失败，已保留旧槽进程与路由: %v", dr.slot, detachErr)
			m.setLastCoreError(errMsg)
			m.log("ERROR", "ENGINE", "⚠️ [MBB] "+errMsg)
			m.mbbMu.Lock()
			if m.draining == dr && !m.stoppingFlag.Load() && dr.routeFailCount < maxDrainRouteRetries {
				dr.routeFailCount++
				step := dr.pollStep
				if step <= 0 {
					step = 2 * time.Second
				}
				gen := dr.gen
				dr.timer = time.AfterFunc(step, func() {
					m.finishDrainingSlot(gen)
				})
			}
			m.mbbMu.Unlock()
			return detachErr
		}
	} else {
		_ = m.detachDrainingSlotRoutesForOS(dr, mbbRouteGOOS)
	}

	m.mbbMu.Lock()
	if m.draining == dr {
		m.draining = nil
	}
	m.mbbMu.Unlock()

	log.Printf("♻️ [MBB] 回收排空槽位 slot-%s (%s, PID=%d, tun=%s)", dr.slot, dr.engine, pidOf(dr.proc), dr.tunIface)
	if dr.clashURL != "" {
		m.flushConnectionsDirect(dr.clashURL, dr.clashSecret, 200*time.Millisecond)
	}
	stopSpecificProcess(dr.proc, dr.done, dr.binName, HotSwitchGracePeriod)
	m.cleanupDrainingSlotLinkForOS(dr, mbbRouteGOOS)
	if len(dr.ports) > 0 {
		_ = m.waitForPortsRelease(dr.ports, 1200*time.Millisecond)
	}
	return nil
}

func pidOf(p *os.Process) int {
	if p == nil {
		return 0
	}
	return p.Pid
}

func stopSpecificProcess(proc *os.Process, done <-chan struct{}, procBin string, gracePeriod time.Duration) {
	if proc == nil || proc.Pid <= 0 {
		return
	}
	pid := proc.Pid
	if done != nil {
		select {
		case <-done:
			return
		default:
		}
	}
	_ = signalProcessGroup(pid, syscall.SIGTERM)
	if done == nil {
		return
	}
	timer := time.NewTimer(gracePeriod)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
		_ = signalProcessGroup(pid, syscall.SIGKILL)
		select {
		case <-done:
			return
		case <-time.After(1200 * time.Millisecond):
			_ = proc.Kill()
			_ = procBin
		}
	}
}

type mbbRouteSpec struct {
	v6            bool
	cidr          string
	deleteOnly    bool
	deleteDev     string
	showSupported bool
	hadPrev       bool
	prevDev       string
}

func mbbRouteArgs(v6 bool, verb, cidr, dev string) []string {
	if v6 {
		return []string{"-6", "route", verb, cidr, "dev", dev}
	}
	return []string{"route", verb, cidr, "dev", dev}
}

// applyMBBFakeIPRoutes 在原子切流瞬间更新 Fake-IP 路由并返回结果。
func applyMBBFakeIPRoutes(newEngine, oldEngine schema.EngineType, newTun string, keepOldPoolDraining bool, ipv6Enabled bool) error {
	err, _ := applyMBBFakeIPRoutesWithRollback(newEngine, oldEngine, newTun, "", keepOldPoolDraining, ipv6Enabled)
	return err
}

func applyMBBFakeIPRoutesWithRollback(
	newEngine, oldEngine schema.EngineType,
	newTun, fallbackOldTun string,
	keepOldPoolDraining bool,
	ipv6Enabled bool,
) (error, bool) {
	oldPool := ""
	if oldEngine != "" {
		oldPool = fakeIPPoolForEngine(oldEngine)
	}
	return applyMBBFakeIPRoutesWithPools(fakeIPPoolForEngine(newEngine), oldPool, newTun, fallbackOldTun, keepOldPoolDraining, ipv6Enabled)
}

// applyMBBFakeIPRoutesWithPools 在 conntrackExecMu 单次临界区内按两槽真实生效的 Fake-IP CIDR 完成快照、安装与事务回滚：
//   - 两槽真实 CIDR 互不重叠且旧槽正在排空：仅将新槽 CIDR（及可选 IPv6）指向新 TUN，保留旧槽 CIDR 在旧 TUN 上继续排空！
//   - 共享/重叠 CIDR 或无排空旧槽：在旧槽已排空后将 198.18.0.0/15 与新槽 CIDR 原子切换至新 TUN，并摘除旧 TUN 上的异构残留子网。
//   - 若任一步骤失败，立即在同一把锁内逆序回滚全部已改写前缀并校验旧路径。
func applyMBBFakeIPRoutesWithPools(
	newPoolCIDR, oldPoolCIDR string,
	newTun, fallbackOldTun string,
	keepOldPoolDraining bool,
	ipv6Enabled bool,
) (error, bool) {
	if mbbRouteGOOS != "linux" || strings.TrimSpace(newTun) == "" || isMBBTunDisabled() {
		return nil, false
	}
	conntrackExecMu.Lock()
	defer conntrackExecMu.Unlock()

	managedDevs := map[string]bool{newTun: true}
	if fallbackOldTun != "" {
		managedDevs[fallbackOldTun] = true
	}

	newPool := strings.TrimSpace(newPoolCIDR)
	if newPool != "" {
		normNew, err := validateManagedFakeIPPoolCIDR(newPool, "")
		if err != nil {
			return err, false
		}
		newPool = normNew
	}
	oldPool := strings.TrimSpace(oldPoolCIDR)
	if oldPool != "" {
		if normOld, err := validateManagedFakeIPPoolCIDR(oldPool, ""); err == nil {
			oldPool = normOld
		} else {
			oldPool = ""
		}
	}

	var specs []mbbRouteSpec
	crossPoolDraining := false
	if newPool == "" {
		// Fake-IP disabled or direct passthrough: never install Fake-IP IPv4/IPv6 routes onto newTun;
		// only detach previously CubeX-owned Fake-IP routes from fallbackOldTun when not draining.
		if !keepOldPoolDraining && fallbackOldTun != "" && fallbackOldTun != newTun {
			seenDetach := make(map[string]bool, 2)
			for _, candCIDR := range []string{oldPool, "198.18.0.0/15"} {
				if candCIDR == "" || seenDetach[candCIDR] {
					continue
				}
				seenDetach[candCIDR] = true
				own, showErr := inspectIPRouteOwnershipLocked(false, candCIDR, managedDevs)
				if showErr != nil {
					return fmt.Errorf("inspect host route %s ownership failed: %w", candCIDR, showErr), false
				}
				if !own.unmanaged && own.hasDev(fallbackOldTun) {
					specs = append(specs, mbbRouteSpec{
						v6:            false,
						cidr:          candCIDR,
						deleteOnly:    true,
						deleteDev:     fallbackOldTun,
						showSupported: true,
						hadPrev:       true,
						prevDev:       fallbackOldTun,
					})
				}
			}
			if ipv6Enabled {
				own6, showErr6 := inspectIPRouteOwnershipLocked(true, "fc00::/18", managedDevs)
				if showErr6 != nil {
					return fmt.Errorf("inspect host route fc00::/18 ownership failed: %w", showErr6), false
				}
				if !own6.unmanaged && own6.hasDev(fallbackOldTun) {
					specs = append(specs, mbbRouteSpec{
						v6:            true,
						cidr:          "fc00::/18",
						deleteOnly:    true,
						deleteDev:     fallbackOldTun,
						showSupported: true,
						hadPrev:       true,
						prevDev:       fallbackOldTun,
					})
				}
			}
		}
	} else {
		crossPoolDraining = keepOldPoolDraining && oldPool != "" && areFakeIPPoolsDisjoint(oldPool, newPool)
		if crossPoolDraining {
			specs = append(specs, mbbRouteSpec{v6: false, cidr: newPool})
		} else {
			if prefixInDefaultFakeIPSupernet(newPool) {
				specs = append(specs, mbbRouteSpec{v6: false, cidr: "198.18.0.0/15"})
				if newPool != "198.18.0.0/15" {
					specs = append(specs, mbbRouteSpec{v6: false, cidr: newPool})
				}
			} else {
				specs = append(specs, mbbRouteSpec{v6: false, cidr: newPool})
				if prefixInDefaultFakeIPSupernet(oldPool) && fallbackOldTun != "" && fallbackOldTun != newTun {
					own15, showErr15 := inspectIPRouteOwnershipLocked(false, "198.18.0.0/15", managedDevs)
					if showErr15 != nil {
						return fmt.Errorf("inspect host route 198.18.0.0/15 ownership failed: %w", showErr15), false
					}
					if !own15.unmanaged && own15.hasDev(fallbackOldTun) {
						specs = append(specs, mbbRouteSpec{
							v6:            false,
							cidr:          "198.18.0.0/15",
							deleteOnly:    true,
							deleteDev:     fallbackOldTun,
							showSupported: true,
							hadPrev:       true,
							prevDev:       fallbackOldTun,
						})
					}
				}
			}
			if oldPool != "" && oldPool != newPool && oldPool != "198.18.0.0/15" && fallbackOldTun != "" && fallbackOldTun != newTun {
				ownOld, showErr := inspectIPRouteOwnershipLocked(false, oldPool, managedDevs)
				if showErr != nil {
					return fmt.Errorf("inspect host route %s ownership failed: %w", oldPool, showErr), false
				}
				if !ownOld.unmanaged && ownOld.hasDev(fallbackOldTun) {
					specs = append(specs, mbbRouteSpec{
						v6:            false,
						cidr:          oldPool,
						deleteOnly:    true,
						deleteDev:     fallbackOldTun,
						showSupported: true,
						hadPrev:       true,
						prevDev:       fallbackOldTun,
					})
				}
			}
		}
		if ipv6Enabled {
			specs = append(specs, mbbRouteSpec{v6: true, cidr: "fc00::/18"})
		}
	}

	for i := range specs {
		if specs[i].deleteOnly {
			continue
		}
		own, showErr := inspectIPRouteOwnershipLocked(specs[i].v6, specs[i].cidr, managedDevs)
		if showErr != nil {
			return fmt.Errorf("inspect host route %s ownership failed: %w", specs[i].cidr, showErr), false
		}
		if own.unmanaged {
			return fmt.Errorf("refusing to overwrite unmanaged host route %s (%s)", specs[i].cidr, own.raw), false
		}
		specs[i].showSupported = true
		for _, d := range own.devs {
			if d != "" && d != newTun {
				specs[i].hadPrev = true
				specs[i].prevDev = d
				break
			}
		}
	}

	if err := runIPRouteWithRetry(maxDrainRouteRetries, "link", "set", "dev", newTun, "up"); err != nil {
		return fmt.Errorf("bring up %s failed: %w", newTun, err), false
	}

	for i, spec := range specs {
		var stepErr error
		if spec.deleteOnly {
			stepErr = runIPRouteWithRetry(maxDrainRouteRetries, mbbRouteArgs(spec.v6, "del", spec.cidr, spec.deleteDev)...)
		} else {
			stepErr = runIPRouteWithRetry(maxDrainRouteRetries, mbbRouteArgs(spec.v6, "replace", spec.cidr, newTun)...)
		}
		if stepErr != nil {
			installErr := fmt.Errorf("update Fake-IP route %s dev %s failed: %w", spec.cidr, newTun, stepErr)
			var rbErrs []string
			for j := i - 1; j >= 0; j-- {
				prev := specs[j]
				if prev.hadPrev && prev.prevDev != "" {
					if rErr := runIPRouteWithRetry(maxDrainRouteRetries, mbbRouteArgs(prev.v6, "replace", prev.cidr, prev.prevDev)...); rErr != nil {
						rbErrs = append(rbErrs, fmt.Sprintf("restore %s dev %s: %v", prev.cidr, prev.prevDev, rErr))
					}
				} else {
					if rErr := runIPRouteWithRetry(maxDrainRouteRetries, mbbRouteArgs(prev.v6, "del", prev.cidr, newTun)...); rErr != nil {
						if prev.showSupported {
							stillNew, _, sErr := routeOwnedByDevLocked(prev.v6, prev.cidr, newTun)
							if sErr != nil || stillNew {
								rbErrs = append(rbErrs, fmt.Sprintf("delete %s dev %s: %v", prev.cidr, newTun, rErr))
							}
						} else {
							rbErrs = append(rbErrs, fmt.Sprintf("delete %s dev %s: %v", prev.cidr, newTun, rErr))
						}
					}
				}
			}
			for _, chk := range specs {
				if !chk.showSupported {
					continue
				}
				if chk.hadPrev && chk.prevDev != "" {
					ok, devs, sErr := routeOwnedByDevLocked(chk.v6, chk.cidr, chk.prevDev)
					if sErr != nil || !ok {
						rbErrs = append(rbErrs, fmt.Sprintf("verify %s on %s failed (devs=%v, err=%v)", chk.cidr, chk.prevDev, devs, sErr))
					}
				} else {
					stillNew, devs, sErr := routeOwnedByDevLocked(chk.v6, chk.cidr, newTun)
					if sErr != nil || stillNew {
						rbErrs = append(rbErrs, fmt.Sprintf("verify %s detached from %s failed (devs=%v, err=%v)", chk.cidr, newTun, devs, sErr))
					}
				}
			}
			if len(rbErrs) > 0 {
				return fmt.Errorf("%w (route rollback failed: %s)", installErr, strings.Join(rbErrs, "; ")), true
			}
			return installErr, false
		}
	}
	return nil, false
}

type isolatedTunRoute struct {
	v6   bool
	cidr string
	dev  string
}

func restoreAndVerifyIsolatedTunRoutesLocked(detached []isolatedTunRoute) (bool, error) {
	if len(detached) == 0 || mbbRouteGOOS != "linux" || isMBBTunDisabled() {
		return false, nil
	}
	var errs []string
	for i := len(detached) - 1; i >= 0; i-- {
		r := detached[i]
		managedDevs := map[string]bool{r.dev: true}
		own, showErr := inspectIPRouteOwnershipLocked(r.v6, r.cidr, managedDevs)
		if showErr != nil {
			errs = append(errs, fmt.Sprintf("inspect %s ownership before restore: %v", r.cidr, showErr))
			continue
		}
		if own.unmanaged {
			errs = append(errs, fmt.Sprintf("refusing to overwrite unmanaged route %s (%s) during restore", r.cidr, own.raw))
			continue
		}
		if err := runIPRouteWithRetry(maxDrainRouteRetries, mbbRouteArgs(r.v6, "replace", r.cidr, r.dev)...); err != nil {
			errs = append(errs, fmt.Sprintf("restore %s dev %s: %v", r.cidr, r.dev, err))
		}
	}
	// Verify every detached prefix is back on its outgoing TUN; run one explicit link-up + replace repair pass if missing.
	var unverified []string
	for _, r := range detached {
		owned, devs, vErr := routeOwnedByDevLocked(r.v6, r.cidr, r.dev)
		if vErr == nil && owned {
			continue
		}
		own, showErr := inspectIPRouteOwnershipLocked(r.v6, r.cidr, map[string]bool{r.dev: true})
		if showErr == nil && !own.unmanaged {
			_ = runIPRouteWithRetry(1, "link", "set", "dev", r.dev, "up")
			if repErr := runIPRouteWithRetry(maxDrainRouteRetries, mbbRouteArgs(r.v6, "replace", r.cidr, r.dev)...); repErr != nil {
				errs = append(errs, fmt.Sprintf("repair %s dev %s: %v", r.cidr, r.dev, repErr))
			}
			owned2, devs2, vErr2 := routeOwnedByDevLocked(r.v6, r.cidr, r.dev)
			if vErr2 == nil && owned2 {
				continue
			}
			devs, vErr = devs2, vErr2
		}
		unverified = append(unverified, fmt.Sprintf("verify %s on %s failed (devs=%v, err=%v)", r.cidr, r.dev, devs, vErr))
	}
	if len(unverified) > 0 {
		allErrs := append(errs, unverified...)
		return true, fmt.Errorf("%s", strings.Join(allErrs, "; "))
	}
	return false, nil
}

// isolateOutgoingTunFakeIPRoutes 在串行停核前摘除归属旧 TUN 的受管 Fake-IP 路由以阻断新建透明连接进入即将退出的旧核；
// 若路由归属查询失败则 fail-closed 返回错误，若部分摘除后失败则重新核对归属、恢复并验证旧槽所需前缀，返回 restoreIncomplete 标记供上层进入降级态。
func isolateOutgoingTunFakeIPRoutes(oldPoolCIDR, oldTun string, ipv6Enabled bool) ([]isolatedTunRoute, bool, error) {
	if mbbRouteGOOS != "linux" || strings.TrimSpace(oldTun) == "" || isMBBTunDisabled() {
		return nil, false, nil
	}
	conntrackExecMu.Lock()
	defer conntrackExecMu.Unlock()

	managedDevs := map[string]bool{oldTun: true}
	var candidates []isolatedTunRoute
	seen := make(map[string]bool, 3)
	oldPool := strings.TrimSpace(oldPoolCIDR)
	if oldPool != "" {
		if norm, err := validateManagedFakeIPPoolCIDR(oldPool, ""); err == nil {
			oldPool = norm
		} else {
			oldPool = ""
		}
	}
	for _, cidr := range []string{oldPool, "198.18.0.0/15"} {
		if cidr == "" || seen[cidr] {
			continue
		}
		seen[cidr] = true
		own, showErr := inspectIPRouteOwnershipLocked(false, cidr, managedDevs)
		if showErr != nil {
			return nil, false, fmt.Errorf("inspect outgoing route %s ownership failed: %w", cidr, showErr)
		}
		if !own.unmanaged && own.hasDev(oldTun) {
			candidates = append(candidates, isolatedTunRoute{v6: false, cidr: cidr, dev: oldTun})
		}
	}
	if ipv6Enabled {
		own6, showErr6 := inspectIPRouteOwnershipLocked(true, "fc00::/18", managedDevs)
		if showErr6 != nil {
			return nil, false, fmt.Errorf("inspect outgoing route fc00::/18 ownership failed: %w", showErr6)
		}
		if !own6.unmanaged && own6.hasDev(oldTun) {
			candidates = append(candidates, isolatedTunRoute{v6: true, cidr: "fc00::/18", dev: oldTun})
		}
	}

	detached := make([]isolatedTunRoute, 0, len(candidates))
	for _, c := range candidates {
		if err := runIPRouteWithRetry(maxDrainRouteRetries, mbbRouteArgs(c.v6, "del", c.cidr, c.dev)...); err != nil {
			delErr := fmt.Errorf("isolate outgoing route %s dev %s failed: %w", c.cidr, c.dev, err)
			if len(detached) > 0 {
				restoreIncomplete, restErr := restoreAndVerifyIsolatedTunRoutesLocked(detached)
				if restoreIncomplete || restErr != nil {
					return nil, true, fmt.Errorf("%w (restore outgoing routes failed: %v)", delErr, restErr)
				}
			}
			return nil, false, delErr
		}
		detached = append(detached, c)
	}
	return detached, false, nil
}

func restoreIsolatedTunFakeIPRoutes(detached []isolatedTunRoute) error {
	if len(detached) == 0 || mbbRouteGOOS != "linux" || isMBBTunDisabled() {
		return nil
	}
	conntrackExecMu.Lock()
	defer conntrackExecMu.Unlock()
	_, err := restoreAndVerifyIsolatedTunRoutesLocked(detached)
	return err
}

type mbbRollbackOutcome uint8

const (
	mbbRollbackFailed mbbRollbackOutcome = iota
	mbbRollbackDegraded
	mbbRollbackClean
)

// Only a closed wait channel proves the slot exited. An unreachable API is not sufficient.
func (m *Manager) forgetExitedSlotLocked() bool {
	if m.currentProc == nil || m.procDone == nil {
		return false
	}
	select {
	case <-m.procDone:
		m.coreReady.Store(false)
		m.setCurrentProc(nil)
		m.procDone = nil
		return true
	default:
		return false
	}
}

// switchEngineMBBLocked 执行 Make-Before-Break 双槽热切（由 SwitchEngine 持有 switchMu + mu 调用）
func (m *Manager) switchEngineMBBLocked(
	target schema.EngineType,
	fromEngine schema.EngineType,
	switchEpoch uint64,
	startTime time.Time,
	layout config.StoreLayout,
	etcDir string,
	snapshot map[string]string,
	dSnapshot int64,
	res *SwitchResult,
	notifyFailure *func(),
	releaseSwitchState func(),
) (*SwitchResult, error) {
	m.forgetExitedSlotLocked()
	entryIRVer := m.irVersion.Load()
	compiledIRVer := entryIRVer
	admissionCleaned := false
	cleanupSwitchAdmission := func() {
		if admissionCleaned {
			return
		}
		admissionCleaned = true
		if disp := m.currentFrontDispatcher(); disp != nil {
			disp.SetDataAdmissionPaused(false)
			disp.SetFallbackBuffering(false)
		}
	}
	defer cleanupSwitchAdmission()
	syncRuntimeIRToLiveDispatcher := func(baseIR *schema.ConfigIR, activeEng schema.EngineType, disp *FrontDispatcher) {
		if baseIR == nil {
			return
		}
		rt := baseIR.Clone()
		if disp != nil && disp.IsStarted() {
			dA, mA, cA := disp.LocalAddrs()
			rt.Network.DNSPort = parseBoundListenerPort(dA, rt.Network.DNSPort)
			rt.Network.MixedPort = parseBoundListenerPort(mA, rt.Network.MixedPort)
			rt.Network.ClashAPIPort = parseBoundListenerPort(cA, rt.Network.ClashAPIPort)
		}
		m.publishRuntimeIRLocked(rt, activeEng)
	}

	verifyLiveSlotListeners := func(wantIR *schema.ConfigIR) (bool, bool, string) {
		var rebindErr error
		if wantIR != nil && !m.frontDispatcherMatchesIR(wantIR) {
			_, rebindErr = m.ensureFrontDispatcherForOS(wantIR, m.effectiveMBBOS())
		}
		disp := m.currentFrontDispatcher()
		m.mbbMu.Lock()
		curSlot := m.activeSlot
		m.mbbMu.Unlock()
		if disp == nil || !disp.IsStarted() {
			detail := "front dispatcher has no active external listeners"
			if rebindErr != nil {
				detail = fmt.Sprintf("%s (%v)", detail, rebindErr)
			}
			return false, true, detail
		}
		if curSlot == "a" || curSlot == "b" {
			curOpts := compiler.DefaultSlotOptions(curSlot)
			wantDNSUp := fmt.Sprintf("127.0.0.1:%d", curOpts.DNSPort)
			wantMixedUp := fmt.Sprintf("127.0.0.1:%d", curOpts.MixedPort)
			wantClashUp := fmt.Sprintf("127.0.0.1:%d", curOpts.ClashAPIPort)
			upDNS, upMixed, upClash := disp.CurrentUpstreams()
			if upDNS != wantDNSUp || upMixed != wantMixedUp || upClash != wantClashUp {
				disp.setSlotUpstreams(wantDNSUp, wantMixedUp, wantClashUp, frontDispatcherClashBindHost(wantIR) == "0.0.0.0")
				upDNS, upMixed, upClash = disp.CurrentUpstreams()
			}
			if upDNS != wantDNSUp || upMixed != wantMixedUp || upClash != wantClashUp {
				return false, true, fmt.Sprintf("front dispatcher upstream verification failed (got %s/%s/%s, want %s/%s/%s)",
					upDNS, upMixed, upClash, wantDNSUp, wantMixedUp, wantClashUp)
			}
		}
		if rebindErr != nil || (wantIR != nil && !m.frontDispatcherMatchesIR(wantIR)) {
			dA, mA, cA := disp.LocalAddrs()
			syncRuntimeIRToLiveDispatcher(wantIR, fromEngine, disp)
			return true, false, fmt.Sprintf("原监听重绑失败 (%v)，当前降级监听 DNS=%s Mixed=%s ClashAPI=%s", rebindErr, dA, mA, cA)
		}
		return false, false, ""
	}

	deferBusySwitch := func(errMsg string, cause error) (*SwitchResult, error) {
		cleanupSwitchAdmission()
		if fromEngine != "" && m.currentProc != nil && m.coreReady.Load() {
			wantRuntime := m.effectiveRuntimeIRLocked()
			if wantRuntime == nil {
				wantRuntime = m.resolveLastKnownGoodIRLocked()
			}
			degradedLn, fatalLn, lnDetail := verifyLiveSlotListeners(wantRuntime)
			if fatalLn {
				fullErr := fmt.Sprintf("%s; %s", errMsg, lnDetail)
				m.setLastCoreError(fullErr)
				m.stopCurrentCoreWithGrace(fromEngine, HotSwitchGracePeriod)
				m.mbbMu.Lock()
				m.activeSlot = ""
				m.activeTunIface = ""
				m.activeSlotSecret = ""
				m.mbbMu.Unlock()
				if notifyFailure != nil {
					*notifyFailure = m.markAllCoresDownLocked(fullErr)
				}
				res.Success = false
				res.RolledBack = false
				res.ErrorMessage = fullErr
				res.LifecycleState = m.GetLifecycleState()
				m.lastResult = res
				return res, cause
			}
			if degradedLn {
				fullErr := fmt.Sprintf("%s; %s", errMsg, lnDetail)
				m.setLastCoreError(fullErr)
				m.setLifecycleState(LifecycleDegraded, fullErr)
				res.Success = false
				res.RolledBack = false
				res.ErrorMessage = fullErr
				res.LifecycleState = LifecycleDegraded
				m.lastResult = res
				return res, cause
			}
			m.setLifecycleState(LifecycleRunning, fmt.Sprintf("现存连接排空推迟生效，保持 %s 零中断运行（新配置已保存待应用）", fromEngine))
		} else {
			m.setLifecycleState(LifecycleDegraded, errMsg)
		}
		res.Success = false
		res.RolledBack = false
		res.ErrorMessage = errMsg
		res.LifecycleState = m.GetLifecycleState()
		m.lastResult = res
		return res, cause
	}

	abortInvalidConfig := func(errMsg string, cause error) (*SwitchResult, error) {
		if cause == nil {
			cause = errors.New(errMsg)
		}
		// A busy UDP listener says nothing about the validity of the saved config.
		if errors.Is(cause, ErrDNSRebindDeferred) {
			return deferBusySwitch(errMsg, cause)
		}
		cleanupSwitchAdmission()
		if fromEngine != "" && m.currentProc != nil && m.coreReady.Load() {
			m.setLifecycleState(LifecycleRollingBack, errMsg)
			if m.irVersion.Load() == entryIRVer {
				m.restoreIRFromLKGLocked(layout, fromEngine, snapshot)
			}
			wantRuntime := m.effectiveRuntimeIRLocked()
			if wantRuntime == nil {
				wantRuntime = m.resolveLastKnownGoodIRLocked()
			}
			degradedLn, fatalLn, lnDetail := verifyLiveSlotListeners(wantRuntime)
			if fatalLn {
				fullErr := fmt.Sprintf("%s; %s", errMsg, lnDetail)
				m.setLastCoreError(fullErr)
				m.stopCurrentCoreWithGrace(fromEngine, HotSwitchGracePeriod)
				m.mbbMu.Lock()
				m.activeSlot = ""
				m.activeTunIface = ""
				m.activeSlotSecret = ""
				m.mbbMu.Unlock()
				if notifyFailure != nil {
					*notifyFailure = m.markAllCoresDownLocked(fullErr)
				}
				res.Success = false
				res.RolledBack = false
				res.ErrorMessage = fullErr
				res.LifecycleState = m.GetLifecycleState()
				m.lastResult = res
				return res, cause
			}
			if degradedLn {
				fullErr := fmt.Sprintf("%s; %s", errMsg, lnDetail)
				m.setLastCoreError(fullErr)
				m.setLifecycleState(LifecycleDegraded, fullErr)
				res.Success = false
				res.RolledBack = false
				res.ErrorMessage = fullErr
				res.LifecycleState = LifecycleDegraded
				m.lastResult = res
				return res, cause
			}
			m.setLifecycleState(LifecycleRunning, fmt.Sprintf("新槽预热拦截，保持 %s 零中断运行", fromEngine))
			res.RolledBack = true
		} else {
			m.setLifecycleState(LifecycleDegraded, errMsg)
		}
		res.Success = false
		res.ErrorMessage = errMsg
		res.LifecycleState = m.GetLifecycleState()
		m.lastResult = res
		return res, cause
	}

	// Step 2a: 优先检查 Mihomo >= 1.19.35 同槽进程内零断流热重载（保持原 PID、原 TUN、原 Fake-IP 缓存与全部活跃长连接）。
	// 必须在任何 reapDrainingSlot 之前执行，确保对向正在排空的跨核旧槽（例如刚从 sing-box 切到 Mihomo）绝不被误杀；
	// 且必须核对两版 IR 实际生效 Fake-IP 状态/池前缀及内核 FIB 归属一致（暂停 <-> 恢复切换必须走完整路由事务）。
	m.mbbMu.Lock()
	curActiveSlot := m.activeSlot
	curActiveTun := m.activeTunIface
	m.mbbMu.Unlock()
	prevRuntimeForInPlace := m.effectiveRuntimeIRLocked()
	if prevRuntimeForInPlace == nil {
		prevRuntimeForInPlace = m.lastKnownGoodIR
	}
	nextInPlacePool, _, nextInPlacePoolErr := resolveIRCoreFakeIPCIDRWithErr(m.ir, schema.EngineMihomo)
	if fromEngine == schema.EngineMihomo && target == schema.EngineMihomo &&
		m.currentProc != nil && m.coreReady.Load() && (curActiveSlot == "a" || curActiveSlot == "b") &&
		nextInPlacePoolErr == nil &&
		canMihomoReloadInPlaceConfigForSlot(prevRuntimeForInPlace, m.ir, true) &&
		m.frontDispatcherMatchesIR(m.ir) &&
		m.currentOutgoingFakeIPCIDRLocked(fromEngine) == nextInPlacePool &&
		m.verifyMBBSlotFakeIPRoutesOnLinux(nextInPlacePool, curActiveTun) {
		inPlaceBin, inPlaceBinErr := ResolveCoreBinaryPath(m.workDir, "mihomo")
		if inPlaceBinErr == nil && m.matchesActiveBinaryIdentity(inPlaceBin) {
			if portErr := validateIRNetworkPorts(m.ir); portErr != nil {
				m.setLastCoreError(portErr.Error())
				return abortInvalidConfig(portErr.Error(), portErr)
			}
			inPlaceOpts := compiler.DefaultSlotOptions(curActiveSlot)
			tInPlaceComp := time.Now()
			inPlaceBytes, inPlaceCompErr := compiler.BuildMihomoWithSlot(m.ir, &inPlaceOpts)
			if inPlaceCompErr != nil {
				errMsg := "slot compile error: " + inPlaceCompErr.Error()
				m.setLastCoreError(errMsg)
				return abortInvalidConfig(errMsg, inPlaceCompErr)
			}
			dInPlaceComp := time.Since(tInPlaceComp).Milliseconds()
			curSlotCfgPath := filepath.Join(etcDir, fmt.Sprintf("config.slot-%s.yaml", curActiveSlot))
			prevCurSlotBytes, prevReadErr := os.ReadFile(curSlotCfgPath)
			if err := schema.WriteFileAtomicSecure(curSlotCfgPath, inPlaceBytes); err == nil {
				execPath := resolveExecutablePath(inPlaceBin)
				dryOK := true
				if execPath != "" {
					if err := m.dryRunCheck(target, execPath, etcDir, curSlotCfgPath); err != nil {
						dryOK = false
						if prevReadErr == nil {
							_ = schema.WriteFileAtomicSecure(curSlotCfgPath, prevCurSlotBytes)
						}
						m.setLastCoreError(err.Error())
						return abortInvalidConfig("dry-run verification failed: "+err.Error(), err)
					}
				}
				if dryOK {
					curClashURL := fmt.Sprintf("http://127.0.0.1:%d", inPlaceOpts.ClashAPIPort)
					clashSecret := ""
					if m.ir != nil {
						clashSecret = m.ir.Network.ClashSecret
					}
					tInPlaceProbe := time.Now()
					if m.tryReloadMihomoInPlaceAtWithMode(inPlaceBin, curSlotCfgPath, curClashURL, clashSecret, inPlaceOpts.MixedPort, inPlaceOpts.DNSPort, true) {
						dInPlaceProbe := time.Since(tInPlaceProbe).Milliseconds()
						snapCopy := make(map[string]string, len(snapshot))
						for k, v := range snapshot {
							snapCopy[k] = v
						}
						livePID := pidOf(m.currentProc)
						res.InPlaceReloaded = true
						res.MBBUsed = true
						res.MBBDraining = m.hasDrainingSlot()
						res.StopCostMs = 0
						res.StartupCostMs = 0
						res.ElapsedMs = time.Since(startTime).Milliseconds()
						res.TotalCostMs = res.ElapsedMs
						if m.ir != nil {
							res.ActiveRules = len(m.ir.Rules)
							m.ir.Meta.ActiveEngine = target
							appliedVer := m.irVersion.Add(1)
							m.appliedIRVersion = appliedVer
							m.precompiledMu.Lock()
							m.precompiledConfig = make(map[schema.EngineType][]byte)
							m.precompiledMu.Unlock()
							if data, mErr := json.MarshalIndent(m.ir, "", "  "); mErr == nil {
								_ = schema.WriteFileAtomicSecure(filepath.Join(layout.DataDir, "config.ir.json"), data)
							}
						}
						canonicalData := inPlaceBytes
						if m.ir != nil {
							if stdBytes, cErr := compiler.BuildMihomo(m.ir); cErr == nil && len(stdBytes) > 0 {
								canonicalData = stdBytes
							}
						}
						_ = schema.WriteFileAtomicSecure(filepath.Join(etcDir, "config.yaml"), canonicalData)
						m.persistLastKnownGoodLocked(layout, target, "config.yaml", canonicalData)
						m.publishRuntimeIRLocked(m.ir, target)
						m.setActiveFakeIPCIDRLocked(resolveIRCoreFakeIPCIDR(m.ir, target))
						res.NewFakeIPCIDR = m.activeFakeIPCIDR
						res.SwitchEpoch = switchEpoch
						m.armEpochSideEffectContextLocked()
						m.coreReady.Store(true)
						m.clearLastCoreError()
						m.setLifecycleState(LifecycleRunning, fmt.Sprintf("%s 运行就绪 (%s)", target, curActiveTun))
						res.Success = true
						res.LifecycleState = LifecycleRunning
						m.reclaimOSMemory()
						select {
						case m.statusCh <- target:
						default:
						}
						cleanupSwitchAdmission()
						m.finalizePublishedSwitch(switchEpoch, target, res, releaseSwitchState, curClashURL, clashSecret, snapCopy, func() {
							// Non-destructive proxy group warm-up ONLY: never flush Fake-IP conntrack on an in-place reload!
							netutil.SafeGo("PrewarmProxyGroupsMBBInPlace", func() { m.prewarmProxyGroupsForEpoch(target, switchEpoch) })
						})
						log.Printf("⚡ [MBB Timing] In-process Mihomo PID %d zero-drop reload on slot-%s: Snapshot:%dms Compile:%dms Reload+Probe:%dms Restore:%d -> Total:%dms",
							livePID, curActiveSlot, dSnapshot, dInPlaceComp, dInPlaceProbe, res.RestoredGroups, res.ElapsedMs)
						return res, nil
					}
					if prevReadErr == nil {
						_ = schema.WriteFileAtomicSecure(curSlotCfgPath, prevCurSlotBytes)
					}
				}
			}
		}
	}

	totalRAM := detectTotalRAMMbFunc()
	if totalRAM > 256 && totalRAM < 512 {
		m.reclaimOSMemory()
	}
	availRAM := detectAvailableRAMMbFunc()
	strategy := decideMBBStrategy(totalRAM, availRAM)
	// Mihomo 共用 etc/cache.db bbolt 文件锁：同核进程替换时自动退避微缓冲串行接力，规避 cache.db 锁冲突
	if fromEngine == schema.EngineMihomo && target == schema.EngineMihomo && strategy.Parallel {
		strategy.Parallel = false
		strategy.DrainDuration = 0
		strategy.Reason = "Mihomo 同核进程替换使用微缓冲串行接力，规避 cache.db 文件锁竞争"
	}
	targetSlotName := m.nextSlotName()
	slotOpts := compiler.DefaultSlotOptions(targetSlotName)
	var configFileName, slotConfigName, binName string
	if target == schema.EngineMihomo {
		configFileName = "config.yaml"
		slotConfigName = fmt.Sprintf("config.slot-%s.yaml", targetSlotName)
		binName = "mihomo"
	} else {
		configFileName = "config.json"
		slotConfigName = fmt.Sprintf("config.slot-%s.json", targetSlotName)
		binName = "sing-box"
	}

	slotConfigPath := filepath.Join(etcDir, slotConfigName)
	prevTargetSlotBytes, prevTargetSlotErr := os.ReadFile(slotConfigPath)
	restoreTargetSlotFile := func() {
		if prevTargetSlotErr == nil {
			_ = schema.WriteFileAtomicSecure(slotConfigPath, prevTargetSlotBytes)
		} else {
			_ = os.Remove(slotConfigPath)
		}
	}

	var (
		candIR      *schema.ConfigIR
		configData  []byte
		binPath     string
		newPoolCIDR string
		dCompile    int64
	)
	compileAndValidateCandidateSlot := func() (string, error) {
		m.setLifecycleState(LifecycleRendering, fmt.Sprintf("Make-Before-Break 编译 %s (slot-%s)", target, targetSlotName))
		tCompStart := time.Now()
		compiledIRVer = m.irVersion.Load()
		if m.ir != nil {
			candIR = m.ir.Clone()
			snapClone := make(map[string]string, len(snapshot))
			for k, v := range snapshot {
				snapClone[k] = v
			}
			applySnapshotSelectionsToIR(candIR, snapClone)
		} else {
			candIR = nil
		}
		if portErr := validateIRNetworkPorts(candIR); portErr != nil {
			return portErr.Error(), portErr
		}
		resolvedPool, _, fakeIPErr := resolveIRCoreFakeIPCIDRWithErr(candIR, target)
		if fakeIPErr != nil {
			return fakeIPErr.Error(), fakeIPErr
		}
		if tunOK, tunReason := CheckTunDevice(); !tunOK {
			return tunReason, fmt.Errorf("%s", tunReason)
		}
		resolvedBin, binErr := ResolveCoreBinaryPath(m.workDir, binName)
		if binErr != nil {
			return binErr.Error(), binErr
		}
		var compBytes []byte
		var compErr error
		if target == schema.EngineMihomo {
			compBytes, compErr = compiler.BuildMihomoWithSlot(candIR, &slotOpts)
		} else {
			compBytes, compErr = compiler.BuildSingBoxWithSlot(candIR, &slotOpts)
		}
		if compErr != nil {
			return "slot compile error: " + compErr.Error(), compErr
		}
		if err := schema.WriteFileAtomicSecure(slotConfigPath, compBytes); err != nil {
			return "failed to write slot config: " + err.Error(), err
		}
		m.setLifecycleState(LifecycleValidating, fmt.Sprintf("校验 %s slot-%s 配置语法", target, targetSlotName))
		if execPath := resolveExecutablePath(resolvedBin); execPath != "" {
			configHash := sha256.Sum256(compBytes)
			var binSize, binModNano int64
			if st, sErr := os.Stat(execPath); sErr == nil {
				binSize = st.Size()
				binModNano = st.ModTime().UnixNano()
			}
			cacheKey := fmt.Sprintf("mbb:%s:%s:%d:%d:%x", target, targetSlotName, binSize, binModNano, configHash)
			if _, verified := m.dryRunCache.Load(cacheKey); !verified {
				if err := m.dryRunCheck(target, execPath, etcDir, slotConfigPath); err != nil {
					restoreTargetSlotFile()
					return "dry-run verification failed: " + err.Error(), err
				}
				if m.dryRunCacheSize.Add(1) > 16 {
					m.dryRunCache.Range(func(k, _ any) bool {
						m.dryRunCache.Delete(k)
						return true
					})
					m.dryRunCacheSize.Store(1)
				}
				m.dryRunCache.Store(cacheKey, true)
			}
		}
		configData = compBytes
		binPath = resolvedBin
		newPoolCIDR = resolvedPool
		dCompile += time.Since(tCompStart).Milliseconds()
		return "", nil
	}

	// Step 2b: 瞬态编译槽位配置与 Dry-run 预检（在确认预检通过前不回收对向排空槽位）
	if errMsg, preErr := compileAndValidateCandidateSlot(); preErr != nil {
		restoreTargetSlotFile()
		m.setLastCoreError(errMsg)
		m.log("ERROR", "ENGINE", fmt.Sprintf("❌ Make-Before-Break 预检拦截 (%s)，保持当前运行槽位零中断: %v", target, preErr))
		return abortInvalidConfig(errMsg, preErr)
	}

	// Step 2.6: 仅在确需复用目标槽位（或串行模式）且预检全部通过后检查排空旧槽；
	// 非停机场景下若排空槽在截止期前仍有活动流（或不可判定）或路由移交失败，则推迟本次切换并保留已保存待应用配置、排空计时器、路由和进程。
	reapTarget := targetSlotName
	if !strategy.Parallel {
		reapTarget = ""
	}
	var reapErr error
	if m.stopping || m.stoppingFlag.Load() {
		reapErr = m.reapDrainingSlot(reapTarget)
	} else {
		reapErr = m.reapDrainingSlotForReuse(reapTarget)
	}
	if reapErr != nil {
		restoreTargetSlotFile()
		errMsg := fmt.Sprintf("draining slot busy or route handoff deferred: %v", reapErr)
		m.setLastCoreError(errMsg)
		return deferBusySwitch(errMsg, reapErr)
	}

	var oldProc *os.Process
	var oldDone chan struct{}
	var oldSlotName, oldTunIface string
	var prevOldSlotBytes []byte
	var dStop int64
	m.mbbMu.Lock()
	oldSlotName = m.activeSlot
	oldTunIface = m.activeTunIface
	m.mbbMu.Unlock()
	if oldSlotName != "" && fromEngine != "" {
		oldSlotCfgFile := fmt.Sprintf("config.slot-%s.yaml", oldSlotName)
		if fromEngine == schema.EngineSingbox {
			oldSlotCfgFile = fmt.Sprintf("config.slot-%s.json", oldSlotName)
		}
		if rawOld, rErr := os.ReadFile(filepath.Join(etcDir, oldSlotCfgFile)); rErr == nil {
			prevOldSlotBytes = rawOld
		}
	}
	m.forgetExitedSlotLocked()
	hasLiveOldCore := fromEngine != "" && m.currentProc != nil
	oldSecret := m.resolveOutgoingSlotSecretLocked()
	oldPoolCIDR := m.currentOutgoingFakeIPCIDRLocked(fromEngine)
	oldClashURL := m.clashAPI
	if oldSlotName != "" {
		oldClashURL = fmt.Sprintf("http://127.0.0.1:%d", compiler.DefaultSlotOptions(oldSlotName).ClashAPIPort)
	}

	recoverStoppedSlot := func(errMsg string, cause error, preserveNewerPendingIR bool) (*SwitchResult, error) {
		cleanupSwitchAdmission()
		if fromEngine != "" {
			rbOutcome, rbDetail := m.rollbackMBBLocked(fromEngine, oldSlotName, etcDir, layout, snapshot, prevOldSlotBytes, preserveNewerPendingIR)
			switch rbOutcome {
			case mbbRollbackClean:
				res.RolledBack = true
			case mbbRollbackDegraded:
				res.RolledBack = false
				if rbDetail != "" {
					errMsg = fmt.Sprintf("%s (%s)", errMsg, rbDetail)
					m.setLastCoreError(errMsg)
					m.setLifecycleState(LifecycleDegraded, errMsg)
				}
			default:
				res.RolledBack = false
				if rbDetail != "" {
					errMsg = fmt.Sprintf("%s (%s)", errMsg, rbDetail)
				}
				if notifyFailure != nil {
					*notifyFailure = m.markAllCoresDownLocked(errMsg)
				}
			}
		} else {
			if notifyFailure != nil {
				*notifyFailure = m.markAllCoresDownLocked(errMsg)
			}
		}
		res.Success = false
		res.ErrorMessage = errMsg
		res.LifecycleState = m.GetLifecycleState()
		m.lastResult = res
		return res, cause
	}

	preservePendingIR := func(cause error) bool {
		return m.irVersion.Load() != entryIRVer || errors.Is(cause, ErrDNSRebindDeferred)
	}

	recoverOrFailMBB := func(errMsg string, cause error) (*SwitchResult, error) {
		if cause == nil {
			cause = errors.New(errMsg)
		}
		if disp := m.currentFrontDispatcher(); disp != nil {
			disp.SetDataAdmissionPaused(false)
			disp.SetFallbackBuffering(false)
		}
		m.forgetExitedSlotLocked()
		if fromEngine != "" && m.currentProc != nil && m.coreReady.Load() {
			return abortInvalidConfig(errMsg, cause)
		}
		return recoverStoppedSlot(errMsg, cause, preservePendingIR(cause))
	}

	abortRouteDegraded := func(errMsg string, cause error) (*SwitchResult, error) {
		cleanupSwitchAdmission()
		m.setLastCoreError(errMsg)
		m.setLifecycleState(LifecycleDegraded, errMsg)
		res.Success = false
		res.RolledBack = false
		res.ErrorMessage = errMsg
		res.LifecycleState = LifecycleDegraded
		m.lastResult = res
		return res, cause
	}

	abortRouteFailure := func(errMsg string, cause error, restoreIncomplete bool) (*SwitchResult, error) {
		// Route inspection and restore can outlast the outgoing process.
		if m.forgetExitedSlotLocked() || m.currentProc == nil {
			// A route I/O failure does not invalidate the pending configuration.
			return recoverStoppedSlot(errMsg, cause, true)
		}
		if !restoreIncomplete {
			return deferBusySwitch(errMsg, cause)
		}
		return abortRouteDegraded(errMsg, cause)
	}

	// Step 2.7: 串行模式（低内存 <=256MB 退避或不支持原地重载的 Mihomo 同核替换）：
	// 普通切换（非停机、非故障恢复）在停旧前必须先完成任何新 IR 重编译与监听重绑，暂停前置新连接并等待在途请求归零，
	// 隔离旧 TUN 透明流量并再次确认旧槽 0 连接后才停核；否则立即回退隔离路由并推迟替换。
	if !strategy.Parallel && hasLiveOldCore {
		serialNormalReplace := !m.stopping && !m.stoppingFlag.Load() && m.coreReady.Load()
		serialDrainedOld := false
		var serialDetachedRoutes []isolatedTunRoute
		if serialNormalReplace {
			budget, pollStep := resolveSharedPoolDrainBudget(strategy)
			drainDeadline := time.Now().Add(budget)
			serialRecompiles := 0
			for {
				if m.forgetExitedSlotLocked() {
					hasLiveOldCore = false
					break
				}
				activeConns, probeState, probeErr := m.querySlotDrainState(m.currentFrontDispatcher(), oldSlotName, oldClashURL, oldSecret, 350*time.Millisecond)
				if probeState == slotConnIdle {
					if m.irVersion.Load() != compiledIRVer {
						serialRecompiles++
						if serialRecompiles > 3 {
							restoreTargetSlotFile()
							errMsg := "串行等待期间配置连续高频变更超出重编译上限，已保留原核与最新待应用配置"
							m.setLastCoreError(errMsg)
							return deferBusySwitch(errMsg, fmt.Errorf("%s", errMsg))
						}
						if errMsg, preErr := compileAndValidateCandidateSlot(); preErr != nil {
							restoreTargetSlotFile()
							m.setLastCoreError(errMsg)
							return recoverOrFailMBB(errMsg, preErr)
						}
						if rHook := m.getRecompileHook(); rHook != nil {
							rHook()
						}
						continue
					}
					disp := m.currentFrontDispatcher()
					idleOK, cN, cState, cErr := m.pauseAndConfirmSlotIdle(disp, oldSlotName, oldClashURL, oldSecret, drainDeadline)
					if idleOK {
						if m.irVersion.Load() != compiledIRVer {
							if disp != nil {
								disp.SetDataAdmissionPaused(false)
								disp.SetFallbackBuffering(false)
							}
							continue
						}
						if hook := m.getSharedPreRouteHook(); hook != nil {
							hook()
						}
						prevRuntime := m.effectiveRuntimeIRLocked()
						oldIPv6 := (prevRuntime != nil && prevRuntime.Network.IPv6) || (m.lastKnownGoodIR != nil && m.lastKnownGoodIR.Network.IPv6) || (candIR != nil && candIR.Network.IPv6)
						detachedRoutes, restoreIncomplete, isoErr := isolateOutgoingTunFakeIPRoutes(oldPoolCIDR, oldTunIface, oldIPv6)
						if isoErr != nil {
							if disp != nil {
								disp.SetDataAdmissionPaused(false)
								disp.SetFallbackBuffering(false)
							}
							restoreTargetSlotFile()
							if restoreIncomplete {
								errMsg := fmt.Sprintf("串行停旧前隔离旧 TUN 路由部分失败且回退恢复未完成 (%v)，已进入降级态", isoErr)
								m.log("ERROR", "ENGINE", "🚨 [MBB] "+errMsg)
								return abortRouteFailure(errMsg, isoErr, true)
							}
							errMsg := fmt.Sprintf("串行停旧前隔离旧 TUN 路由失败 (%v)，已推迟替换以保护现存会话", isoErr)
							m.setLastCoreError(errMsg)
							return abortRouteFailure(errMsg, isoErr, false)
						}
						lateN, postIsoState, postIsoErr := m.querySlotDrainState(disp, oldSlotName, oldClashURL, oldSecret, 250*time.Millisecond)
						if postIsoState == slotConnIdle && m.irVersion.Load() == compiledIRVer {
							serialDrainedOld = true
							serialDetachedRoutes = detachedRoutes
							break
						}
						if m.forgetExitedSlotLocked() {
							hasLiveOldCore = false
							break
						}
						if restErr := restoreIsolatedTunFakeIPRoutes(detachedRoutes); restErr != nil {
							if disp != nil {
								disp.SetDataAdmissionPaused(false)
								disp.SetFallbackBuffering(false)
							}
							restoreTargetSlotFile()
							errMsg := fmt.Sprintf("串行停旧前检测到迟到连接 (active=%d, err=%v) 且恢复旧 TUN 路由失败: %v", lateN, postIsoErr, restErr)
							m.log("ERROR", "ENGINE", "🚨 [MBB] "+errMsg)
							return abortRouteFailure(errMsg, restErr, true)
						}
						if disp != nil {
							disp.SetDataAdmissionPaused(false)
							disp.SetFallbackBuffering(false)
						}
						if m.irVersion.Load() != compiledIRVer {
							continue
						}
						activeConns, probeState, probeErr = lateN, postIsoState, postIsoErr
					} else {
						activeConns, probeState, probeErr = cN, cState, cErr
					}
				}
				if m.forgetExitedSlotLocked() {
					hasLiveOldCore = false
					break
				}
				if m.stopping || m.stoppingFlag.Load() || !time.Now().Before(drainDeadline) {
					if disp := m.currentFrontDispatcher(); disp != nil {
						disp.SetDataAdmissionPaused(false)
						disp.SetFallbackBuffering(false)
					}
					restoreTargetSlotFile()
					errMsg := fmt.Sprintf("串行接力替换 (%s -> %s, pool %s -> %s) 旧槽仍有活跃或不可判定连接 (active=%d, err=%v)，已推迟替换以保护现存会话",
						fromEngine, target, oldPoolCIDR, newPoolCIDR, activeConns, probeErr)
					m.setLastCoreError(errMsg)
					m.log("WARN", "ENGINE", "⏳ [MBB] "+errMsg)
					return deferBusySwitch(errMsg, fmt.Errorf("%s", errMsg))
				}
				sleepDur := pollStep
				if rem := time.Until(drainDeadline); rem < sleepDur {
					sleepDur = rem
				}
				if sleepDur <= 0 {
					sleepDur = 5 * time.Millisecond
				}
				m.mu.Unlock()
				time.Sleep(sleepDur)
				m.mu.Lock()
			}
			if !hasLiveOldCore && m.irVersion.Load() != compiledIRVer {
				if errMsg, preErr := compileAndValidateCandidateSlot(); preErr != nil {
					restoreTargetSlotFile()
					m.setLastCoreError(errMsg)
					return recoverOrFailMBB(errMsg, preErr)
				}
				if rHook := m.getRecompileHook(); rHook != nil {
					rHook()
				}
			}
		}
		if candIR != nil && !m.frontDispatcherMatchesIR(candIR) {
			ok, rbErr := m.ensureFrontDispatcherForOS(candIR, m.effectiveMBBOS())
			if rbErr != nil || !ok {
				// Never restore routes to a slot that died while the listener was rebinding.
				m.forgetExitedSlotLocked()
				if m.currentProc == nil {
					restoreTargetSlotFile()
					return recoverOrFailMBB(fmt.Sprintf("front dispatcher rebind failed: %v", rbErr), rbErr)
				}
				if restErr := restoreIsolatedTunFakeIPRoutes(serialDetachedRoutes); restErr != nil {
					restoreTargetSlotFile()
					errMsg := fmt.Sprintf("串行切换前置监听重绑失败 (%v) 且恢复旧 TUN 路由失败: %v", rbErr, restErr)
					m.log("ERROR", "ENGINE", "🚨 [MBB] "+errMsg)
					cause := errors.Join(rbErr, restErr)
					if m.forgetExitedSlotLocked() || m.currentProc == nil {
						// Keep the rebind policy even when route restoration also fails.
						return recoverOrFailMBB(errMsg, cause)
					}
					if fromEngine != "" && !preservePendingIR(cause) {
						m.restoreIRFromLKGLocked(layout, fromEngine, snapshot)
					}
					return abortRouteDegraded(errMsg, cause)
				}
				restoreTargetSlotFile()
				errMsg := fmt.Sprintf("前置监听无损热重绑失败: %v", rbErr)
				if rbErr != nil {
					errMsg = rbErr.Error()
				}
				m.setLastCoreError(errMsg)
				return recoverOrFailMBB(errMsg, rbErr)
			}
		}
		tStop := time.Now()
		if disp := m.currentFrontDispatcher(); disp != nil {
			disp.SetFallbackBuffering(true)
		}
		if !serialDrainedOld && hasLiveOldCore {
			m.flushConnectionsDirect(oldClashURL, oldSecret, 200*time.Millisecond)
		}
		prevBin := "mihomo"
		if fromEngine == schema.EngineSingbox {
			prevBin = "sing-box"
		}
		m.stopCurrentCore(prevBin)
		if oldSlotName != "" {
			oldOpts := compiler.DefaultSlotOptions(oldSlotName)
			_ = m.waitForPortsRelease([]int{oldOpts.DNSPort, oldOpts.MixedPort, oldOpts.ClashAPIPort}, 1200*time.Millisecond)
		}
		hasLiveOldCore = false
		dStop = time.Since(tStop).Milliseconds()
		m.log("INFO", "ENGINE", fmt.Sprintf("🛡️ [MBB 串行接力] %s（停旧耗时 %dms，保留活跃 conntrack）", strategy.Reason, dStop))
	} else if hasLiveOldCore {
		oldProc = m.currentProc
		oldDone = m.procDone
	}
	// 跨核切换前清理目标核陈旧缓存，并为 Mihomo 挂载 /run/cubex/cache tmpfs 软链
	if target == schema.EngineMihomo {
		prepareMihomoTmpfsCacheDB(etcDir)
	}
	if fromEngine != "" && fromEngine != target {
		if removed := purgeTargetStaleFakeIPCache(etcDir, target); len(removed) > 0 {
			m.log("INFO", "ENGINE", fmt.Sprintf("🧹 跨核切换前已清理目标内核陈旧 Fake-IP 缓存 (%s): %s", target, strings.Join(removed, ", ")))
		}
	}

	slotClashURL := fmt.Sprintf("http://127.0.0.1:%d", slotOpts.ClashAPIPort)
	slotDNSAddr := fmt.Sprintf("127.0.0.1:%d", slotOpts.DNSPort)
	slotMixedAddr := fmt.Sprintf("127.0.0.1:%d", slotOpts.MixedPort)
	slotClashAddr := fmt.Sprintf("127.0.0.1:%d", slotOpts.ClashAPIPort)

	cleanupCandidateProc := func(proc *os.Process, done <-chan struct{}) {
		stopSpecificProcess(proc, done, binName, HotSwitchGracePeriod)
		_ = m.waitForPortsRelease([]int{slotOpts.DNSPort, slotOpts.MixedPort, slotOpts.ClashAPIPort}, 1200*time.Millisecond)
		if mbbRouteGOOS == "linux" && !isMBBTunDisabled() {
			conntrackExecMu.Lock()
			_ = ipRouteCmdRunner("link", "del", slotOpts.TunInterface)
			conntrackExecMu.Unlock()
		}
	}

	const maxCandidateRecompiles = 3
	var (
		newProc              *os.Process
		newDone              chan struct{}
		newPipes             [2]*os.File
		clashSecret          string
		ipv6Enabled          bool
		poolsDisjoint        bool
		keepOldDraining      bool
		sharedPoolDrainedOld bool
		dStart               int64
		dProbe               int64
	)
	budget, pollStep := resolveSharedPoolDrainBudget(strategy)
	sharedDrainDeadline := time.Now().Add(budget)

candidateAttemptLoop:
	for recompileCount := 0; ; recompileCount++ {
		if recompileCount > 0 {
			if hasLiveOldCore && recompileCount > maxCandidateRecompiles {
				restoreTargetSlotFile()
				errMsg := "共享地址池等待期间配置连续高频变更超出候选重编译上限，已保留原核与最新待应用配置"
				m.setLastCoreError(errMsg)
				return deferBusySwitch(errMsg, fmt.Errorf("%s", errMsg))
			}
			if errMsg, preErr := compileAndValidateCandidateSlot(); preErr != nil {
				restoreTargetSlotFile()
				m.setLastCoreError(errMsg)
				return recoverOrFailMBB(errMsg, preErr)
			}
			if rHook := m.getRecompileHook(); rHook != nil {
				rHook()
			}
		}

		// Step 3: 启动新槽位核心（并行期旧核继续 100% 承载流量），使用独立进程级诊断采集规避旧槽日志串扰
		m.setLifecycleState(LifecycleStarting, fmt.Sprintf("并行预热 %s (%s)", target, slotOpts.TunInterface))
		tStart := time.Now()
		m.clearRecentCoreOutput()
		newProcDiag := &coreProcDiag{}
		cmd := m.buildCmd(target, binPath, etcDir, slotConfigPath)
		pipeWG, spawnedPipes, err := m.startEngineProcessWithPipes(target, cmd, newProcDiag)
		if err != nil {
			restoreTargetSlotFile()
			errMsg := fmt.Sprintf("failed to spawn %s in slot-%s: %v", target, targetSlotName, err)
			m.setLastCoreError(errMsg)
			return recoverOrFailMBB(errMsg, err)
		}
		newProc = cmd.Process
		newPipes = spawnedPipes
		newDone = make(chan struct{})
		doneCh := newDone
		netutil.SafeGo("WaitEngineProcessMBB", func() {
			m.waitEngineProcess(target, cmd, pipeWG, doneCh)
		})
		dStart += time.Since(tStart).Milliseconds()

		// Step 4: 新槽三维探针校验（Clash API /version + 内部 MixedPort + 内部 DNS 探针）
		tProbe := time.Now()
		clashSecret = ""
		if candIR != nil {
			clashSecret = candIR.Network.ClashSecret
		}
		healthy := m.probeCoreHealthForWithPorts(newProc, newDone, target, slotClashURL, clashSecret, slotOpts.MixedPort, 6000*time.Millisecond)
		if healthy {
			dnsOK := false
			dnsDeadline := time.Now().Add(800 * time.Millisecond)
			for time.Now().Before(dnsDeadline) {
				if probeInternalDNS(slotDNSAddr, 250*time.Millisecond) {
					dnsOK = true
					break
				}
				time.Sleep(40 * time.Millisecond)
			}
			if !dnsOK {
				log.Printf("⚠️ [MBB] 新槽 %s (%s) DNS 内部探针未及时应答，仍以 ClashAPI+MixedPort 就绪放行观察", target, slotDNSAddr)
			}
		}
		dProbe += time.Since(tProbe).Milliseconds()
		if !healthy {
			detail := TranslateCoreErrorToChinese(newProcDiag.summarize())
			if detail == "" {
				detail = m.summarizeRecentStderr()
			}
			errMsg := fmt.Sprintf("新槽 %s (slot-%s) 健康探针未通过 (%s)，已保持旧核零中断运行", target, targetSlotName, detail)
			m.setLastCoreError(errMsg)
			cleanupCandidateProc(newProc, newDone)
			restoreTargetSlotFile()
			return recoverOrFailMBB(errMsg, fmt.Errorf("%s", errMsg))
		}

		// Step 4.5 & Step 5: 按两槽真实生效的 Fake-IP 地址池判定能否双槽并行排空：
		//   - 互不重叠 CIDR：旧槽继续持有旧子网在后台并行排空。
		//   - 共享/重叠 CIDR：等待旧槽活动流归零 -> 暂停前置新建数据连接并静默 -> 可选测试屏障 -> 复检候选存活与健康 ->
		//     切换 FIB 路由 -> 切流后置复验旧槽仍为 0 连接（若有迟到 TUN 连接则立即回滚 FIB 并保留旧核）。
		ipv6Enabled = candIR != nil && candIR.Network.IPv6
		res.SwitchEpoch = switchEpoch
		res.OldFakeIPCIDR = oldPoolCIDR
		res.NewFakeIPCIDR = newPoolCIDR
		poolsDisjoint = fromEngine != "" && areFakeIPPoolsDisjoint(oldPoolCIDR, newPoolCIDR)
		keepOldDraining = strategy.Parallel && hasLiveOldCore && oldProc != nil && poolsDisjoint
		fallbackOldTun := oldTunIface
		sharedPoolDrainedOld = false

		if strategy.Parallel && hasLiveOldCore && oldProc != nil && !poolsDisjoint {
			for {
				if m.forgetExitedSlotLocked() {
					hasLiveOldCore = false
					if m.irVersion.Load() != compiledIRVer {
						if disp := m.currentFrontDispatcher(); disp != nil {
							disp.SetDataAdmissionPaused(false)
							disp.SetFallbackBuffering(false)
						}
						cleanupCandidateProc(newProc, newDone)
						continue candidateAttemptLoop
					}
					break
				}
				activeConns, probeState, probeErr := m.querySlotDrainState(m.currentFrontDispatcher(), oldSlotName, oldClashURL, oldSecret, 350*time.Millisecond)
				if probeState == slotConnIdle {
					if m.irVersion.Load() != compiledIRVer {
						if disp := m.currentFrontDispatcher(); disp != nil {
							disp.SetDataAdmissionPaused(false)
							disp.SetFallbackBuffering(false)
						}
						cleanupCandidateProc(newProc, newDone)
						continue candidateAttemptLoop
					}
					disp := m.currentFrontDispatcher()
					idleOK, cN, cState, cErr := m.pauseAndConfirmSlotIdle(disp, oldSlotName, oldClashURL, oldSecret, sharedDrainDeadline)
					if idleOK {
						if hook := m.getSharedPreRouteHook(); hook != nil {
							hook()
						}
						if m.irVersion.Load() != compiledIRVer {
							if disp != nil {
								disp.SetDataAdmissionPaused(false)
								disp.SetFallbackBuffering(false)
							}
							cleanupCandidateProc(newProc, newDone)
							continue candidateAttemptLoop
						}
						// 切流前强制复检候选退出信号与服务健康（防止最后一次等待期间候选退出或假死）
						candStillReady := true
						select {
						case <-newDone:
							candStillReady = false
						default:
						}
						if candStillReady {
							candStillReady = m.probeCoreHealthForWithPorts(newProc, newDone, target, slotClashURL, clashSecret, slotOpts.MixedPort, 900*time.Millisecond)
						}
						if !candStillReady {
							if disp != nil {
								disp.SetDataAdmissionPaused(false)
								disp.SetFallbackBuffering(false)
							}
							errMsg := fmt.Sprintf("共享地址池切流前复检发现候选槽 %s (slot-%s) 已退出或失去响应，仅回收候选并保持原核运行", target, targetSlotName)
							m.setLastCoreError(errMsg)
							cleanupCandidateProc(newProc, newDone)
							restoreTargetSlotFile()
							return deferBusySwitch(errMsg, fmt.Errorf("%s", errMsg))
						}
						if candIR != nil && !m.frontDispatcherMatchesIR(candIR) {
							ok, rbErr := m.ensureFrontDispatcherForOS(candIR, m.effectiveMBBOS())
							if rbErr != nil || !ok {
								if disp != nil {
									disp.SetDataAdmissionPaused(false)
									disp.SetFallbackBuffering(false)
								}
								errMsg := fmt.Sprintf("前置监听无损热重绑失败: %v", rbErr)
								if rbErr != nil {
									errMsg = rbErr.Error()
								}
								m.setLastCoreError(errMsg)
								cleanupCandidateProc(newProc, newDone)
								restoreTargetSlotFile()
								return recoverOrFailMBB(errMsg, rbErr)
							}
						}
						routeErr, rbFailed := applyMBBFakeIPRoutesWithPools(newPoolCIDR, oldPoolCIDR, slotOpts.TunInterface, fallbackOldTun, false, ipv6Enabled)
						if routeErr != nil {
							if disp != nil {
								disp.SetDataAdmissionPaused(false)
								disp.SetFallbackBuffering(false)
							}
							errMsg := fmt.Sprintf("新槽 %s (slot-%s) Fake-IP 路由安装失败 (%v)，已保持原槽与排空状态不变", target, targetSlotName, routeErr)
							if rbFailed {
								errMsg = fmt.Sprintf("新槽 %s (slot-%s) Fake-IP 路由安装且回滚失败 (%v)，触发自愈重建", target, targetSlotName, routeErr)
							}
							m.setLastCoreError(errMsg)
							m.log("ERROR", "ENGINE", "❌ [MBB] "+errMsg)
							cleanupCandidateProc(newProc, newDone)
							restoreTargetSlotFile()
							if rbFailed && hasLiveOldCore {
								prevBin := "mihomo"
								if fromEngine == schema.EngineSingbox {
									prevBin = "sing-box"
								}
								m.stopCurrentCore(prevBin)
								if oldSlotName != "" {
									oldOpts := compiler.DefaultSlotOptions(oldSlotName)
									_ = m.waitForPortsRelease([]int{oldOpts.DNSPort, oldOpts.MixedPort, oldOpts.ClashAPIPort}, 1200*time.Millisecond)
								}
								hasLiveOldCore = false
							}
							return recoverOrFailMBB(errMsg, routeErr)
						}
						// FIB 路由已指向新 TUN 且 FrontDispatcher 新数据连接处于暂停态；
						// 在切走上游并停旧核前再次核实旧槽无迟到连接，若有迟到 TUN 连接则立即回滚 FIB 并核对主错误与回滚结果！
						lateConns, postRouteState, postRouteErr := m.querySlotDrainState(disp, oldSlotName, oldClashURL, oldSecret, 250*time.Millisecond)
						// The new route is already installed. A confirmed exit cannot have late flows.
						if postRouteState == slotConnIdle || m.forgetExitedSlotLocked() {
							sharedPoolDrainedOld = true
							break candidateAttemptLoop
						}
						restoreErr, rbFailLate := applyMBBFakeIPRoutesWithPools(oldPoolCIDR, newPoolCIDR, oldTunIface, slotOpts.TunInterface, false, ipv6Enabled)
						oldRouteVerified := restoreErr == nil && !rbFailLate
						if oldRouteVerified && mbbRouteGOOS == "linux" && !isMBBTunDisabled() && oldPoolCIDR != "" && oldTunIface != "" {
							conntrackExecMu.Lock()
							owned, _, ownErr := routeOwnedByDevLocked(false, oldPoolCIDR, oldTunIface)
							conntrackExecMu.Unlock()
							oldRouteVerified = ownErr == nil && owned
						}
						if !oldRouteVerified {
							// 切回旧 TUN 路由失败：绝不能在 FIB 仍指向候选槽时解暂停至旧槽并杀掉候选槽（会导致 Fake-IP 黑洞）！
							// 优先确保健康候选槽接管可用转发路径，将旧槽转入无路由摘除的后台自然排空，并显式报告降级状态。
							candRouteErr, _ := applyMBBFakeIPRoutesWithPools(newPoolCIDR, "", slotOpts.TunInterface, "", false, ipv6Enabled)
							if candRouteErr == nil {
								if disp != nil {
									disp.setSlotUpstreams(slotDNSAddr, slotMixedAddr, slotClashAddr, frontDispatcherClashBindHost(candIR) == "0.0.0.0")
								}
								cleanupSwitchAdmission()
								m.setCurrentProc(newProc)
								m.recordActiveBinaryIdentity(binPath)
								m.logPipes = newPipes
								m.procDone = newDone
								m.activeEngine = target
								m.setActiveFakeIPCIDRLocked(newPoolCIDR)
								m.armEpochSideEffectContextLocked()
								if candIR != nil {
									candApplied := candIR.Clone()
									candApplied.Meta.ActiveEngine = target
									m.publishRuntimeIRLocked(candApplied, target)
									if m.irVersion.Load() == compiledIRVer {
										m.ir = candApplied
										appliedVer := m.irVersion.Add(1)
										m.appliedIRVersion = appliedVer
										if data, mErr := json.MarshalIndent(m.ir, "", "  "); mErr == nil {
											_ = schema.WriteFileAtomicSecure(filepath.Join(layout.DataDir, "config.ir.json"), data)
										}
										m.persistLastKnownGoodLocked(layout, target, configFileName, configData)
									} else {
										m.lastKnownGoodIR = candApplied.Clone()
										if data, err := json.MarshalIndent(candApplied, "", "  "); err == nil {
											_ = os.MkdirAll(layout.DataDir, 0700)
											_ = schema.WriteFileAtomicSecure(filepath.Join(layout.DataDir, "config.last-known-good.json"), data)
										}
									}
								}
								m.mbbMu.Lock()
								m.activeSlot = targetSlotName
								m.activeTunIface = slotOpts.TunInterface
								m.activeSlotSecret = clashSecret
								m.mbbMu.Unlock()
								m.coreReady.Store(true)
								gen := m.drainGen.Add(1)
								oldBin := "mihomo"
								if fromEngine == schema.EngineSingbox {
									oldBin = "sing-box"
								}
								oldSlotOpts := compiler.DefaultSlotOptions(oldSlotName)
								maxDur := strategy.MaxDrainDuration
								if maxDur < strategy.DrainDuration {
									maxDur = strategy.DrainDuration
								}
								if maxDur <= 0 {
									maxDur = 8 * time.Second
								}
								dr := &drainingSlotState{
									gen:         gen,
									slot:        oldSlotName,
									engine:      fromEngine,
									binName:     oldBin,
									tunIface:    oldTunIface,
									poolCIDR:    "",
									ports:       []int{oldSlotOpts.DNSPort, oldSlotOpts.MixedPort, oldSlotOpts.ClashAPIPort},
									clashURL:    oldClashURL,
									clashSecret: oldSecret,
									proc:        oldProc,
									done:        oldDone,
									maxDeadline: time.Now().Add(maxDur),
									pollStep:    2 * time.Second,
								}
								dr.timer = time.AfterFunc(maxDur, func() {
									m.finishDrainingSlot(gen)
								})
								m.mbbMu.Lock()
								m.draining = dr
								m.mbbMu.Unlock()
								errMsg := fmt.Sprintf("检测到迟到共享池连接 (active=%d, err=%v) 且切回旧槽路由失败 (err=%v, rbFail=%v)，已保留候选槽 %s (%s) 承接转发并进入降级观察",
									lateConns, postRouteErr, restoreErr, rbFailLate, target, slotOpts.TunInterface)
								m.setLastCoreError(errMsg)
								m.setLifecycleState(LifecycleDegraded, errMsg)
								m.log("ERROR", "ENGINE", "⚠️ [MBB] "+errMsg)
								res.MBBUsed = true
								res.MBBDraining = true
								res.Success = false
								res.RolledBack = false
								res.ErrorMessage = errMsg
								res.LifecycleState = LifecycleDegraded
								m.lastResult = res
								return res, fmt.Errorf("%s", errMsg)
							}
							if disp != nil {
								disp.SetDataAdmissionPaused(false)
								disp.SetFallbackBuffering(false)
							}
							errMsg := fmt.Sprintf("检测到迟到共享池连接 (active=%d, err=%v) 且新旧槽路由恢复均失败 (%v / %v)",
								lateConns, postRouteErr, restoreErr, candRouteErr)
							m.setLastCoreError(errMsg)
							cleanupCandidateProc(newProc, newDone)
							restoreTargetSlotFile()
							if hasLiveOldCore {
								prevBin := "mihomo"
								if fromEngine == schema.EngineSingbox {
									prevBin = "sing-box"
								}
								m.stopCurrentCore(prevBin)
								hasLiveOldCore = false
							}
							return recoverOrFailMBB(errMsg, fmt.Errorf("%s", errMsg))
						}
						if disp != nil {
							disp.SetDataAdmissionPaused(false)
							disp.SetFallbackBuffering(false)
						}
						activeConns, probeState, probeErr = lateConns, postRouteState, postRouteErr
					} else {
						activeConns, probeState, probeErr = cN, cState, cErr
					}
				}
				if m.forgetExitedSlotLocked() {
					hasLiveOldCore = false
					if m.irVersion.Load() != compiledIRVer {
						if disp := m.currentFrontDispatcher(); disp != nil {
							disp.SetDataAdmissionPaused(false)
							disp.SetFallbackBuffering(false)
						}
						cleanupCandidateProc(newProc, newDone)
						continue candidateAttemptLoop
					}
					break
				}
				if m.stopping || m.stoppingFlag.Load() || !time.Now().Before(sharedDrainDeadline) {
					if disp := m.currentFrontDispatcher(); disp != nil {
						disp.SetDataAdmissionPaused(false)
						disp.SetFallbackBuffering(false)
					}
					errMsg := fmt.Sprintf("共享 Fake-IP 地址池 (%s -> %s) 旧槽仍有活跃连接未排空 (active=%d, err=%v)，已推迟替换以保护现存转发会话",
						oldPoolCIDR, newPoolCIDR, activeConns, probeErr)
					m.setLastCoreError(errMsg)
					m.log("WARN", "ENGINE", "⏳ [MBB] "+errMsg)
					cleanupCandidateProc(newProc, newDone)
					restoreTargetSlotFile()
					return deferBusySwitch(errMsg, fmt.Errorf("%s", errMsg))
				}
				select {
				case <-newDone:
					if disp := m.currentFrontDispatcher(); disp != nil {
						disp.SetDataAdmissionPaused(false)
						disp.SetFallbackBuffering(false)
					}
					errMsg := fmt.Sprintf("共享地址池等待排空期间候选槽 %s (slot-%s) 提前退出，已保持原核零中断运行", target, targetSlotName)
					m.setLastCoreError(errMsg)
					cleanupCandidateProc(newProc, newDone)
					restoreTargetSlotFile()
					return deferBusySwitch(errMsg, fmt.Errorf("%s", errMsg))
				default:
				}
				sleepDur := pollStep
				if rem := time.Until(sharedDrainDeadline); rem < sleepDur {
					sleepDur = rem
				}
				if sleepDur <= 0 {
					sleepDur = 5 * time.Millisecond
				}
				m.mu.Unlock()
				time.Sleep(sleepDur)
				m.mu.Lock()
			}
		}

		// 非共享池等待路径（冷启动、串行接力或异池并行排空）：先无损切换受影响的监听器，再安装 FIB 路由并跳出
		if candIR != nil && !m.frontDispatcherMatchesIR(candIR) {
			ok, rbErr := m.ensureFrontDispatcherForOS(candIR, m.effectiveMBBOS())
			if rbErr != nil || !ok {
				if disp := m.currentFrontDispatcher(); disp != nil {
					disp.SetDataAdmissionPaused(false)
					disp.SetFallbackBuffering(false)
				}
				errMsg := fmt.Sprintf("前置监听无损热重绑失败: %v", rbErr)
				if rbErr != nil {
					errMsg = rbErr.Error()
				}
				m.setLastCoreError(errMsg)
				cleanupCandidateProc(newProc, newDone)
				restoreTargetSlotFile()
				return recoverOrFailMBB(errMsg, rbErr)
			}
		}
		if routeErr, rbFailed := applyMBBFakeIPRoutesWithPools(newPoolCIDR, oldPoolCIDR, slotOpts.TunInterface, fallbackOldTun, keepOldDraining, ipv6Enabled); routeErr != nil {
			if disp := m.currentFrontDispatcher(); disp != nil {
				disp.SetDataAdmissionPaused(false)
				disp.SetFallbackBuffering(false)
			}
			errMsg := fmt.Sprintf("新槽 %s (slot-%s) Fake-IP 路由安装失败 (%v)，已保持原槽与排空状态不变", target, targetSlotName, routeErr)
			if rbFailed {
				errMsg = fmt.Sprintf("新槽 %s (slot-%s) Fake-IP 路由安装且回滚失败 (%v)，触发自愈重建", target, targetSlotName, routeErr)
			}
			m.setLastCoreError(errMsg)
			m.log("ERROR", "ENGINE", "❌ [MBB] "+errMsg)
			cleanupCandidateProc(newProc, newDone)
			restoreTargetSlotFile()
			if rbFailed && hasLiveOldCore {
				prevBin := "mihomo"
				if fromEngine == schema.EngineSingbox {
					prevBin = "sing-box"
				}
				m.stopCurrentCore(prevBin)
				if oldSlotName != "" {
					oldOpts := compiler.DefaultSlotOptions(oldSlotName)
					_ = m.waitForPortsRelease([]int{oldOpts.DNSPort, oldOpts.MixedPort, oldOpts.ClashAPIPort}, 1200*time.Millisecond)
				}
				hasLiveOldCore = false
			}
			return recoverOrFailMBB(errMsg, routeErr)
		}
		break
	}

	res.MBBUsed = true
	res.MBBDraining = keepOldDraining
	if disp := m.currentFrontDispatcher(); disp != nil {
		disp.setSlotUpstreams(slotDNSAddr, slotMixedAddr, slotClashAddr, frontDispatcherClashBindHost(candIR) == "0.0.0.0")
	}
	cleanupSwitchAdmission()
	// 切换主控指针到新槽
	m.setCurrentProc(newProc)
	m.recordActiveBinaryIdentity(binPath)
	m.logPipes = newPipes
	m.procDone = newDone
	m.activeEngine = target
	m.setActiveFakeIPCIDRLocked(newPoolCIDR)
	m.armEpochSideEffectContextLocked()
	m.clearLastCoreError()
	if candIR != nil {
		m.ir = candIR
	}
	if m.ir != nil && m.ir.Network.ClashAPIPort > 0 {
		m.clashAPI = config.ResolveClashAPIBase(m.ir.Network.ClashAPIPort)
	}
	m.mbbMu.Lock()
	m.activeSlot = targetSlotName
	m.activeTunIface = slotOpts.TunInterface
	m.activeSlotSecret = clashSecret
	m.mbbMu.Unlock()
	if sharedPoolDrainedOld && oldProc != nil {
		oldBin := "mihomo"
		if fromEngine == schema.EngineSingbox {
			oldBin = "sing-box"
		}
		oldSlotOpts := compiler.DefaultSlotOptions(oldSlotName)
		stopSpecificProcess(oldProc, oldDone, oldBin, HotSwitchGracePeriod)
		m.cleanupDrainingSlotLinkForOS(&drainingSlotState{
			slot:     oldSlotName,
			engine:   fromEngine,
			binName:  oldBin,
			tunIface: oldTunIface,
		}, mbbRouteGOOS)
		_ = m.waitForPortsRelease([]int{oldSlotOpts.DNSPort, oldSlotOpts.MixedPort, oldSlotOpts.ClashAPIPort}, 1200*time.Millisecond)
	}
	// 将旧核转入排空期（25s / 8s），不强杀、不清 conntrack，到期后优雅停机并把整个 /15 归口至新槽
	if keepOldDraining {
		gen := m.drainGen.Add(1)
		oldBin := "mihomo"
		if fromEngine == schema.EngineSingbox {
			oldBin = "sing-box"
		}
		oldSlotOpts := compiler.DefaultSlotOptions(oldSlotName)
		maxDur := strategy.MaxDrainDuration
		if maxDur < strategy.DrainDuration {
			maxDur = strategy.DrainDuration
		}
		drainingPoolCIDR := ""
		if oldPoolCIDR != "" && areFakeIPPoolsDisjoint(oldPoolCIDR, newPoolCIDR) {
			drainingPoolCIDR = oldPoolCIDR
			if mbbRouteGOOS == "linux" && !isMBBTunDisabled() && oldTunIface != "" {
				conntrackExecMu.Lock()
				owned, _, showErr := routeOwnedByDevLocked(false, oldPoolCIDR, oldTunIface)
				conntrackExecMu.Unlock()
				if showErr == nil && !owned {
					drainingPoolCIDR = ""
				}
			}
		}
		dr := &drainingSlotState{
			gen:         gen,
			slot:        oldSlotName,
			engine:      fromEngine,
			binName:     oldBin,
			tunIface:    oldTunIface,
			poolCIDR:    drainingPoolCIDR,
			ports:       []int{oldSlotOpts.DNSPort, oldSlotOpts.MixedPort, oldSlotOpts.ClashAPIPort},
			clashURL:    fmt.Sprintf("http://127.0.0.1:%d", oldSlotOpts.ClashAPIPort),
			clashSecret: oldSecret,
			proc:        oldProc,
			done:        oldDone,
			maxDeadline: time.Now().Add(maxDur),
			pollStep:    2 * time.Second,
		}
		dr.timer = time.AfterFunc(strategy.DrainDuration, func() {
			m.finishDrainingSlot(gen)
		})
		m.mbbMu.Lock()
		m.draining = dr
		m.mbbMu.Unlock()
		m.log("INFO", "ENGINE", fmt.Sprintf("🌊 [Make-Before-Break] 新槽 %s (%s) 原子切流完成！旧核 %s (%s) 进入 %ds 只出不进排空期，长连接零中断", target, slotOpts.TunInterface, fromEngine, oldTunIface, int(strategy.DrainDuration.Seconds())))
	} else {
		m.log("INFO", "ENGINE", fmt.Sprintf("⚡ [Make-Before-Break] %s (%s) 切流就绪 (%s)", target, slotOpts.TunInterface, strategy.Reason))
	}
	// Step 6: 持久化 LKG，发布状态并释放 switching/mu 后恢复策略组选择
	snapCopy := make(map[string]string, len(snapshot))
	for k, v := range snapshot {
		snapCopy[k] = v
	}
	res.StopCostMs = dStop
	res.StartupCostMs = dStart
	res.ElapsedMs = time.Since(startTime).Milliseconds()
	res.TotalCostMs = res.ElapsedMs
	if m.ir != nil {
		res.ActiveRules = len(m.ir.Rules)
		m.ir.Meta.ActiveEngine = target
		appliedVer := m.irVersion.Add(1)
		m.appliedIRVersion = appliedVer
		m.precompiledMu.Lock()
		m.precompiledConfig = make(map[schema.EngineType][]byte)
		m.precompiledMu.Unlock()
		if data, mErr := json.MarshalIndent(m.ir, "", "  "); mErr == nil {
			_ = schema.WriteFileAtomicSecure(filepath.Join(layout.DataDir, "config.ir.json"), data)
		}
	}
	canonicalData := configData
	if m.ir != nil {
		if target == schema.EngineMihomo {
			if stdBytes, cErr := compiler.BuildMihomo(m.ir); cErr == nil && len(stdBytes) > 0 {
				canonicalData = stdBytes
			}
		} else {
			if stdBytes, cErr := compiler.BuildSingBox(m.ir); cErr == nil && len(stdBytes) > 0 {
				canonicalData = stdBytes
			}
		}
	}
	_ = schema.WriteFileAtomicSecure(filepath.Join(etcDir, configFileName), canonicalData)
	m.persistLastKnownGoodLocked(layout, target, configFileName, canonicalData)
	m.publishRuntimeIRLocked(m.ir, target)
	m.coreReady.Store(true)
	m.setLifecycleState(LifecycleRunning, fmt.Sprintf("%s 运行就绪 (%s)", target, slotOpts.TunInterface))
	res.Success = true
	res.LifecycleState = LifecycleRunning
	m.reclaimOSMemory()
	select {
	case m.statusCh <- target:
	default:
	}
	m.finalizePublishedSwitch(switchEpoch, target, res, releaseSwitchState, slotClashURL, clashSecret, snapCopy, func() {
		netutil.SafeGo("PrewarmEngineMBB", func() { m.prewarmEngineForEpoch(target, switchEpoch) })
	})
	log.Printf("⏱️ [MBB Timing] Snapshot:%dms Compile:%dms Stop:%dms Start:%dms Probe:%dms Restore:%d -> Total:%dms (slot-%s, %s)",
		dSnapshot, dCompile, dStop, dStart, dProbe, res.RestoredGroups, res.ElapsedMs, targetSlotName, strategy.Reason)
	return res, nil
}

func (m *Manager) rollbackMBBLocked(
	eng schema.EngineType,
	preferredSlot string,
	etcDir string,
	layout config.StoreLayout,
	snapshot map[string]string,
	prevSlotBytes []byte,
	preserveNewerPendingIR bool,
) (mbbRollbackOutcome, string) {
	if eng == "" {
		return mbbRollbackFailed, ""
	}
	m.setLifecycleState(LifecycleRollingBack, fmt.Sprintf("异常回退至上一可用核心 %s", eng))
	log.Printf("🛡️ [MBB] Initiating emergency self-healing rollback to %s...", eng)
	if strings.TrimSpace(etcDir) == "" {
		etcDir = layout.EtcDir
	}
	_ = os.MkdirAll(etcDir, 0700)
	rbSlot := preferredSlot
	if rbSlot != "a" && rbSlot != "b" {
		rbSlot = "a"
	}
	rbOpts := compiler.DefaultSlotOptions(rbSlot)
	_ = m.waitForPortsRelease([]int{rbOpts.DNSPort, rbOpts.MixedPort, rbOpts.ClashAPIPort}, 1500*time.Millisecond)
	binName := "mihomo"
	slotCfgName := fmt.Sprintf("config.slot-%s.yaml", rbSlot)
	if eng == schema.EngineSingbox {
		binName = "sing-box"
		slotCfgName = fmt.Sprintf("config.slot-%s.json", rbSlot)
	}
	lkgIR := m.resolveLastKnownGoodIRLocked()
	seedIR := lkgIR
	if seedIR == nil && m.ir != nil {
		seedIR = m.ir.Clone()
	}
	slotCfgPath := filepath.Join(etcDir, slotCfgName)
	var cfgBytes []byte
	if preferredSlot == rbSlot && len(prevSlotBytes) > 0 {
		cfgBytes = prevSlotBytes
	} else if seedIR != nil {
		var cErr error
		if eng == schema.EngineMihomo {
			cfgBytes, cErr = compiler.BuildMihomoWithSlot(seedIR, &rbOpts)
		} else {
			cfgBytes, cErr = compiler.BuildSingBoxWithSlot(seedIR, &rbOpts)
		}
		if cErr != nil {
			log.Printf("🚨 [MBB] Rollback slot compile for %s failed: %v", eng, cErr)
			return mbbRollbackFailed, cErr.Error()
		}
	}
	if len(cfgBytes) > 0 {
		if wErr := schema.WriteFileAtomicSecure(slotCfgPath, cfgBytes); wErr != nil {
			log.Printf("🚨 [MBB] Rollback slot write for %s failed: %v", eng, wErr)
			return mbbRollbackFailed, wErr.Error()
		}
	}
	if eng == schema.EngineMihomo {
		prepareMihomoTmpfsCacheDB(etcDir)
	}
	binPath := m.findBinary(binName)
	cmd := m.buildCmd(eng, binPath, etcDir, slotCfgPath)
	pipeWG, rbPipes, err := m.startEngineProcessWithPipes(eng, cmd, nil)
	if err != nil {
		log.Printf("🚨 [MBB] Critical: rollback to %s failed: %v", eng, err)
		return mbbRollbackFailed, err.Error()
	}
	rbProc := cmd.Process
	rbDone := make(chan struct{})
	log.Printf("🛡️ [MBB] Rollback process for %s (slot-%s) started with PID %d", eng, rbSlot, rbProc.Pid)
	netutil.SafeGo("WaitRollbackEngineMBB", func() {
		m.waitEngineProcess(eng, cmd, pipeWG, rbDone)
	})
	rbClashURL := fmt.Sprintf("http://127.0.0.1:%d", rbOpts.ClashAPIPort)
	rbDNSAddr := fmt.Sprintf("127.0.0.1:%d", rbOpts.DNSPort)
	rbMixedAddr := fmt.Sprintf("127.0.0.1:%d", rbOpts.MixedPort)
	rbClashAddr := fmt.Sprintf("127.0.0.1:%d", rbOpts.ClashAPIPort)
	clashSecret := ""
	if seedIR != nil {
		clashSecret = seedIR.Network.ClashSecret
	}
	if m.probeCoreHealthForWithPorts(rbProc, rbDone, eng, rbClashURL, clashSecret, rbOpts.MixedPort, 3*time.Second) {
		ipv6Enabled := seedIR != nil && seedIR.Network.IPv6
		rbPoolCIDR, _, rbPoolErr := resolveIRCoreFakeIPCIDRWithErr(seedIR, eng)
		if rbPoolErr != nil {
			log.Printf("🚨 [MBB] Critical: rollback Fake-IP pool validation for %s failed: %v", eng, rbPoolErr)
			m.setLastCoreError(rbPoolErr.Error())
			stopSpecificProcess(rbProc, rbDone, binName, HotSwitchGracePeriod)
			_ = m.waitForPortsRelease([]int{rbOpts.DNSPort, rbOpts.MixedPort, rbOpts.ClashAPIPort}, 1500*time.Millisecond)
			return mbbRollbackFailed, rbPoolErr.Error()
		}
		if rErr, _ := applyMBBFakeIPRoutesWithPools(rbPoolCIDR, "", rbOpts.TunInterface, "", false, ipv6Enabled); rErr != nil {
			log.Printf("🚨 [MBB] Critical: rollback Fake-IP route setup for %s failed: %v", eng, rErr)
			m.setLastCoreError(rErr.Error())
			stopSpecificProcess(rbProc, rbDone, binName, HotSwitchGracePeriod)
			_ = m.waitForPortsRelease([]int{rbOpts.DNSPort, rbOpts.MixedPort, rbOpts.ClashAPIPort}, 1500*time.Millisecond)
			return mbbRollbackFailed, rErr.Error()
		}
		var rebindErr error
		if seedIR != nil && !m.frontDispatcherMatchesIR(seedIR) {
			_, rebindErr = m.ensureFrontDispatcherForOS(seedIR, m.effectiveMBBOS())
		} else if m.currentFrontDispatcher() == nil || !m.currentFrontDispatcher().IsStarted() {
			_, rebindErr = m.ensureFrontDispatcherForOS(seedIR, m.effectiveMBBOS())
		}
		disp := m.currentFrontDispatcher()
		if disp != nil && disp.IsStarted() {
			disp.setSlotUpstreams(rbDNSAddr, rbMixedAddr, rbClashAddr, frontDispatcherClashBindHost(seedIR) == "0.0.0.0")
			disp.SetDataAdmissionPaused(false)
			disp.SetFallbackBuffering(false)
		}
		upDNS, upMixed, upClash := "", "", ""
		if disp != nil {
			upDNS, upMixed, upClash = disp.CurrentUpstreams()
		}
		upstreamsOK := disp != nil && disp.IsStarted() &&
			upDNS == rbDNSAddr && upMixed == rbMixedAddr && upClash == rbClashAddr
		if !upstreamsOK {
			lnFailMsg := fmt.Sprintf("回退核心 %s 外部前置监听绑定与上游恢复失败 (rebindErr=%v, dispStarted=%v, upstreams=%s/%s/%s)",
				eng, rebindErr, disp != nil && disp.IsStarted(), upDNS, upMixed, upClash)
			log.Printf("🚨 [MBB] Critical: %s; stopping unreachable rollback process", lnFailMsg)
			m.setLastCoreError(lnFailMsg)
			if _, _, isoErr := isolateOutgoingTunFakeIPRoutes(rbPoolCIDR, rbOpts.TunInterface, ipv6Enabled); isoErr != nil {
				log.Printf("⚠️ [MBB] Critical: failed to detach Fake-IP routes on unreachable rollback TUN %s: %v", rbOpts.TunInterface, isoErr)
			}
			stopSpecificProcess(rbProc, rbDone, binName, HotSwitchGracePeriod)
			// The rollback slot is no longer reachable. Retiring an active slot as
			// a draining slot would re-install the supernet onto the dead interface.
			m.mbbMu.Lock()
			if m.activeTunIface == rbOpts.TunInterface {
				m.activeSlot, m.activeTunIface, m.activeSlotSecret = "", "", ""
			}
			m.mbbMu.Unlock()
			if mbbRouteGOOS == "linux" && !isMBBTunDisabled() {
				conntrackExecMu.Lock()
				_ = ipRouteCmdRunner("link", "del", rbOpts.TunInterface)
				conntrackExecMu.Unlock()
			}
			_ = m.waitForPortsRelease([]int{rbOpts.DNSPort, rbOpts.MixedPort, rbOpts.ClashAPIPort}, 1500*time.Millisecond)
			return mbbRollbackFailed, lnFailMsg
		}
		m.setCurrentProc(rbProc)
		m.recordActiveBinaryIdentity(binPath)
		m.logPipes = rbPipes
		m.procDone = rbDone
		if !preserveNewerPendingIR {
			m.restoreIRFromLKGLocked(layout, eng, snapshot)
		}
		m.activeEngine = eng
		m.setActiveFakeIPCIDRLocked(rbPoolCIDR)
		m.armEpochSideEffectContextLocked()
		rbRuntime := seedIR
		if rbRuntime == nil {
			rbRuntime = m.ir
		}
		if rbRuntime != nil {
			rbRuntime = rbRuntime.Clone()
			rbRuntime.Meta.ActiveEngine = eng
			applySnapshotSelectionsToIR(rbRuntime, snapshot)
		}
		listenerDegraded := rebindErr != nil || (seedIR != nil && !m.frontDispatcherMatchesIR(seedIR))
		if listenerDegraded && rbRuntime != nil {
			dA, mA, cA := disp.LocalAddrs()
			rbRuntime.Network.DNSPort = parseBoundListenerPort(dA, rbRuntime.Network.DNSPort)
			rbRuntime.Network.MixedPort = parseBoundListenerPort(mA, rbRuntime.Network.MixedPort)
			rbRuntime.Network.ClashAPIPort = parseBoundListenerPort(cA, rbRuntime.Network.ClashAPIPort)
		}
		if rbRuntime != nil {
			m.publishRuntimeIRLocked(rbRuntime, eng)
		}
		m.mbbMu.Lock()
		m.activeSlot = rbSlot
		m.activeTunIface = rbOpts.TunInterface
		m.activeSlotSecret = clashSecret
		m.mbbMu.Unlock()
		m.coreReady.Store(true)
		m.restoreClashStateWithMeta(rbClashURL, clashSecret, snapshot)
		if listenerDegraded {
			dA, mA, cA := disp.LocalAddrs()
			degMsg := fmt.Sprintf("回退核心 %s 已恢复转发，但原监听恢复失败 (%v)，当前降级监听 DNS=%s Mixed=%s ClashAPI=%s",
				eng, rebindErr, dA, mA, cA)
			m.setLastCoreError(degMsg)
			m.setLifecycleState(LifecycleDegraded, degMsg)
			log.Printf("⚠️ [MBB] %s", degMsg)
			return mbbRollbackDegraded, degMsg
		}
		m.clearLastCoreError()
		m.setLifecycleState(LifecycleRunning, fmt.Sprintf("已自动回退至上一可用快照 (%s)", eng))
		log.Printf("✅ [MBB] Self-healing rollback to %s (slot-%s) succeeded! Network & LKG IR preserved.", eng, rbSlot)
		return mbbRollbackClean, ""
	}
	log.Printf("🚨 [MBB] Critical: rollback process %s failed health probe; stopping orphaned rollback process", eng)
	stopSpecificProcess(rbProc, rbDone, binName, HotSwitchGracePeriod)
	_ = m.waitForPortsRelease([]int{rbOpts.DNSPort, rbOpts.MixedPort, rbOpts.ClashAPIPort}, 1500*time.Millisecond)
	return mbbRollbackFailed, "rollback process failed health probe"
}

func (m *Manager) finishDrainingSlot(gen uint64) {
	m.drainOpMu.Lock()
	defer m.drainOpMu.Unlock()
	m.mbbMu.Lock()
	dr := m.draining
	if dr == nil || dr.gen != gen {
		m.mbbMu.Unlock()
		return
	}
	stopping := m.stoppingFlag.Load()
	clashURL := dr.clashURL
	clashSecret := dr.clashSecret
	maxDeadline := dr.maxDeadline
	pollStep := dr.pollStep
	procDone := dr.done
	m.mbbMu.Unlock()

	procExited := false
	if procDone != nil {
		select {
		case <-procDone:
			procExited = true
		default:
		}
	}

	if !stopping && !procExited && clashURL != "" && !maxDeadline.IsZero() && time.Now().Before(maxDeadline) {
		activeConns, probeState, probeErr := m.querySlotDrainState(m.currentFrontDispatcher(), dr.slot, clashURL, clashSecret, 400*time.Millisecond)
		if probeState == slotConnActive || probeState == slotConnUnknown {
			m.mbbMu.Lock()
			if m.draining == dr && dr.gen == gen && !m.stoppingFlag.Load() {
				if rem := time.Until(maxDeadline); rem > 0 {
					step := pollStep
					if step <= 0 {
						step = 2 * time.Second
					}
					if rem < step {
						step = rem
					}
					dr.timer = time.AfterFunc(step, func() {
						m.finishDrainingSlot(gen)
					})
					m.mbbMu.Unlock()
					if probeState == slotConnActive {
						log.Printf("⏳ [MBB] 旧槽 slot-%s (%s) 仍有 %d 条活跃连接未自然结束，排空窗口顺延 %v", dr.slot, dr.engine, activeConns, step.Round(10*time.Millisecond))
					} else {
						log.Printf("⏳ [MBB] 旧槽 slot-%s (%s) 连接状态暂不可判定 (%v)，排空窗口保守顺延 %v", dr.slot, dr.engine, probeErr, step.Round(10*time.Millisecond))
					}
					return
				}
			}
			m.mbbMu.Unlock()
		}
	}

	if !m.stoppingFlag.Load() {
		if detachErr := m.detachDrainingSlotRoutesForOS(dr, mbbRouteGOOS); detachErr != nil && !m.stoppingFlag.Load() {
			m.mbbMu.Lock()
			if m.draining != dr || dr.gen != gen {
				m.mbbMu.Unlock()
				return
			}
			dr.routeFailCount++
			failNum := dr.routeFailCount
			step := dr.pollStep
			if step <= 0 {
				step = 2 * time.Second
			}
			willRetry := failNum <= maxDrainRouteRetries
			if willRetry {
				dr.timer = time.AfterFunc(step, func() {
					m.finishDrainingSlot(gen)
				})
			} else {
				dr.timer = nil
			}
			m.mbbMu.Unlock()
			errMsg := fmt.Sprintf("排空槽 slot-%s (%s) 超网路由归口失败 (第 %d/%d 次: %v)，已保留旧槽进程与路由", dr.slot, dr.engine, failNum, maxDrainRouteRetries, detachErr)
			m.setLastCoreError(errMsg)
			m.log("ERROR", "ENGINE", "⚠️ [MBB] "+errMsg)
			return
		}
	} else {
		_ = m.detachDrainingSlotRoutesForOS(dr, mbbRouteGOOS)
	}

	m.mbbMu.Lock()
	if m.draining != dr || dr.gen != gen {
		m.mbbMu.Unlock()
		return
	}
	m.draining = nil
	if dr.timer != nil {
		dr.timer.Stop()
		dr.timer = nil
	}
	m.mbbMu.Unlock()

	log.Printf("🧹 [MBB] 排空窗口结束，优雅回收旧槽 slot-%s (%s, PID=%d)", dr.slot, dr.engine, pidOf(dr.proc))
	if dr.clashURL != "" {
		m.flushConnectionsDirect(dr.clashURL, dr.clashSecret, 200*time.Millisecond)
	}
	stopSpecificProcess(dr.proc, dr.done, dr.binName, HotSwitchGracePeriod)
	m.cleanupDrainingSlotLinkForOS(dr, mbbRouteGOOS)
	if len(dr.ports) > 0 {
		_ = m.waitForPortsRelease(dr.ports, 1200*time.Millisecond)
	}
	m.reclaimOSMemory()
}
