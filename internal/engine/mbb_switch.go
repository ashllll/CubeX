package engine

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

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

// mbbStrategy 描述分级内存下的 Make-Before-Break 热切策略
type mbbStrategy struct {
	Parallel      bool
	DrainDuration time.Duration
	Reason        string
}

// drainingSlotState 记录正在排空的旧核槽位进程、网卡与定时器，用于连续重入 (A->B->A) 精准回收
type drainingSlotState struct {
	gen         uint64
	slot        string
	engine      schema.EngineType
	binName     string
	tunIface    string
	poolCIDR    string
	ports       []int
	clashURL    string
	clashSecret string
	proc        *os.Process
	done        chan struct{}
	timer       *time.Timer
}

// decideMBBStrategy 按宿主机内存档位与实时可用余量决定是否并行预热及排空时长：
//   - >=512MB: 完整并行预热 + 25s 排空
//   - 256-512MB: 先 reclaimOSMemory，且 MemAvailable >= 120MiB 才并行（8s 排空）；否则退避
//   - <=256MB: 自动退避为「不清 conntrack 极速停旧启新 + :53 微缓冲」，确保 0 OOM
func decideMBBStrategy(totalRAMMiB, availRAMMiB int64) mbbStrategy {
	drainOverrideSec := 0
	if raw := strings.TrimSpace(os.Getenv("CUBEX_MBB_DRAIN_SEC")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 60 {
			drainOverrideSec = v
		}
	}
	pickDrain := func(def time.Duration) time.Duration {
		if drainOverrideSec > 0 {
			return time.Duration(drainOverrideSec) * time.Second
		}
		return def
	}
	if totalRAMMiB <= 256 {
		return mbbStrategy{
			Parallel:      false,
			DrainDuration: 0,
			Reason:        fmt.Sprintf("低内存设备 (%dMiB<=256MiB) 启用 0-OOM 快速接力（不清 conntrack + :53 微缓冲）", totalRAMMiB),
		}
	}
	if totalRAMMiB < 512 {
		if availRAMMiB >= 120 {
			return mbbStrategy{
				Parallel:      true,
				DrainDuration: pickDrain(8 * time.Second),
				Reason:        fmt.Sprintf("紧凑内存档 (%dMiB, 可用 %dMiB>=120MiB) 启用短窗并行热切 (8s 排空)", totalRAMMiB, availRAMMiB),
			}
		}
		return mbbStrategy{
			Parallel:      false,
			DrainDuration: 0,
			Reason:        fmt.Sprintf("紧凑内存档实时余量不足 (%dMiB<120MiB) 自动退避快速接力保 0-OOM", availRAMMiB),
		}
	}
	return mbbStrategy{
		Parallel:      true,
		DrainDuration: pickDrain(25 * time.Second),
		Reason:        fmt.Sprintf("标准/高内存档 (%dMiB) 启用完整 Make-Before-Break 并行热切 (25s 排空)", totalRAMMiB),
	}
}

func fakeIPPoolForEngine(eng schema.EngineType) string {
	if schema.NormalizeEngineType(eng) == schema.EngineSingbox {
		return "198.19.0.0/16"
	}
	return "198.18.0.0/16"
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
	var prevWantDNS, prevWantMixed, prevWantClash string
	var prevDNSUp, prevMixedUp, prevClashUp string
	if m.frontDisp != nil && m.frontDisp.IsStarted() {
		if m.frontDisp.MatchesConfiguredAddrs(wantDNS, wantMixed, wantClash) {
			m.mbbMu.Unlock()
			return true, nil
		}
		prevWantDNS, prevWantMixed, prevWantClash = m.frontDisp.ConfiguredAddrs()
		prevDNSUp, prevMixedUp, prevClashUp = m.frontDisp.CurrentUpstreams()
		log.Printf("🔄 [MBB] 监听策略或端口发生变更，热重绑前置分派器 -> DNS=%s, Mixed=%s, ClashAPI=%s", wantDNS, wantMixed, wantClash)
		m.frontDisp.Close()
		m.frontDisp = nil
	}
	// 如果外部端口正被已有旧内核直接占用（例如刚从旧版升级首次热切），先跳过待下次冷启动接管
	disp := NewFrontDispatcher()
	if err := disp.StartWithAddrs(wantDNS, wantMixed, wantClash); err != nil {
		log.Printf("ℹ️ [MBB] 前置分派器暂未接管外部端口 (%v)，本次自动回退经典热切模式", err)
		disp.Close()
		hasLiveMBB := m.activeSlot != "" && m.currentProc != nil
		if hasLiveMBB && prevWantClash != "" {
			rebindErr := fmt.Errorf("front dispatcher rebind failed (%s, %s, %s): %w", wantDNS, wantMixed, wantClash, err)
			rbDisp := NewFrontDispatcher()
			if rbErr := rbDisp.StartWithAddrs(prevWantDNS, prevWantMixed, prevWantClash); rbErr == nil {
				if prevDNSUp != "" || prevMixedUp != "" || prevClashUp != "" {
					rbDisp.SetUpstreams(prevDNSUp, prevMixedUp, prevClashUp)
				}
				m.frontDisp = rbDisp
				m.mbbMu.Unlock()
				log.Printf("🛡️ [MBB] 前置分派器重绑失败，已恢复原监听地址 -> DNS=%s, Mixed=%s, ClashAPI=%s", prevWantDNS, prevWantMixed, prevWantClash)
				return false, rebindErr
			} else {
				rbDisp.Close()
				log.Printf("⚠️ [MBB] 前置分派器恢复原监听地址失败 (%v)", rbErr)
				m.mbbMu.Unlock()
				return false, fmt.Errorf("%w (rollback bind failed: %v)", rebindErr, rbErr)
			}
		}
		if !hasLiveMBB {
			m.activeSlot = ""
			m.activeTunIface = ""
			m.activeSlotSecret = ""
			m.mbbMu.Unlock()
			m.reapDrainingSlot("")
			return false, nil
		}
		m.mbbMu.Unlock()
		return false, nil
	}
	if prevDNSUp != "" || prevMixedUp != "" || prevClashUp != "" {
		disp.SetUpstreams(prevDNSUp, prevMixedUp, prevClashUp)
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

// reapDrainingSlot 在连续重入 (A->B->A) 或停机前彻底回收指定槽位（targetSlot=="" 时回收全部排空槽）
func (m *Manager) reapDrainingSlot(targetSlot string) {
	m.drainOpMu.Lock()
	defer m.drainOpMu.Unlock()
	m.mbbMu.Lock()
	dr := m.draining
	if dr == nil || (targetSlot != "" && dr.slot != targetSlot) {
		m.mbbMu.Unlock()
		return
	}
	m.draining = nil
	if dr.timer != nil {
		dr.timer.Stop()
		dr.timer = nil
	}
	m.mbbMu.Unlock()
	log.Printf("♻️ [MBB] 回收排空槽位 slot-%s (%s, PID=%d, tun=%s)", dr.slot, dr.engine, pidOf(dr.proc), dr.tunIface)
	if dr.clashURL != "" {
		m.flushConnectionsDirect(dr.clashURL, dr.clashSecret, 200*time.Millisecond)
	}
	stopSpecificProcess(dr.proc, dr.done, dr.binName, HotSwitchGracePeriod)
	if runtime.GOOS == "linux" && dr.tunIface != "" {
		conntrackExecMu.Lock()
		m.mbbMu.Lock()
		curActiveTun := m.activeTunIface
		m.mbbMu.Unlock()
		if dr.tunIface != curActiveTun {
			_ = exec.Command(ipBin(), "route", "del", dr.poolCIDR, "dev", dr.tunIface).Run()
			_ = exec.Command(ipBin(), "link", "del", dr.tunIface).Run()
		}
		conntrackExecMu.Unlock()
	}
	if len(dr.ports) > 0 {
		_ = m.waitForPortsRelease(dr.ports, 1200*time.Millisecond)
	}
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

// applyMBBFakeIPRoutes 在原子切流瞬间更新 Fake-IP 路由：
//   - 跨核切换 (198.18.0.0/16 <-> 198.19.0.0/16) 且旧槽正在排空：仅将新核子网指向新 TUN，保留旧核子网在旧 TUN 上继续排空！
//   - 同核重载或无旧槽排空：直接将 198.18.0.0/15 原子切换至新 TUN。
func applyMBBFakeIPRoutes(newEngine, oldEngine schema.EngineType, newTun string, keepOldPoolDraining bool, ipv6Enabled bool) {
	if runtime.GOOS != "linux" || strings.TrimSpace(newTun) == "" {
		return
	}
	conntrackExecMu.Lock()
	defer conntrackExecMu.Unlock()
	_ = exec.Command(ipBin(), "link", "set", "dev", newTun, "up").Run()
	newPool := fakeIPPoolForEngine(newEngine)
	if keepOldPoolDraining && oldEngine != "" && oldEngine != newEngine {
		// 新池立刻切至新槽 TUN，旧池留给正在排空的旧槽 TUN，实现跨池零断流平滑过渡
		_ = exec.Command(ipBin(), "route", "replace", newPool, "dev", newTun).Run()
		if ipv6Enabled {
			_ = exec.Command(ipBin(), "-6", "route", "replace", "fc00::/18", "dev", newTun).Run()
		}
		return
	}
	// 无排空旧池或同核重载：直接收敛整个 198.18.0.0/15 超网到当前活跃槽位
	_ = exec.Command(ipBin(), "route", "replace", "198.18.0.0/15", "dev", newTun).Run()
	_ = exec.Command(ipBin(), "route", "replace", newPool, "dev", newTun).Run()
	if ipv6Enabled {
		_ = exec.Command(ipBin(), "-6", "route", "replace", "fc00::/18", "dev", newTun).Run()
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
) (*SwitchResult, error) {
	totalRAM := perf.DetectTotalRAMMb()
	if totalRAM > 256 && totalRAM < 512 {
		m.reclaimOSMemory()
	}
	availRAM := perf.DetectAvailableRAMMb()
	strategy := decideMBBStrategy(totalRAM, availRAM)
	// Mihomo 共用 etc/cache.db bbolt 文件锁：同核重载时自动退避微缓冲串行接力，规避 cache.db 锁冲突
	if fromEngine == schema.EngineMihomo && target == schema.EngineMihomo && strategy.Parallel {
		strategy.Parallel = false
		strategy.DrainDuration = 0
		strategy.Reason = "Mihomo 同核热重载使用微缓冲串行接力，规避 cache.db 文件锁竞争"
	}
	// 决定目标槽位（与当前活跃槽位交替），并清理连续重入 (A->B->A) 遗留的排空进程
	targetSlotName := m.nextSlotName()
	if !strategy.Parallel {
		m.reapDrainingSlot("")
	} else {
		m.reapDrainingSlot(targetSlotName)
	}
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
	abortLiveSafe := func(errMsg string, cause error) (*SwitchResult, error) {
		if fromEngine != "" && m.currentProc != nil && m.coreReady.Load() {
			m.restoreIRFromLKGLocked(layout, fromEngine, snapshot)
			m.ensureFrontDispatcher(m.ir)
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
	// Step 2: 瞬态编译槽位配置（不污染 config.ir.json）
	m.setLifecycleState(LifecycleRendering, fmt.Sprintf("Make-Before-Break 编译 %s (slot-%s)", target, targetSlotName))
	tCompStart := time.Now()
	var configData []byte
	var compErr error
	if target == schema.EngineMihomo {
		configData, compErr = compiler.BuildMihomoWithSlot(m.ir, &slotOpts)
	} else {
		configData, compErr = compiler.BuildSingBoxWithSlot(m.ir, &slotOpts)
	}
	if compErr != nil {
		errMsg := "slot compile error: " + compErr.Error()
		m.setLastCoreError(errMsg)
		return abortLiveSafe(errMsg, compErr)
	}
	dCompile := time.Since(tCompStart).Milliseconds()
	slotConfigPath := filepath.Join(etcDir, slotConfigName)
	if err := schema.WriteFileAtomicSecure(slotConfigPath, configData); err != nil {
		errMsg := "failed to write slot config: " + err.Error()
		m.setLastCoreError(errMsg)
		return abortLiveSafe(errMsg, err)
	}
	binPath := m.findBinary(binName)
	if portErr := validateIRNetworkPorts(m.ir); portErr != nil {
		m.setLastCoreError(portErr.Error())
		m.log("ERROR", "ENGINE", fmt.Sprintf("❌ 启动前端口契约预检失败 (%s): %v", target, portErr))
		return abortLiveSafe(portErr.Error(), portErr)
	}
	if tunOK, tunReason := CheckTunDevice(); !tunOK {
		m.setLastCoreError(tunReason)
		m.log("ERROR", "ENGINE", fmt.Sprintf("❌ 启动前 TUN 设备预检失败 (%s): %s", target, tunReason))
		return abortLiveSafe(tunReason, fmt.Errorf("%s", tunReason))
	}
	resolvedBin, binErr := ResolveCoreBinaryPath(m.workDir, binName)
	if binErr != nil {
		m.setLastCoreError(binErr.Error())
		m.log("ERROR", "ENGINE", fmt.Sprintf("❌ Make-Before-Break 预检拦截 (%s)，保持当前运行槽位零中断: %v", target, binErr))
		return abortLiveSafe(binErr.Error(), binErr)
	}
	binPath = resolvedBin

	// Step 2.5: Dry-run 预检
	m.setLifecycleState(LifecycleValidating, fmt.Sprintf("校验 %s slot-%s 配置语法", target, targetSlotName))
	if execPath := resolveExecutablePath(binPath); execPath != "" {
		configHash := sha256.Sum256(configData)
		var binSize, binModNano int64
		if st, sErr := os.Stat(execPath); sErr == nil {
			binSize = st.Size()
			binModNano = st.ModTime().UnixNano()
		}
		cacheKey := fmt.Sprintf("mbb:%s:%s:%d:%d:%x", target, targetSlotName, binSize, binModNano, configHash)
		if _, verified := m.dryRunCache.Load(cacheKey); !verified {
			if err := m.dryRunCheck(target, execPath, etcDir, slotConfigPath); err != nil {
				m.setLastCoreError(err.Error())
				return abortLiveSafe("dry-run verification failed: "+err.Error(), err)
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
	// 若内存退避为非并行模式（<=256MB 或余量不足）：开启 :53 微缓冲，快速停旧核（不清 conntrack！）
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
	hasLiveOldCore := fromEngine != "" && m.currentProc != nil
	oldSecret := m.resolveOutgoingSlotSecretLocked()
	if !strategy.Parallel && hasLiveOldCore {
		tStop := time.Now()
		m.frontDisp.SetFallbackBuffering(true)
		defer m.frontDisp.SetFallbackBuffering(false)
		oldClashURL := m.clashAPI
		if oldSlotName != "" {
			oldClashURL = fmt.Sprintf("http://127.0.0.1:%d", compiler.DefaultSlotOptions(oldSlotName).ClashAPIPort)
		}
		m.flushConnectionsDirect(oldClashURL, oldSecret, 200*time.Millisecond)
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
		m.log("INFO", "ENGINE", fmt.Sprintf("🛡️ [MBB 低内存退避] %s（停旧耗时 %dms，保留活跃 conntrack）", strategy.Reason, dStop))
	} else if hasLiveOldCore {
		oldProc = m.currentProc
		oldDone = m.procDone
	}
	recoverOrFailMBB := func(errMsg string, cause error) (*SwitchResult, error) {
		if fromEngine != "" && m.currentProc != nil && m.coreReady.Load() {
			return abortLiveSafe(errMsg, cause)
		}
		if fromEngine != "" && m.rollbackMBBLocked(fromEngine, oldSlotName, etcDir, layout, snapshot, prevOldSlotBytes) {
			res.RolledBack = true
		} else if notifyFailure != nil {
			*notifyFailure = m.markAllCoresDownLocked(errMsg)
		}
		res.Success = false
		res.ErrorMessage = errMsg
		res.LifecycleState = m.GetLifecycleState()
		m.lastResult = res
		return res, cause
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
	// Step 3: 启动新槽位核心（并行期旧核继续 100% 承载流量），使用独立进程级诊断采集规避旧槽日志串扰
	m.setLifecycleState(LifecycleStarting, fmt.Sprintf("并行预热 %s (%s)", target, slotOpts.TunInterface))
	tStart := time.Now()
	m.clearRecentCoreOutput()
	newProcDiag := &coreProcDiag{}
	cmd := m.buildCmd(target, binPath, etcDir, slotConfigPath)
	pipeWG, newPipes, err := m.startEngineProcessWithPipes(target, cmd, newProcDiag)
	if err != nil {
		errMsg := fmt.Sprintf("failed to spawn %s in slot-%s: %v", target, targetSlotName, err)
		m.setLastCoreError(errMsg)
		return recoverOrFailMBB(errMsg, err)
	}
	newProc := cmd.Process
	newDone := make(chan struct{})
	netutil.SafeGo("WaitEngineProcessMBB", func() {
		m.waitEngineProcess(target, cmd, pipeWG, newDone)
	})
	dStart := time.Since(tStart).Milliseconds()
	// Step 4: 新槽三维探针校验（Clash API /version + 内部 MixedPort + 内部 DNS 探针）
	tProbe := time.Now()
	slotClashURL := fmt.Sprintf("http://127.0.0.1:%d", slotOpts.ClashAPIPort)
	slotDNSAddr := fmt.Sprintf("127.0.0.1:%d", slotOpts.DNSPort)
	slotMixedAddr := fmt.Sprintf("127.0.0.1:%d", slotOpts.MixedPort)
	slotClashAddr := fmt.Sprintf("127.0.0.1:%d", slotOpts.ClashAPIPort)
	clashSecret := ""
	if m.ir != nil {
		clashSecret = m.ir.Network.ClashSecret
	}
	healthy := m.probeCoreHealthForWithPorts(newProc, newDone, target, slotClashURL, clashSecret, slotOpts.MixedPort, 6000*time.Millisecond)
	if healthy {
		// 补做内部 DNS 实测探针（最多 800ms）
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
	dProbe := time.Since(tProbe).Milliseconds()
	if !healthy {
		detail := TranslateCoreErrorToChinese(newProcDiag.summarize())
		if detail == "" {
			detail = m.summarizeRecentStderr()
		}
		errMsg := fmt.Sprintf("新槽 %s (slot-%s) 健康探针未通过 (%s)，已保持旧核零中断运行", target, targetSlotName, detail)
		m.setLastCoreError(errMsg)
		stopSpecificProcess(newProc, newDone, binName, HotSwitchGracePeriod)
		_ = m.waitForPortsRelease([]int{slotOpts.DNSPort, slotOpts.MixedPort, slotOpts.ClashAPIPort}, 1200*time.Millisecond)
		if runtime.GOOS == "linux" {
			_ = exec.Command(ipBin(), "link", "del", slotOpts.TunInterface).Run()
		}
		return recoverOrFailMBB(errMsg, fmt.Errorf("%s", errMsg))
	}
	// Step 5: 原子切流！新核已完全就绪，毫秒级切换路由与 :53/:7890/:9090 前置上游指针
	ipv6Enabled := m.ir != nil && m.ir.Network.IPv6
	keepOldDraining := strategy.Parallel && hasLiveOldCore && oldProc != nil
	applyMBBFakeIPRoutes(target, fromEngine, slotOpts.TunInterface, keepOldDraining, ipv6Enabled)
	m.frontDisp.SetUpstreams(slotDNSAddr, slotMixedAddr, slotClashAddr)
	m.frontDisp.SetFallbackBuffering(false)
	// 切换主控指针到新槽
	m.setCurrentProc(newProc)
	m.logPipes = newPipes
	m.procDone = newDone
	m.activeEngine = target
	m.clearLastCoreError()
	if m.ir != nil && m.ir.Network.ClashAPIPort > 0 {
		m.clashAPI = config.ResolveClashAPIBase(m.ir.Network.ClashAPIPort)
	}
	m.mbbMu.Lock()
	m.activeSlot = targetSlotName
	m.activeTunIface = slotOpts.TunInterface
	m.activeSlotSecret = clashSecret
	m.mbbMu.Unlock()
	// 将旧核转入排空期（25s / 8s），不强杀、不清 conntrack，到期后优雅停机并把整个 /15 归口至新槽
	if keepOldDraining {
		gen := m.drainGen.Add(1)
		oldBin := "mihomo"
		if fromEngine == schema.EngineSingbox {
			oldBin = "sing-box"
		}
		oldSlotOpts := compiler.DefaultSlotOptions(oldSlotName)
		dr := &drainingSlotState{
			gen:         gen,
			slot:        oldSlotName,
			engine:      fromEngine,
			binName:     oldBin,
			tunIface:    oldTunIface,
			poolCIDR:    fakeIPPoolForEngine(fromEngine),
			ports:       []int{oldSlotOpts.DNSPort, oldSlotOpts.MixedPort, oldSlotOpts.ClashAPIPort},
			clashURL:    fmt.Sprintf("http://127.0.0.1:%d", oldSlotOpts.ClashAPIPort),
			clashSecret: oldSecret,
			proc:        oldProc,
			done:        oldDone,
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
	// Step 6: 异步恢复策略组选择与持久化 LKG
	snapCopy := make(map[string]string, len(snapshot))
	for k, v := range snapshot {
		snapCopy[k] = v
	}
	netutil.SafeGo("RestoreClashStateMBB", func() {
		if !m.isSwitchEpochActive(switchEpoch, target) {
			return
		}
		count := m.restoreClashStateWithMeta(slotClashURL, clashSecret, snapCopy)
		log.Printf("✨ [MBB] Asynchronous proxy state reconciliation completed (%d groups)", count)
	})
	res.RestoredGroups = len(snapshot)
	res.StopCostMs = dStop
	res.StartupCostMs = dStart
	res.ElapsedMs = time.Since(startTime).Milliseconds()
	res.TotalCostMs = res.ElapsedMs
	if m.ir != nil {
		res.ActiveRules = len(m.ir.Rules)
		m.ir.Meta.ActiveEngine = target
		appliedVer := m.irVersion.Add(1)
		m.appliedIRVersion = appliedVer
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
	m.coreReady.Store(true)
	m.setLifecycleState(LifecycleRunning, fmt.Sprintf("%s 运行就绪 (%s)", target, slotOpts.TunInterface))
	res.Success = true
	res.LifecycleState = LifecycleRunning
	m.lastResult = res
	m.reclaimOSMemory()
	log.Printf("⏱️ [MBB Timing] Snapshot:%dms Compile:%dms Stop:%dms Start:%dms Probe:%dms -> Total:%dms (slot-%s, %s)",
		dSnapshot, dCompile, dStop, dStart, dProbe, res.ElapsedMs, targetSlotName, strategy.Reason)
	select {
	case m.statusCh <- target:
	default:
	}
	netutil.SafeGo("PrewarmEngineMBB", func() { m.prewarmEngineForEpoch(target, switchEpoch) })
	return res, nil
}

func (m *Manager) rollbackMBBLocked(
	eng schema.EngineType,
	preferredSlot string,
	etcDir string,
	layout config.StoreLayout,
	snapshot map[string]string,
	prevSlotBytes []byte,
) bool {
	if eng == "" {
		return false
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
			return false
		}
	}
	if len(cfgBytes) > 0 {
		if wErr := schema.WriteFileAtomicSecure(slotCfgPath, cfgBytes); wErr != nil {
			log.Printf("🚨 [MBB] Rollback slot write for %s failed: %v", eng, wErr)
			return false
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
		return false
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
		applyMBBFakeIPRoutes(eng, "", rbOpts.TunInterface, false, ipv6Enabled)
		if m.frontDisp != nil {
			m.frontDisp.SetUpstreams(rbDNSAddr, rbMixedAddr, rbClashAddr)
			m.frontDisp.SetFallbackBuffering(false)
		}
		m.setCurrentProc(rbProc)
		m.logPipes = rbPipes
		m.procDone = rbDone
		m.restoreIRFromLKGLocked(layout, eng, snapshot)
		m.activeEngine = eng
		if seedIR != nil && seedIR.Network.ClashAPIPort > 0 {
			m.clashAPI = config.ResolveClashAPIBase(seedIR.Network.ClashAPIPort)
		}
		m.mbbMu.Lock()
		m.activeSlot = rbSlot
		m.activeTunIface = rbOpts.TunInterface
		m.activeSlotSecret = clashSecret
		m.mbbMu.Unlock()
		m.coreReady.Store(true)
		m.clearLastCoreError()
		m.restoreClashStateWithMeta(rbClashURL, clashSecret, snapshot)
		m.setLifecycleState(LifecycleRunning, fmt.Sprintf("已自动回退至上一可用快照 (%s)", eng))
		log.Printf("✅ [MBB] Self-healing rollback to %s (slot-%s) succeeded! Network & LKG IR preserved.", eng, rbSlot)
		return true
	}
	log.Printf("🚨 [MBB] Critical: rollback process %s failed health probe; stopping orphaned rollback process", eng)
	stopSpecificProcess(rbProc, rbDone, binName, HotSwitchGracePeriod)
	_ = m.waitForPortsRelease([]int{rbOpts.DNSPort, rbOpts.MixedPort, rbOpts.ClashAPIPort}, 1500*time.Millisecond)
	return false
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
	m.draining = nil
	m.mbbMu.Unlock()
	log.Printf("🧹 [MBB] 排空窗口结束，优雅回收旧槽 slot-%s (%s, PID=%d)", dr.slot, dr.engine, pidOf(dr.proc))
	if dr.clashURL != "" {
		m.flushConnectionsDirect(dr.clashURL, dr.clashSecret, 200*time.Millisecond)
	}
	stopSpecificProcess(dr.proc, dr.done, dr.binName, HotSwitchGracePeriod)
	if runtime.GOOS == "linux" {
		// Single lock order across route updates: conntrackExecMu -> m.mbbMu.
		conntrackExecMu.Lock()
		m.mbbMu.Lock()
		curActiveTun := m.activeTunIface
		stopping := m.stoppingFlag.Load()
		m.mbbMu.Unlock()
		if dr.tunIface != "" && dr.tunIface != curActiveTun {
			_ = exec.Command(ipBin(), "route", "del", dr.poolCIDR, "dev", dr.tunIface).Run()
			_ = exec.Command(ipBin(), "link", "del", dr.tunIface).Run()
		}
		if !stopping && curActiveTun != "" {
			// 旧槽彻底退场后，将完整 198.18.0.0/15 超网归口到当前活跃槽位，配合 parse-pure-ip 兜底长寿命连接
			_ = exec.Command(ipBin(), "route", "replace", "198.18.0.0/15", "dev", curActiveTun).Run()
		}
		conntrackExecMu.Unlock()
	}
	if len(dr.ports) > 0 {
		_ = m.waitForPortsRelease(dr.ports, 1200*time.Millisecond)
	}
	m.reclaimOSMemory()
}
