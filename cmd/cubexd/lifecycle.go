package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/dataplane"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/lifecycle"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/telemetry"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

func (s *Server) Run(listenAddr string, ln net.Listener, handoff bool) error {
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	inherited := ln != nil
	actualAddr := listenAddr
	if !inherited {
		var err error
		ln, actualAddr, err = bindWithFallback(listenAddr)
		if err != nil {
			return err
		}
	}
	s.listenAddr = actualAddr
	bootIR := s.engMgr.GetIR()
	if bootIR == nil {
		bootIR = schema.NewDefaultIR()
	}
	log.Printf("🌌 CubeX Daemon [%s] listening on %s (Engine: %s, Tuning: %s)\n", version, actualAddr, bootIR.Meta.ActiveEngine, bootIR.Network.TunInterface)
	// 初始化 LTS 守护进程全生命周期合龙状态机
	dataDir := s.dataDir()
	activeIRPath := filepath.Join(dataDir, "config.ir.json")
	lkgPath := filepath.Join(dataDir, "lkg.json")
	lkgGuard := telemetry.NewLKGConfigGuard(activeIRPath, lkgPath, telemetry.GetGlobalFlightRecorder())
	ltsSupervisor := lifecycle.NewLTSDaemonSupervisor(
		lkgGuard,
		telemetry.GetGlobalFlightRecorder(),
		telemetry.GetGlobalSSEBroadcaster(),
		15*time.Second,
	)
	// 安全启用内核快速直通（若非特权容器则平滑降级）
	if !inherited {
		ltsSupervisor.EnableKernelFastPathSafely(context.Background(), dataplane.FastPathSpec{
			TunInterface:  bootIR.Network.TunInterface,
			DNSListenPort: bootIR.Network.DNSPort,
			BlockIPv6AAAA: !bootIR.Network.IPv6,
		})
	}
	handler := s.panelActivityMiddleware(recoveryMiddleware(gzipMiddleware(corsMiddleware(authMiddleware(s.authMgr, mux)))))
	httpServer := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	s.registerHTTPServer(httpServer)
	var httpServer80 *http.Server
	// Host-safe port hygiene: NEVER opportunistically bind host :80 by default.
	// On fnOS (trim_nginx), Synology DSM, Unraid, and OpenWrt hosts running in host-network mode,
	// seizing :80 breaks the host management UI (e.g. fnOS :5666/:5667 nginx startup failure).
	// Opt-in only via explicit CUBEX_ENABLE_PORT80=1.
	if shouldListenPort80(listenAddr) {
		ln80, err80 := net.Listen("tcp", ":80")
		if err80 == nil {
			log.Printf("🌐 [Web Direct] Explicit CUBEX_ENABLE_PORT80=1 active: also serving dashboard on :80\n")
			httpServer80 = &http.Server{
				Handler:           handler,
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       30 * time.Second,
				IdleTimeout:       60 * time.Second,
			}
			s.registerHTTPServer(httpServer80)
			srv80 := httpServer80
			SafeGo("WebDirectPort80", func() {
				if sErr := srv80.Serve(ln80); sErr != nil && sErr != http.ErrServerClosed {
					log.Printf("ℹ️ [Web Direct] Port 80 server stopped: %v\n", sErr)
				}
			})
		} else {
			log.Printf("ℹ️ [Web Direct] Port 80 is reserved or occupied by host (%v), continuing on %s\n", err80, actualAddr)
		}
	}
	s.standby.Store(handoff)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	SafeGo("SignalSupervisor", func() {
		sig := <-sigCh
		if s.standby.Load() {
			os.Exit(1)
		}
		if s.handedOff.Load() {
			log.Printf("🛑 控制器已完成热交接，跳过停机清理以保护接管中的内核。")
			os.Exit(0)
		}
		log.Printf("🛑 接收到系统终止信号 [%v]，启动 LTS 确定性无阻塞退出序列...\n", sig)
		// 立即关闭 HTTP 监听套接字，避免重启时新进程因等待引擎退出窗口 (GracefulDrain/Stop) 而误判端口占用并漂移至 2027+
		httpShutdownCtx, httpCancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		if httpServer80 != nil {
			_ = httpServer80.Shutdown(httpShutdownCtx)
		}
		_ = httpServer.Shutdown(httpShutdownCtx)
		httpCancel()
		s.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		ltsSupervisor.DeterministicShutdown(
			shutdownCtx,
			func(ctx context.Context) error {
				if s.rosMgr != nil {
					_ = s.rosMgr.GracefulDrain(ctx, true)
				}
				return nil
			},
			func() error {
				s.engMgr.Stop()
				return nil
			},
			func(ctx context.Context) error {
				if httpServer80 != nil {
					_ = httpServer80.Shutdown(ctx)
				}
				return httpServer.Shutdown(ctx)
			},
		)
		log.Println("✅ LTS 守护进程已安全优雅停机。")
		os.Exit(0)
	})
	stopCtx, stopCancel := context.WithCancel(context.Background())
	SafeGo("StopCtxMonitor", func() {
		<-s.stopCh
		stopCancel()
	})
	SafeGo("DataplaneHealthLoop", func() {
		s.startDataplaneHealthLoop(stopCtx)
	})
	if unit := os.Getenv("CUBEX_HANDOFF_UNIT"); unit != "" {
		if err := s.enableHandoff(unit, actualAddr, ln, handoff); err != nil {
			return err
		}
	}
	s.standby.Store(false)
	s.startWorkers(stopCtx, inherited)
	if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// purgeConntrackForDirectBypass cleans up stale Fake-IP connections and conntrack entries

func (s *Server) purgeConntrackForDirectBypass() {
	SafeGo("PurgeConntrackBypass", func() {
		time.Sleep(300 * time.Millisecond)
		// 1. Linux 内核连接跟踪表定向刷洗 198.18.0.0/15 (仅清退已重定向的 Fake-IP 僵尸流，保护本地管理端口)
		_ = exec.Command("conntrack", "-D", "-d", "198.18.0.0/15").Run()
		_ = exec.Command("conntrack", "-D", "-s", "198.18.0.0/15").Run()
		// 2. RouterOS 策略路由与 Conntrack 僵尸连接清算
		if s.rosMgr != nil && s.rosMgr.IsConnected() {
			_ = s.rosMgr.PurgeStaleFakeIPConnections()
		}
	})
}

func (s *Server) syncKernelFastPath(ir *schema.ConfigIR) {
	if s == nil || runtime.GOOS != "linux" {
		return
	}
	if ir == nil && s.engMgr != nil {
		ir = s.engMgr.GetIR()
	}
	if ir == nil {
		return
	}
	_ = dataplane.ApplyAtomicNftRules(context.Background(), dataplane.FastPathSpec{
		TunInterface:  ir.Network.TunInterface,
		DNSListenPort: ir.Network.DNSPort,
		BlockIPv6AAAA: !ir.Network.IPv6,
	})
}

// A boot-time sweep can precede the first switch. Give it the same
// cancellation boundary as subsequent sweeps.
func (s *Server) purgeContextForEpoch(seq uint64) context.Context {
	s.rosPurgeEpochMu.Lock()
	defer s.rosPurgeEpochMu.Unlock()
	if s.draining.Load() || seq != s.rosPurgeSeq.Load() {
		return nil
	}
	if s.rosPurgeCtx == nil {
		s.rosPurgeCtx, s.rosPurgeCancel = context.WithCancel(context.Background())
	}
	return s.rosPurgeCtx
}

func (s *Server) beginServerSwitchFence() uint64 {
	if s == nil {
		return 0
	}
	s.rosPurgeEpochMu.Lock()
	seq := s.rosPurgeSeq.Add(1)
	prevCancel := s.rosPurgeCancel
	ctx, cancel := context.WithCancel(context.Background())
	s.rosPurgeCtx = ctx
	s.rosPurgeCancel = cancel
	s.rosPurgeEpochMu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
	// Drain any in-flight RouterOS connection purge from superseded server switch calls before executing the new switch.
	s.rosPurgeMu.Lock()
	s.rosPurgeMu.Unlock()
	return seq
}

func (s *Server) switchEngine(target schema.EngineType) (*engine.SwitchResult, uint64, error) {
	srvSeq := s.beginServerSwitchFence()
	var res *engine.SwitchResult
	var err error
	if s != nil && s.switchEngineFn != nil {
		res, err = s.switchEngineFn(target)
	} else {
		res, err = s.engMgr.SwitchEngine(target)
	}
	if res != nil && res.SwitchEpoch == 0 {
		res.SwitchEpoch = srvSeq
	}
	return res, srvSeq, err
}

func (s *Server) resolveDisjointSwitchFakeIPPools(res *engine.SwitchResult) (string, string, bool) {
	if res == nil {
		return "", "", false
	}
	fromEng := schema.NormalizeEngineType(res.FromEngine)
	toEng := schema.NormalizeEngineType(res.ToEngine)
	if fromEng == "" || toEng == "" || fromEng == toEng {
		return "", "", false
	}
	oldRaw := strings.TrimSpace(res.OldFakeIPCIDR)
	newRaw := strings.TrimSpace(res.NewFakeIPCIDR)
	if oldRaw == "" && newRaw == "" {
		fakeIPActive := true
		cfgRange := ""
		if s != nil && s.engMgr != nil {
			if ir := s.engMgr.GetIR(); ir != nil {
				fakeIPActive = ir.DNS.EnableFakeIP && !ir.Meta.ProxyPaused && ir.Meta.ProxyMode != schema.ModeDirect
				cfgRange = ir.DNS.FakeIPRange
			}
		}
		if fakeIPActive {
			oldRaw = compiler.ResolveCoreFakeIPRange(cfgRange, fromEng)
			newRaw = compiler.ResolveCoreFakeIPRange(cfgRange, toEng)
		}
	}
	oldPfx, err1 := netip.ParsePrefix(oldRaw)
	newPfx, err2 := netip.ParsePrefix(newRaw)
	if err1 != nil || err2 != nil {
		return "", "", false
	}
	oldPfx = oldPfx.Masked()
	newPfx = newPfx.Masked()
	if !oldPfx.Addr().Is4() || !newPfx.Addr().Is4() || oldPfx.Overlaps(newPfx) {
		return "", "", false
	}
	return oldPfx.String(), newPfx.String(), true
}

func (s *Server) shouldScheduleROSPurgeAfterSwitch(res *engine.SwitchResult) bool {
	if s == nil || s.rosMgr == nil || res == nil || !res.Success {
		return false
	}
	if res.InPlaceReloaded || res.MBBUsed || res.MBBDraining {
		return false
	}
	if s.engMgr != nil && s.engMgr.HasDrainingSlot() {
		return false
	}
	_, _, disjoint := s.resolveDisjointSwitchFakeIPPools(res)
	return disjoint
}

// purgeROSConnectionsForCompletedSwitch purges RouterOS Fake-IP connection tracking entries ONLY after
// a classic non-MBB cross-engine stop-and-replace switch whose outgoing and incoming Fake-IP CIDRs are
// provably disjoint, and binds the purge strictly to the originating switch epoch so rapid switch-backs
// (A -> B -> A) or shared custom pools (e.g. 198.19.0.0/17) never delete active sessions.
func (s *Server) purgeROSConnectionsForCompletedSwitch(srvSeq uint64, res *engine.SwitchResult) int {
	if !s.shouldScheduleROSPurgeAfterSwitch(res) {
		return 0
	}
	oldCIDR, newCIDR, disjoint := s.resolveDisjointSwitchFakeIPPools(res)
	if !disjoint {
		return 0
	}
	s.rosPurgeMu.RLock()
	defer s.rosPurgeMu.RUnlock()
	if srvSeq > 0 && s.rosPurgeSeq.Load() != srvSeq {
		return 0
	}
	baseCtx := s.purgeContextForEpoch(srvSeq)
	if baseCtx == nil {
		return 0
	}
	if s.switchEngineFn == nil && s.engMgr != nil && res.SwitchEpoch > 0 {
		engCtx, release, active := s.engMgr.AcquireEpochSideEffect(res.SwitchEpoch, res.ToEngine, 1500*time.Millisecond)
		if !active {
			return 0
		}
		defer release()
		ctx, cancel := context.WithCancel(engCtx)
		defer cancel()
		stop := context.AfterFunc(baseCtx, cancel)
		defer stop()
		if baseCtx.Err() != nil {
			return 0
		}
		return s.rosMgr.PurgeFakeIPConnectionsByCIDRsContext(
			ctx,
			[]string{oldCIDR},
			[]string{newCIDR},
			func() bool {
				return (srvSeq == 0 || s.rosPurgeSeq.Load() == srvSeq) &&
					!s.engMgr.HasDrainingSlot() &&
					s.engMgr.IsSwitchEpochActive(res.SwitchEpoch, res.ToEngine)
			},
		)
	}
	ctx, cancel := context.WithTimeout(baseCtx, 1500*time.Millisecond)
	defer cancel()
	return s.rosMgr.PurgeFakeIPConnectionsByCIDRsContext(
		ctx,
		[]string{oldCIDR},
		[]string{newCIDR},
		func() bool {
			if srvSeq > 0 && s.rosPurgeSeq.Load() != srvSeq {
				return false
			}
			if s.engMgr != nil && s.engMgr.HasDrainingSlot() {
				return false
			}
			return true
		},
	)
}

func (s *Server) handleReloadConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	appliedIR, res, err := s.mutateIR(ConfigApplyReload, 0, func(ir *schema.ConfigIR) error {
		s.syncDevicePoliciesToIR(ir)
		return nil
	})
	if err != nil {
		sendJSON(w, map[string]any{"status": "error", "error": err.Error(), "result": res})
		return
	}
	directMode := appliedIR != nil && (appliedIR.Meta.ProxyPaused || appliedIR.Meta.ProxyMode == schema.ModeDirect)
	if directMode {
		s.purgeConntrackForDirectBypass()
	}
	sendJSON(w, map[string]any{
		"status":  "ok",
		"message": "分流策略与配置已成功同步重载",
		"result":  res,
	})
}

func (s *Server) handleHostHotRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	activeEng := s.engMgr.GetActiveEngine()
	if activeEng == "" {
		activeEng = schema.EngineMihomo
	}
	res, srvSeq, err := s.switchEngine(activeEng)
	if err != nil {
		sendJSON(w, map[string]any{
			"success": false,
			"error":   err.Error(),
		})
		return
	}
	purged := s.purgeROSConnectionsForCompletedSwitch(srvSeq, res)
	var elapsed int64
	if res != nil {
		elapsed = res.ElapsedMs
	}
	s.logBuffer.Add("INFO", "ENGINE", fmt.Sprintf("🔥 宿主共生服务热重启完成: 双核引擎 %s 已平滑重载, 清理 %d 条残留连接 (耗时: %dms)", activeEng, purged, elapsed))
	sendJSON(w, map[string]any{
		"success":            true,
		"engine":             activeEng,
		"purged_connections": purged,
		"elapsed_ms":         elapsed,
		"message":            fmt.Sprintf("双核引擎 (%s) 与宿主网络栈已完成热重启，全链路 100%% 干净重载", activeEng),
	})
}

func (s *Server) handleSystemReboot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// 1. Pre-flight active failover on RouterOS before reboot
	if s.rosMgr != nil {
		_ = s.rosMgr.TriggerPreShutdownFailover()
	}
	// 2. Gracefully stop engine
	if s.engMgr != nil {
		s.engMgr.Stop()
	}
	sendJSON(w, map[string]any{
		"ok":      true,
		"status":  "rebooting",
		"message": "CubeX 已主动执行逃生切流，整机系统正在重启 (预计 10 秒后恢复)...",
	})
	SafeGo("Reboot", func() {
		time.Sleep(600 * time.Millisecond)
		rebooted := false
		for _, args := range [][]string{{"reboot"}, {"shutdown", "-r", "now"}, {"systemctl", "reboot"}} {
			if err := exec.Command(args[0], args[1:]...).Run(); err == nil {
				rebooted = true
				break
			}
		}
		if rebooted {
			os.Exit(0)
		}
		log.Printf("[SystemReboot] All reboot commands failed (insufficient privileges/container environment); keeping daemon alive")
	})
}

func (s *Server) handleEngineSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Engine string `json:"engine"`
	}
	if err := decodeJSONBody(w, r, 4<<20, &req, true); isMaxBytesErr(err) {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	rawEng := strings.ToLower(strings.TrimSpace(req.Engine))
	if rawEng != "" {
		switch rawEng {
		case "mihomo", "clash", "clash-meta", "singbox", "sing-box", "sing", "sb":
		default:
			sendJSONError(w, http.StatusBadRequest, "unsupported engine: "+req.Engine+" (allowed: mihomo, singbox)")
			return
		}
	}
	target := schema.NormalizeEngineType(schema.EngineType(rawEng))
	if target == "" {
		target = schema.EngineMihomo
	}
	var result *engine.SwitchResult
	var err error
	var srvSeq uint64
	if s.coordinator != nil && s.switchEngineFn == nil {
		srvSeq = s.beginServerSwitchFence()
		result, err = s.coordinator.CoordinatedSwitchEngine(r.Context(), string(target))
		if result != nil && result.SwitchEpoch == 0 {
			result.SwitchEpoch = srvSeq
		}
	} else {
		result, srvSeq, err = s.switchEngine(target)
	}
	if err != nil {
		errSummary := summarizeTimelineErr(err)
		telemetry.GetGlobalFlightRecorder().Record(telemetry.CatEngineSwitch, "CRIT", fmt.Sprintf("双核热切换至 %s 失败: %s", target, errSummary), 0)
		sendJSON(w, map[string]any{"status": "error", "success": false, "error": errSummary, "raw_error": err.Error(), "result": result})
		return
	}
	cost := int64(0)
	if result != nil {
		cost = result.TotalCostMs
	}
	telemetry.GetGlobalFlightRecorder().Record(telemetry.CatEngineSwitch, "INFO", fmt.Sprintf("内核已平滑切换至 %s（耗时 %dms），上网未中断", target, cost), cost)
	if s.shouldScheduleROSPurgeAfterSwitch(result) {
		epochSnap := srvSeq
		resSnap := result
		SafeGo("SwitchEngineROSPurge", func() {
			time.Sleep(150 * time.Millisecond)
			if purged := s.purgeROSConnectionsForCompletedSwitch(epochSnap, resSnap); purged > 0 {
				s.logBuffer.Add("INFO", "ENGINE", fmt.Sprintf("双核无感切换调和: 已清理 RouterOS 连接跟踪表中 %d 条残留 Fake-IP 僵尸连接", purged))
			}
		})
	}
	if s.hostMgr != nil {
		SafeGo("SwitchEngineHostSync", func() {
			time.Sleep(200 * time.Millisecond)
			if s.hostMgr.IsIKuaiOrOpenWrtConfigured() {
				if logs, err := s.hostMgr.SyncHostBypass(); err == nil && len(logs) > 0 {
					s.logBuffer.Add("INFO", "HOST", fmt.Sprintf("双核切换底座自愈联动: %s", strings.Join(logs, " | ")))
				}
			}
		})
	}
	SafeGo("SwitchEngineGC", func() {
		time.Sleep(250 * time.Millisecond)
		s.syncKernelFastPath(nil)
		runtime.GC()
		debug.FreeOSMemory()
	})
	sendJSON(w, map[string]any{"status": "switched", "success": true, "result": result})
}

const minValidSystemClockUnix int64 = 1700000000

func isSystemClockSynchronized(nowUnix int64) bool {
	return nowUnix >= minValidSystemClockUnix
}

func (s *Server) cancelDirectRestoreTimerLocked() {
	s.directTimerEpoch++
	if s.directAutoRestoreTimer != nil {
		s.directAutoRestoreTimer.Stop()
		s.directAutoRestoreTimer = nil
	}
}

func (s *Server) cancelDirectRestoreTimer() {
	if s == nil {
		return
	}
	s.directTimerMu.Lock()
	s.cancelDirectRestoreTimerLocked()
	s.directTimerMu.Unlock()
}

func (s *Server) armDirectPassthroughTimer(ir *schema.ConfigIR) {
	if s == nil || s.draining.Load() {
		return
	}
	s.directTimerMu.Lock()
	defer s.directTimerMu.Unlock()
	s.cancelDirectRestoreTimerLocked()
	if ir == nil || ir.Meta.DirectUntilUnix <= 0 || (!ir.Meta.ProxyPaused && ir.Meta.ProxyMode != schema.ModeDirect) {
		return
	}
	epoch := s.directTimerEpoch
	targetUntil := ir.Meta.DirectUntilUnix
	now := time.Now().Unix()

	if !isSystemClockSynchronized(now) {
		// 无 RTC 设备开机未完成 NTP 对时前，延后复检避免按 1970 年误判
		s.directAutoRestoreTimer = time.AfterFunc(10*time.Second, func() {
			s.reconcileDirectPassthroughState()
		})
		return
	}
	if now >= targetUntil {
		s.directAutoRestoreTimer = time.AfterFunc(0, func() {
			s.executeTimedDirectAutoRestore(epoch, targetUntil)
		})
		return
	}
	wait := time.Duration(targetUntil-now) * time.Second
	if wait > 24*time.Hour {
		wait = 24 * time.Hour
	}
	s.directAutoRestoreTimer = time.AfterFunc(wait, func() {
		s.executeTimedDirectAutoRestore(epoch, targetUntil)
	})
}

func (s *Server) reconcileDirectPassthroughState() {
	if s == nil || s.engMgr == nil || s.draining.Load() {
		return
	}
	ir := s.engMgr.GetIR()
	if ir == nil || ir.Meta.DirectUntilUnix <= 0 || (!ir.Meta.ProxyPaused && ir.Meta.ProxyMode != schema.ModeDirect) {
		return
	}
	now := time.Now().Unix()
	if !isSystemClockSynchronized(now) {
		if s.logBuffer != nil {
			s.logBuffer.Add("WARN", "ENGINE", "检测到系统时钟尚未同步（无 RTC 硬件时钟），定时临时直通恢复将在对时后自动校准")
		}
		s.armDirectPassthroughTimer(ir)
		return
	}
	if now >= ir.Meta.DirectUntilUnix {
		s.directTimerMu.Lock()
		s.cancelDirectRestoreTimerLocked()
		epoch := s.directTimerEpoch
		targetUntil := ir.Meta.DirectUntilUnix
		s.directTimerMu.Unlock()
		s.executeTimedDirectAutoRestore(epoch, targetUntil)
		return
	}
	s.armDirectPassthroughTimer(ir)
}

func (s *Server) executeTimedDirectAutoRestore(epoch uint64, targetUntil int64) {
	if s == nil || s.engMgr == nil || s.draining.Load() {
		return
	}
	select {
	case <-s.stopCh:
		return
	default:
	}

	now := time.Now().Unix()
	if !isSystemClockSynchronized(now) {
		s.armDirectPassthroughTimer(s.engMgr.GetIR())
		return
	}

	s.directTimerMu.Lock()
	if s.directTimerEpoch != epoch {
		s.directTimerMu.Unlock()
		return
	}
	s.directAutoRestoreTimer = nil
	s.directTimerMu.Unlock()

	if err := s.acquireConfigWriteLock(); err != nil {
		return
	}
	defer s.subSyncMu.Unlock()

	// Recheck generation after acquiring lock in case user manually canceled/switched concurrently
	s.directTimerMu.Lock()
	stillCurrent := (s.directTimerEpoch == epoch)
	s.directTimerMu.Unlock()
	if !stillCurrent {
		return
	}

	ir := s.engMgr.GetIR()
	if ir == nil || ir.Meta.DirectUntilUnix != targetUntil || ir.Meta.DirectUntilUnix <= 0 {
		return
	}
	if !ir.Meta.ProxyPaused && ir.Meta.ProxyMode != schema.ModeDirect {
		ir.Meta.DirectUntilUnix = 0
		_ = s.engMgr.UpdateIRWithErr(ir)
		return
	}
	if now < ir.Meta.DirectUntilUnix {
		s.armDirectPassthroughTimer(ir)
		return
	}

	restoreMode := ir.Meta.PrePauseMode
	if restoreMode == "" || restoreMode == schema.ModeDirect {
		restoreMode = schema.ModeRule
	}
	ir.Meta.ProxyPaused = false
	ir.Meta.ProxyMode = restoreMode
	ir.Meta.DirectUntilUnix = 0
	if err := s.engMgr.UpdateIRWithErr(ir); err != nil {
		if s.logBuffer != nil {
			s.logBuffer.Add("WARN", "ENGINE", "定时临时直通到期持久化失败: "+err.Error())
		}
		return
	}
	s.syncKernelFastPath(ir)

	if active := s.engMgr.GetActiveEngine(); active != "" {
		_, _ = s.engMgr.SwitchEngine(active)
	}
	modeLabel := "智能分流"
	if restoreMode == schema.ModeGlobal {
		modeLabel = "全局出站"
	}
	if s.logBuffer != nil {
		s.logBuffer.Add("INFO", "ENGINE", fmt.Sprintf("⏰ 定时临时直通已到期，已自动恢复为【%s】模式并完成无损热重载", modeLabel))
	}
}

func (s *Server) handleEngineMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Mode            string `json:"mode"`
		GlobalTarget    string `json:"global_target"`
		ConfirmMode     string `json:"confirm_mode"`
		TTLSeconds      int    `json:"ttl_seconds"`
		DurationMinutes int    `json:"duration_minutes"`
	}
	if err := decodeJSONBody(w, r, 4<<20, &req, false); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case string(schema.ModeRule), string(schema.ModeGlobal), string(schema.ModeDirect):
	default:
		http.Error(w, "unsupported proxy mode (allowed: rule, global, direct)", http.StatusBadRequest)
		return
	}
	if err := s.acquireConfigWriteLock(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer s.subSyncMu.Unlock()
	ir := s.engMgr.GetIR()
	if ir == nil {

		http.Error(w, "IR not initialized", http.StatusInternalServerError)
		return
	}
	prevIRJSON := s.snapshotCurrentIRJSON()

	gt := strings.TrimSpace(req.GlobalTarget)
	if gt != "" {
		if gt == schema.ProbeSlotGroupName || strings.EqualFold(gt, "REJECT") || strings.EqualFold(gt, "block") {
			sendJSON(w, map[string]any{"status": "error", "ok": false, "error": "非法全局出站目标"})
			return
		}
		validTarget := strings.EqualFold(gt, "DIRECT")
		if !validTarget {
			for _, g := range ir.Groups {
				if g.Name == gt && !g.Disabled {
					validTarget = true
					break
				}
			}
		}
		if !validTarget {
			for _, p := range ir.Proxies {
				if p.Name == gt && !p.Disabled {
					validTarget = true
					break
				}
			}
		}
		if !validTarget {
			sendJSON(w, map[string]any{"status": "error", "ok": false, "error": fmt.Sprintf("指定的全局出站目标「%s」不存在或已禁用", gt)})
			return
		}
		if strings.EqualFold(gt, "DIRECT") {
			gt = "DIRECT"
		}
		ir.Meta.GlobalTarget = gt
	}

	// Cancel any existing timer atomically before updating IR to avoid race with manual restore/switch

	var clockNotice string
	ir.Meta.ProxyMode = schema.ProxyMode(mode)
	if ir.Meta.ProxyMode == schema.ModeDirect {
		if ir.Meta.PrePauseMode == "" || ir.Meta.PrePauseMode == schema.ModeDirect {
			ir.Meta.PrePauseMode = schema.ModeRule
		}
		ir.Meta.ProxyPaused = true
		if req.DurationMinutes > 0 {
			durMins := req.DurationMinutes
			if durMins > 1440 {
				durMins = 1440
			}
			nowUnix := time.Now().Unix()
			if isSystemClockSynchronized(nowUnix) {
				ir.Meta.DirectUntilUnix = nowUnix + int64(durMins)*60
			} else {
				ir.Meta.DirectUntilUnix = 0
				clockNotice = "系统时钟尚未同步，临时直通已保持常驻"
			}
		} else {
			ir.Meta.DirectUntilUnix = 0
		}
	} else {
		ir.Meta.ProxyPaused = false
		ir.Meta.PrePauseMode = ir.Meta.ProxyMode
		ir.Meta.DirectUntilUnix = 0
	}
	var applyErr error
	if s.engMgr.GetActiveEngine() == "" {
		applyErr = s.applyConfigIR(ir)
	} else {
		_, applyErr = s.applyConfigIRReload(ir)
	}

	if applyErr == nil || configApplyReloadCause(applyErr) != nil {
		s.cancelDirectRestoreTimer()
		if ir.Meta.DirectUntilUnix > 0 {
			s.armDirectPassthroughTimer(ir)
		}
	}
	if applyErr != nil {
		if reloadErr := configApplyReloadCause(applyErr); reloadErr != nil {
			sendJSON(w, map[string]any{"ok": true, "status": "saved_with_warning", "mode": ir.Meta.ProxyMode, "proxy_paused": ir.Meta.ProxyPaused, "warning": reloadErr.Error(), "global_target": ir.Meta.GlobalTarget, "direct_until_unix": ir.Meta.DirectUntilUnix, "server_unix": time.Now().Unix()})
			return
		}
		http.Error(w, "failed to persist mode change: "+applyErr.Error(), http.StatusInternalServerError)
		return
	}
	cc := s.armCommitConfirm(r, req.ConfirmMode, "代理模式切换 ("+mode+")", "ir_only", "", prevIRJSON, req.TTLSeconds)
	resp := map[string]any{
		"ok":                true,
		"status":            "ok",
		"mode":              ir.Meta.ProxyMode,
		"global_target":     ir.Meta.GlobalTarget,
		"proxy_paused":      ir.Meta.ProxyPaused,
		"direct_until_unix": ir.Meta.DirectUntilUnix,
		"server_unix":       time.Now().Unix(),
	}
	if clockNotice != "" {
		resp["clock_notice"] = clockNotice
	}
	if s.logBuffer != nil && ir.Meta.ProxyMode == schema.ModeDirect && req.DurationMinutes > 0 {
		if ir.Meta.DirectUntilUnix > 0 {
			s.logBuffer.Add("INFO", "ENGINE", fmt.Sprintf("⏱️ 已切换至【定时临时直通】（%d 分钟后自动恢复）", req.DurationMinutes))
		} else if clockNotice != "" {
			s.logBuffer.Add("WARN", "ENGINE", clockNotice)
		}
	}
	if cc != nil {
		w.Header().Set("X-CubeX-Commit-Tx", cc.TxID)
		resp["commit_confirm"] = cc
	}
	sendJSON(w, resp)
}

// handleEnginePause switches CubeX into or out of safe direct passthrough pause mode:
// keeps core + :53 DNS + :2026 console alive, disables Fake-IP hijacking (returns real IPs),
// and routes all traffic direct without modifying user routers.
func (s *Server) handleEnginePause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Paused          *bool `json:"paused"`
		DurationMinutes int   `json:"duration_minutes"`
	}
	if r.Body != nil {
		if err := decodeJSONBody(w, r, 4<<20, &req, true); isMaxBytesErr(err) {
			sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
			return
		}
	}
	if err := s.acquireConfigWriteLock(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer s.subSyncMu.Unlock()
	ir := s.engMgr.GetIR()
	if ir == nil {

		http.Error(w, "IR not initialized", http.StatusInternalServerError)
		return
	}

	targetPaused := !ir.Meta.ProxyPaused
	if req.Paused != nil {
		targetPaused = *req.Paused
	}
	if targetPaused {
		if !ir.Meta.ProxyPaused && ir.Meta.ProxyMode != "" && ir.Meta.ProxyMode != schema.ModeDirect {
			ir.Meta.PrePauseMode = ir.Meta.ProxyMode
		}
		if ir.Meta.PrePauseMode == "" || ir.Meta.PrePauseMode == schema.ModeDirect {
			ir.Meta.PrePauseMode = schema.ModeRule
		}
		ir.Meta.ProxyPaused = true
		ir.Meta.ProxyMode = schema.ModeDirect
		if req.DurationMinutes > 0 && isSystemClockSynchronized(time.Now().Unix()) {
			durMins := req.DurationMinutes
			if durMins > 1440 {
				durMins = 1440
			}
			ir.Meta.DirectUntilUnix = time.Now().Unix() + int64(durMins)*60
		} else {
			ir.Meta.DirectUntilUnix = 0
		}
	} else {
		restoreMode := ir.Meta.PrePauseMode
		if restoreMode == "" || restoreMode == schema.ModeDirect {
			restoreMode = schema.ModeRule
		}
		ir.Meta.ProxyPaused = false
		ir.Meta.ProxyMode = restoreMode
		ir.Meta.DirectUntilUnix = 0
	}
	var pauseErr error
	if s.engMgr.GetActiveEngine() == "" {
		pauseErr = s.applyConfigIR(ir)
	} else {
		_, pauseErr = s.applyConfigIRReload(ir)
	}

	if pauseErr == nil || configApplyReloadCause(pauseErr) != nil {
		s.cancelDirectRestoreTimer()
		if ir.Meta.DirectUntilUnix > 0 {
			s.armDirectPassthroughTimer(ir)
		}
	}
	if pauseErr != nil {
		if reloadErr := configApplyReloadCause(pauseErr); reloadErr != nil {
			sendJSON(w, map[string]any{
				"ok":             true,
				"status":         "saved_with_warning",
				"proxy_paused":   ir.Meta.ProxyPaused,
				"proxy_mode":     ir.Meta.ProxyMode,
				"pre_pause_mode": ir.Meta.PrePauseMode,
				"warning":        reloadErr.Error(),
			})
			return
		}
		http.Error(w, "failed to persist pause state: "+pauseErr.Error(), http.StatusInternalServerError)
		return
	}
	if s.logBuffer != nil {
		if ir.Meta.ProxyPaused {
			s.logBuffer.Add("INFO", "ENGINE", "已切换至安全直通暂停模式（保持 :53 DNS 与 :2026 控制台在线，已关闭 Fake-IP 返回真实公网 IP）")
		} else {
			s.logBuffer.Add("INFO", "ENGINE", fmt.Sprintf("已恢复代理分流运行（当前模式: %s）", ir.Meta.ProxyMode))
		}
	}
	sendJSON(w, map[string]any{
		"ok":                true,
		"status":            "ok",
		"proxy_paused":      ir.Meta.ProxyPaused,
		"proxy_mode":        ir.Meta.ProxyMode,
		"global_target":     ir.Meta.GlobalTarget,
		"pre_pause_mode":    ir.Meta.PrePauseMode,
		"direct_until_unix": ir.Meta.DirectUntilUnix,
		"server_unix":       time.Now().Unix(),
	})
}

// ──────────────────────────────────────────────

// Host Base Probing & Firewall Linkage Handlers

// ──────────────────────────────────────────────

func shouldListenPort80(listenAddr string) bool {
	if listenAddr == ":80" || listenAddr == "0.0.0.0:80" {
		return false
	}
	// 飞牛 fnOS 等 NAS 宿主的 Web 门户（如 trim_nginx :80/:5666）共进程监听 80 端口，严禁抢占
	hostPlatform := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_HOST_PLATFORM")))
	if hostPlatform == "fnos" {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_ENABLE_PORT80")))
	return v == "1" || v == "true" || v == "yes"
}

func (s *Server) SwitchEngine(engine string) (string, error) {
	target := schema.EngineType(engine)
	res, err := s.engMgr.SwitchEngine(target)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d 毫秒", res.ElapsedMs), nil
}

// summarizeTimelineErr 将双核切换等底层报错转译为简明中文摘要并附带脱敏核心定位行，禁止静默吞错。
func summarizeTimelineErr(err error) string {
	if err == nil {
		return "未知异常"
	}
	raw := err.Error()
	detail := engine.ExtractDryRunErrorLine(raw)
	low := strings.ToLower(raw)
	var prefix string
	var binErr *engine.CoreBinaryError
	switch {
	case (errors.As(err, &binErr) && binErr.Incompatible) || strings.Contains(low, "exec format error") || strings.Contains(low, "架构不兼容") || strings.Contains(low, "操作系统/架构") || strings.Contains(low, "可执行文件，当前运行环境"):
		prefix = "目标内核架构或系统不兼容，已保持原内核继续运行"
	case (errors.As(err, &binErr) && binErr.Missing) || strings.Contains(low, "executable file not found") || strings.Contains(low, "目标内核二进制缺失") || strings.Contains(low, "core binary missing"):
		prefix = "目标内核二进制缺失，已保持原内核继续运行"
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded"):
		prefix = "内核启动超时，已自动回退原内核保底"
	case strings.Contains(low, "address already in use") || strings.Contains(low, "bind"):
		prefix = "监听端口被占用，已保持原内核继续运行"
	case strings.Contains(low, "not found") || strings.Contains(low, "dry-run failed") || strings.Contains(low, "yaml") || strings.Contains(low, "json") || strings.Contains(low, "config") || strings.Contains(low, "parse"):
		prefix = "配置校验未通过"
	case strings.Contains(low, "permission denied") || strings.Contains(low, "operation not permitted"):
		prefix = "运行权限不足，请检查容器权限配置"
	default:
		prefix = "内核加载异常，已触发安全回退"
	}
	if detail != "" && detail != raw {
		return fmt.Sprintf("%s: %s", prefix, detail)
	}
	if detail != "" {
		return fmt.Sprintf("%s: %s", prefix, detail)
	}
	return prefix
}
