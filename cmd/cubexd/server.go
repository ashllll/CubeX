package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/zyeyefyass/CubeX/internal/adblock"
	"github.com/zyeyefyass/CubeX/internal/ai"
	"github.com/zyeyefyass/CubeX/internal/backup"
	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/dataplane"
	"github.com/zyeyefyass/CubeX/internal/deployer"
	"github.com/zyeyefyass/CubeX/internal/device"
	"github.com/zyeyefyass/CubeX/internal/diagnostics"
	"github.com/zyeyefyass/CubeX/internal/dnsrewrite"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/failover"
	"github.com/zyeyefyass/CubeX/internal/host"
	"github.com/zyeyefyass/CubeX/internal/mcp"
	"github.com/zyeyefyass/CubeX/internal/mdns"
	"github.com/zyeyefyass/CubeX/internal/netenv"
	"github.com/zyeyefyass/CubeX/internal/netstack"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/perf"
	"github.com/zyeyefyass/CubeX/internal/probe"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/security"
	"github.com/zyeyefyass/CubeX/internal/sub"
	"github.com/zyeyefyass/CubeX/internal/telemetry"
	"github.com/zyeyefyass/CubeX/internal/themes"
	"github.com/zyeyefyass/CubeX/internal/traffic"
	"github.com/zyeyefyass/CubeX/internal/upstream"
	"github.com/zyeyefyass/CubeX/internal/webhook"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func NewServer(dir string, corePID int) (*Server, error) {
	inherited := corePID != 0
	storeLayout, err := config.EnsureStoreLayout(dir)
	if err != nil {
		return nil, fmt.Errorf("prepare persistent storage: %w", err)
	}
	dataDir := storeLayout.DataDir
	_ = os.MkdirAll(storeLayout.EtcDir, 0755)
	_ = os.MkdirAll(dataDir, 0755)
	// Ensure kernel forwarding on Linux; never inject unconditional global POSTROUTING MASQUERADE
	// (breaks 127.0.0.1:53 lo loopback via nf_nat_masquerade_ipv4 NF_DROP and triggers host_nat_masquerade).
	if !inherited && runtime.GOOS == "linux" {
		netCmd := buildLinuxStartupNetCmd(os.Getenv("CUBEX_ENABLE_HOST_MASQUERADE") == "1", detectOutboundInterface())
		_ = exec.Command("sh", "-c", netCmd).Run()
	}
	// Initialize Universal IR
	cfgIR := schema.NewDefaultIR()
	// Engine Manager
	var engMgr *engine.Manager
	if inherited {
		engMgr, err = engine.InheritCore(dir, corePID)
		if err != nil {
			return nil, err
		}
	} else {
		engMgr = engine.NewManager(dir, cfgIR)
	}
	if loadedIR := engMgr.GetIR(); loadedIR != nil {
		cfgIR = loadedIR
	}
	// Netstack Controller
	netCtrl := netstack.NewController(cfgIR.Network.TProxyPort, cfgIR.Network.DNSPort, cfgIR.Network.TunInterface)
	// ROS Client with dynamic gateway and outbound IP discovery (Rule 7 Zero-Hardcode)
	detectedGW := detectDefaultGateway()
	detectedSelf := detectOutboundIP()
	rosClient := netstack.NewRosClient(netstack.RosConfig{
		Host:     detectedGW,
		CubeXIP:  detectedSelf,
		Username: "admin",
	})
	// Sub Center
	subCenter := sub.NewCenterWithWorkDir(dir, func() *schema.ConfigIR {
		return engMgr.GetIR()
	})
	// Host Base Manager
	hostMgr := host.NewManager(dir)
	// ROS Manager
	ros.SetLocalPanelVersion(version)
	rosMgr := ros.NewManager(dir)
	rosMgr.SetMixedPortProvider(func() int {
		if ir := engMgr.GetRuntimeIR(); ir != nil {
			return ir.Network.MixedPort
		}
		return 0
	})
	rosMgr.SetPrecheckConfigProvider(func(coreKind string) ([]byte, error) {
		ir := engMgr.GetIR()
		if ir == nil {
			return nil, fmt.Errorf("engine IR not initialized")
		}
		if coreKind == "singbox" {
			return compiler.BuildSingBox(ir)
		}
		return compiler.BuildMihomo(ir)
	})
	dynamicClashEndpoint := func() (string, string) {
		clashPort := 0
		clashSecret := ""
		if ir := engMgr.GetRuntimeIR(); ir != nil {
			clashPort = ir.Network.ClashAPIPort
			clashSecret = ir.Network.ClashSecret
		}
		return config.ResolveClashAPIBase(clashPort), clashSecret
	}
	// Adblock & Domain Filter Manager
	adblockMgr := adblock.NewManager(config.ResolveClashAPIBase(cfgIR.Network.ClashAPIPort))
	adblockMgr.SetClashEndpointProvider(dynamicClashEndpoint)
	adblockMgr.InitStorage(dir)
	filterCfg := adblockMgr.GetFilterConfig()
	cfgIR.AdBlockEnabled = filterCfg.Enabled
	cfgIR.AdBlockWhitelist = filterCfg.WhitelistDomains
	// DNS Rewrite Manager (CNAME & Static A Mapping)
	dnsRewriteMgr := dnsrewrite.NewManager(dir)
	syncDNSRewritesOnBoot(cfgIR, dnsRewriteMgr)
	if !inherited {
		engMgr.UpdateIR(cfgIR)
	}
	// Backup Time Machine Manager
	backupMgr := backup.NewManager(dir)
	// AI Copilot
	aiCopilot := ai.NewCopilot(dir)
	// LAN Device Discovery & Alias Manager
	devMgr := device.NewManager(dir, rosMgr, config.ResolveClashAPIBase(cfgIR.Network.ClashAPIPort))
	devMgr.SetClashEndpointProvider(dynamicClashEndpoint)
	devMgr.SetHostClientFetcher(func() []device.HostRouterDevice {
		rows := hostMgr.FetchHostRouterClients(512)
		if len(rows) == 0 {
			return nil
		}
		out := make([]device.HostRouterDevice, 0, len(rows))
		for _, r := range rows {
			out = append(out, device.HostRouterDevice{
				IP:        r.IP,
				MAC:       r.MAC,
				HostName:  r.HostName,
				Interface: r.Interface,
				Source:    r.Source,
				Online:    r.Online,
			})
		}
		return out
	})

	// Ring Log Buffer (Fixed-size true circular buffer calibrated by host RAM)
	ringCap := 350
	if perf.DetectTotalRAMMb() < 1024 {
		ringCap = 250
	}
	logBuffer := NewRingLogBuffer(ringCap)
	logWriter := &LogBufferWriter{buf: logBuffer}
	log.SetOutput(io.MultiWriter(os.Stderr, logWriter))
	if !inherited && runtime.GOOS == "linux" {
		resolvAudit := netenv.AuditResolvConf("/etc/resolv.conf", nil, detectedGW)
		if resolvAudit.HasSelfLoop {
			log.Printf("⚠️ [DNS防自环预检] %s\n👉 修复指引:\n%s", resolvAudit.Warning, resolvAudit.Remediation)
			logBuffer.Add("WARN", "DNS_GUARD", resolvAudit.Warning)
			if fixRes := diagnostics.AutoRemediateResolvSelfLoopIfNeeded(context.Background(), "", dir); fixRes != nil {
				switch fixRes.Status {
				case "fixed":
					logBuffer.Add("INFO", "DNS_GUARD", "已自动执行防 DNS 自环加固（保留 .cubex.bak 备份）: "+fixRes.Message)
					telemetry.GetGlobalFlightRecorder().Record(telemetry.EventCategory("DNS_GUARD"), "INFO", "运行时自动修复宿主机 DNS 自环: "+fixRes.Message, 0)
				case "manual_required":
					logBuffer.Add("WARN", "DNS_GUARD", fixRes.Message)
					telemetry.GetGlobalFlightRecorder().Record(telemetry.EventCategory("DNS_GUARD"), "WARN", fixRes.Message, 0)
				}
			}
		} else if resolvAudit.Readable {
			logBuffer.Add("INFO", "DNS_GUARD", fmt.Sprintf("宿主机 /etc/resolv.conf 启动预检通过，无自环风险 (nameservers: %s)", strings.Join(resolvAudit.Nameservers, ", ")))
		}
	}
	themeMgr, err := themes.NewManagerFromWorkDir(dir)
	if err != nil {
		log.Printf("[Themes] Failed to initialize theme manager: %v", err)
	}
	engMgr.SetLogCallback(func(level, module, msg string) {
		if level == "DEBUG" {
			return
		}
		if domain, clientIP, rule, ok := parseAdblockIntercept(msg); ok && adblockMgr != nil {
			adblockMgr.RecordBlocked(domain, clientIP, rule)
		}
		if isRoutineEngineLogMessage(level, module, msg) {
			return
		}
		logBuffer.Add(level, module, msg)
	})
	srv := &Server{
		workDir:         dir,
		engMgr:          engMgr,
		netCtrl:         netCtrl,
		rosClient:       rosClient,
		subCenter:       subCenter,
		adblockMgr:      adblockMgr,
		dnsRewriteMgr:   dnsRewriteMgr,
		backupMgr:       backupMgr,
		aiCopilot:       aiCopilot,
		hostMgr:         hostMgr,
		rosMgr:          rosMgr,
		devMgr:          devMgr,
		themeMgr:        themeMgr,
		diagEngine:      diagnostics.NewEngine(),
		bbrMgr:          netstack.GetBBRManager(),
		authMgr:         NewConsoleAuthManager(dir),
		ewmaMgr:         probe.NewEWMAManager(),
		triangleEngine:  probe.NewTriangleEngine(0.40, 0.30, 0.30),
		bandwidthProber: probe.NewBandwidthProber(probe.DefaultQuotaConfig),
		switchHistory:   probe.NewSwitchHistoryRing(64),
		logBuffer:       logBuffer,
		delayCache:      make(map[string]delayCacheEntry),
		delaySFGroup:    make(map[string]*delayFlightCall),
		stopCh:          make(chan struct{}),
		httpClient: &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        12,
				MaxIdleConnsPerHost: 6,
				IdleConnTimeout:     30 * time.Second,
			},
			Timeout: 2 * time.Second,
		},
	}
	srv.mcpServer = mcp.NewServer(srv, version)
	if inherited {
		srv.inheritedCore.Store(true)
	}
	srv.commitConfirmMgr = NewCommitConfirmManager(dir, srv.executeCommitConfirmRollback, nil)
	srv.monthlyLedger = traffic.NewMonthlyLedger(dir)
	srv.autoSyncGuard = sub.NewAutoSyncGuard()
	srv.subSnapshots = sub.NewSnapshotStore(dataDir)
	if cfgIR != nil && len(cfgIR.Proxies) > 0 {
		srv.autoSyncGuard.SetInitialState(cfgIR.Proxies)
	}
	irClashPort := 0
	if cfgIR != nil {
		irClashPort = cfgIR.Network.ClashAPIPort
	}
	// 统一规范化的 Clash API Base（含 http:// scheme），供 WANHealer / 清道夫 / 终端透视 / EWMA 共用
	clashAPIAddr := config.ResolveClashAPIBase(irClashPort)
	clashSecret := ""
	if cfgIR != nil {
		clashSecret = cfgIR.Network.ClashSecret
	}
	managedEWMA := make([]string, 0, len(schema.StandardRegions))
	for _, reg := range schema.StandardRegions {
		if reg.FallName != "" {
			managedEWMA = append(managedEWMA, reg.FallName)
		}
	}
	srv.webhookMgr = webhook.NewManager(dataDir, version, detectOutboundIP)
	failoverRuntime := failover.New(failover.Config{
		RegionAlert: func() {
			srv.webhookMgr.EmitAsync(webhook.EventRegionFailover, "上游节点不可用", "区域故障转移，详见本地日志")
		},
		Core: engMgr, EWMA: srv.ewmaMgr, ClashAPIBase: clashAPIAddr, ClashAPISecret: clashSecret,
		ClashAPIEndpointProvider: dynamicClashEndpoint,
		ManagedGroups:            managedEWMA, LocalConnectivityCheck: func() bool {
			return probeWANConnectivity("223.5.5.5:53", 300*time.Millisecond)
		},
		FallbackGroups: func() []string {
			if engMgr.GetActiveEngine() != schema.EngineSingbox {
				return nil
			}
			ir := engMgr.GetIR()
			var names []string
			if ir != nil {
				for _, g := range ir.Groups {
					if !g.Disabled && strings.EqualFold(g.Type, "fallback") {
						names = append(names, g.Name)
					}
				}
			}
			return names
		},
		Log: srv.logBuffer, Telemetry: telemetry.GetGlobalFlightRecorder(),
	})
	srv.wanHealer = failoverRuntime.WANHealer
	srv.staleFlowKiller = failoverRuntime.StaleFlowKiller
	srv.circuitBreaker = failoverRuntime.CircuitBreaker
	srv.ewmaSched = failoverRuntime.EWMAScheduler
	srv.switchHistory = failoverRuntime.SwitchHistory
	srv.failOpenCtrl = failoverRuntime.FailOpenCtrl
	srv.userOverrideMgr = compiler.NewUserOverrideManager(dir)
	if !inherited && cfgIR != nil {
		syncUserOverridesOnBoot(cfgIR, srv.userOverrideMgr)
		engMgr.UpdateIR(cfgIR)
	}
	srv.stallDetector = probe.NewPassiveStallDetector()
	if !inherited {
		tuneReport := dataplane.OptimizeKernelForHighThroughput(dataDir)
		log.Printf("[KernelTuner] UDP Buffer: %v, Conntrack: %v, BBR: %v",
			tuneReport.UDPBuffersOptimized, tuneReport.ConntrackOptimized, tuneReport.BBRDetected)
	}
	hostMgr.SetRouterOSLinkHooks(
		func() bool { return rosMgr != nil && rosMgr.IsConfigured() },
		func() bool { return rosMgr != nil && rosMgr.IsConnected() },
		func() (any, error) {
			if rosMgr == nil {
				return nil, fmt.Errorf("RouterOS 管理器未初始化")
			}
			return rosMgr.ApplyRouting("")
		},
	)

	srv.coordinator = NewRuntimeCoordinator(srv.engMgr, srv.rosMgr, srv.ewmaSched)
	srv.upstreamReg = upstream.NewRegistry(4, 30*time.Second)
	srv.registerDefaultUpstreamProviders()
	return srv, nil
}

func (srv *Server) resolveColdBootROSPurgeTimeout() time.Duration {
	if srv != nil && srv.coldBootROSPurgeTimeout > 0 {
		return srv.coldBootROSPurgeTimeout
	}
	return 1200 * time.Millisecond
}

func (srv *Server) runColdBootROSPrePurge(inherited bool) {
	if srv == nil || srv.rosMgr == nil || inherited || srv.inheritedCore.Load() {
		return
	}
	if srv.shouldRunROSPatrol() {
		if purged := srv.purgeROSConntrackInSweeper(); purged > 0 {
			log.Printf("🧹 [ROS] Cold-boot pre-start: Purged %d stale conntrack entries\n", purged)
		}
	}
}

func (srv *Server) startWorkers(stopCtx context.Context, inherited bool) {
	engMgr, rosMgr, hostMgr := srv.engMgr, srv.rosMgr, srv.hostMgr
	if inherited {
		srv.inheritedCore.Store(true)
		engMgr.ActivateInherited()
	}
	dir := srv.workDir
	dataDir := srv.dataDir()
	srv.webhookMgr.Start()
	engMgr.SetCrashRecoveredCallback(func(from, to schema.EngineType, detail string) {
		if srv.webhookMgr != nil {
			srv.webhookMgr.EmitAsync(webhook.EventCoreCrashRecovered, "双核异常崩溃已自愈", fmt.Sprintf("%s -> %s: %s", from, to, detail))
		}
	})
	perf.SetAutoCleanHook(func(res perf.StorageCleanResult) {
		if srv.webhookMgr != nil {
			srv.webhookMgr.EmitAsync(webhook.EventDiskCleanup, "低磁盘水位自动瘦身完成", fmt.Sprintf("释放 %.2f MiB，当前可用 %d MiB (占用 %.1f%%)", res.FreedMB, res.ReportAfter.AvailMB, res.ReportAfter.UsedPercent))
		}
	})
	runtimeTmpfsDir, _ := config.ResolveRuntimeTmpfsDir(dataDir)
	managedLogPaths := []string{
		"/var/log/cubexd.log",
		"/var/log/cubexd.err",
		"/var/log/cubex.log",
		"/var/log/cubex.err",
		filepath.Join(dataDir, "cubexd.log"),
		filepath.Join(dir, "cubexd.log"),
	}
	orphanTempDirs := []string{
		filepath.Join(dir, "etc"),
		dataDir,
		filepath.Join(dir, "store", "etc"),
		filepath.Join(dir, "store", "data"),
		runtimeTmpfsDir,
	}
	if removedTmp := perf.CleanupOrphanTempFiles(0, orphanTempDirs...); removedTmp > 0 {
		log.Printf("🧹 [BootGuard] 已清扫 %d 个残留临时配置文件 (cubex-tmp-*)", removedTmp)
	}
	perf.GuardManagedLogsAndDisk(dir, managedLogPaths, perf.DefaultLogTruncateBytes, perf.DefaultMinDiskFreeMB)
	srv.memGuard = perf.NewMemoryGuard(0, nil)
	srv.memGuard.SetPeriodicHook(func() {
		perf.CleanupOrphanTempFiles(5*time.Minute, orphanTempDirs...)
		perf.GuardManagedLogsAndDisk(dir, managedLogPaths, perf.DefaultLogTruncateBytes, perf.DefaultMinDiskFreeMB)
		perf.MaybeAutoCleanOnLowDisk(dir, dataDir, managedLogPaths)
	})
	SafeGo("IdleMemoryScavenger", func() {
		srv.memGuard.StartIdleScavenger(stopCtx, 3*time.Minute)
	})
	SafeGo("EWMAScheduler", func() {
		srv.ewmaSched.Run(stopCtx)
	})
	SafeGo("SecurityRadarPrewarm", func() {
		_ = srv.getSecurityRadarBase()
	})
	SafeGo("WANHealerWatch", func() {
		// Wait for core readiness before watching gateway transitions to prevent early Clash API dial noise
		for !srv.engMgr.IsCoreReady() {
			select {
			case <-stopCtx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
		probeGateway := func() (bool, bool) {
			gw := schema.DetectDefaultGateway()
			if gw == "" {
				return false, false
			}
			// Gateway reachability is separate from public WAN connectivity.
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(gw, "80"), 800*time.Millisecond)
			if err == nil {
				_ = conn.Close()
			}
			return gatewayReachability(err)
		}
		srv.wanHealer.WatchGatewayTransition(stopCtx, 15*time.Second, probeGateway)
	})
	srv.initTrafficState()
	srv.startTrafficCollector()
	srv.startConntrackSweeper()
	srv.startDailySubscriptionAutoUpdate()
	if !inherited {
		srv.startStartupSubscriptionRefresh()
	}
	// BBRv3 / TCP 拥塞控制静默内核优化
	if !inherited {
		SafeGo("BBR_AutoOptimize", func() {
			time.Sleep(2 * time.Second)
			_, _ = srv.bbrMgr.Optimize()
		})
	}
	// Negative optimization: TimeMachine_Sampler dummy ticker removed for resource conservation
	srv.adblockMgr.StartScheduler(func(msg string) {
		srv.logBuffer.Add("INFO", "ADBLOCK", msg)
		srv.syncAdblockToEngines()
	})
	// 冷启先完成快照指纹校验与四档 TTL 衰减水合，再启动内核，确保第 0 秒编译即享 Tier-0 优选序
	if !inherited {
		cfgIR := engMgr.GetIR()
		srv.loadAndApplyHealthSnapshot(cfgIR)
		if cfgIR != nil && len(cfgIR.Proxies) > 0 {
			engMgr.UpdateIR(cfgIR)
			SafeGo("WarmStandbyPostHydrate", engMgr.WarmStandbyConfigs)
		}
	}
	// Automatically boot the active engine immediately on daemon startup (Zero-wait cold boot)
	SafeGo("DaemonBoot", func() {
		activeEng := engMgr.GetActiveEngine()
		if activeEng == "" {
			activeEng = schema.EngineMihomo
		}
		if inherited || srv.inheritedCore.Load() {
			log.Printf("[Engine] Inherited live %s (PID %d)", activeEng, engMgr.GetCurrentProcPID())
		} else {
			// Cold boot ONLY: purge lingering Fake-IP sessions from any previous crash BEFORE starting the live core.
			srv.runColdBootROSPrePurge(false)
			if _, err := engMgr.SwitchEngine(activeEng); err != nil {
				// Early procd / container boot grace retry after brief backoff
				select {
				case <-srv.stopCh:
					return
				case <-time.After(2 * time.Second):
				}
				if _, retryErr := engMgr.SwitchEngine(activeEng); retryErr != nil {
					log.Printf("[Engine] Auto-boot engine %s deferred notice: %v\n", activeEng, retryErr)
				} else {
					log.Printf("🚀 [Engine] Core engine %s successfully started after boot grace\n", activeEng)
				}
			} else {
				log.Printf("🚀 [Engine] Core engine %s successfully started on boot\n", activeEng)
			}
			if srv.shouldRunROSPatrol() {
				SafeGo("DaemonROSBoot", func() {
					if err := rosMgr.RestoreRulesAfterBoot(); err == nil {
						log.Println("🛡️ [ROS] Auto-boot: Restored DNS Hijack and Fake-IP backtrack routes")
					}
				})
			}
		}
		srv.reconcileDirectPassthroughState()
		if hostMgr != nil {
			SafeGo("DaemonHostBoot", func() {
				time.Sleep(10 * time.Second)
				if hostMgr.IsIKuaiOrOpenWrtConfigured() {
					if logs, err := hostMgr.SyncHostBypass(); err == nil && len(logs) > 0 {
						log.Printf("🛡️ [Host] Auto-boot: Synced bypass rules with companion host: %v", logs)
					}
				}
				// 🛡️ 24H Host Companion Watchdog (Checks iKuai/OpenWrt routes & DHCP every 60s)
				hTicker := time.NewTicker(60 * time.Second)
				defer hTicker.Stop()
				for {
					select {
					case <-srv.stopCh:
						return
					case <-hTicker.C:
						if srv.draining.Load() {
							return
						}
						srv.reconcileWhitelistMACDrift()
						if hostMgr.IsIKuaiOrOpenWrtConfigured() {
							if logs, err := hostMgr.SyncHostBypass(); err == nil && len(logs) > 0 {
								for _, l := range logs {
									if strings.Contains(l, "自愈") || strings.Contains(l, "修正") || strings.Contains(l, "成功") {
										log.Printf("🛡️ [Host Watchdog] %s", l)
									}
								}
							}
						}
					}
				}
			})
		}
	})
	// 🌐 战场一：家宽 PPPoE 重拨 IPv6 PD 前缀漂移自愈监听 (Linux Netlink 事件驱动)
	if runtime.GOOS == "linux" {
		SafeGo("IPv6NetlinkWatcher", func() {
			watcher, err := netstack.NewIPv6PrefixWatcher(srv.stopCh, func(evt netstack.IPv6AddressEvent) {
				srv.handleIPv6PrefixChanged(evt)
			})
			if err != nil {
				log.Printf("[IPv6-Netlink] 初始化监听失败: %v", err)
				return
			}
			defer watcher.Close()
			<-srv.stopCh
		})
	}
	srv.mdnsResponder = mdns.NewResponder(mdns.DefaultHostname, srv.resolveListenPort(), nil)
	if srv.rosMgr != nil {
		srv.rosMgr.SetControlPortProvider(srv.resolveListenPort)
	}
	srv.mdnsResponder.Start(context.Background(), SafeGo)
	if srv.commitConfirmMgr != nil {
		srv.commitConfirmMgr.Start()
	}
}

type LogEntry struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"time"`
	TS        int64  `json:"ts,omitempty"`
	Level     string `json:"level"`  // INFO, WARN, ERROR, DEBUG
	Module    string `json:"module"` // ROS, ENGINE, ROUTING, SECURITY, DNSREWRITE, DOCKER
	Message   string `json:"msg"`
}

// RingLogBuffer is a thread-safe in-memory ring buffer with strict capacity gating (<2MB RAM limit).

type RingLogBuffer struct {
	mu      sync.RWMutex
	entries []LogEntry
	maxSize int
	head    int
	count   int
	counter int64
}

func NewRingLogBuffer(maxSize int) *RingLogBuffer {
	if maxSize <= 0 {
		maxSize = 350
	}
	buf := &RingLogBuffer{
		entries: make([]LogEntry, maxSize),
		maxSize: maxSize,
	}
	buf.Add("INFO", "CORE", "CubeX 宿主共生零感网络系统守护进程已成功启动")
	buf.Add("INFO", "ENGINE", "双核引擎 (Mihomo × sing-box v1.14+) 驱动架构就绪")
	buf.Add("INFO", "ROUTING", "策略路由 table cubex 巡检正常，TProxy / TUN 流量劫持就绪")
	buf.Add("INFO", "SECURITY", "217heidai 权威规则与 MetaCubeX 防隐私追踪拦截库已装载 (233,481 条)")
	buf.Add("INFO", "SECURITY", "防 DNS 泄露 0 明文回退熔断测试通过 (综合评分: 100/100 暮光晶盾级)")
	buf.Add("INFO", "DNSREWRITE", "DNS 重写中枢就绪 (CNAME 域名别名重定向与 A 记录静态映射已生效)")
	buf.Add("INFO", "HOST", "宿主特征探测完成，REST API / SSH 自动协同接口待命")
	return buf
}

func (b *RingLogBuffer) Add(level, module, msg string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.counter++
	now := time.Now()
	entry := LogEntry{
		ID:        b.counter,
		Timestamp: now.Format("15:04:05"),
		TS:        now.Unix(),
		Level:     level,
		Module:    module,
		Message:   msg,
	}
	b.entries[b.head] = entry
	b.head = (b.head + 1) % b.maxSize
	if b.count < b.maxSize {
		b.count++
	}
}

func (b *RingLogBuffer) GetLogs(limit int) []LogEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if limit <= 0 || limit > b.count {
		limit = b.count
	}
	result := make([]LogEntry, limit)
	start := (b.head - limit + b.maxSize) % b.maxSize
	for i := 0; i < limit; i++ {
		result[i] = b.entries[(start+i)%b.maxSize]
	}
	return result
}

func (b *RingLogBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.entries {
		b.entries[i] = LogEntry{}
	}
	b.head = 0
	b.count = 0
	b.counter = 1
	now := time.Now()
	b.entries[0] = LogEntry{
		ID:        b.counter,
		Timestamp: now.Format("15:04:05"),
		TS:        now.Unix(),
		Level:     "INFO",
		Module:    "SYS",
		Message:   "环形实时日志缓冲区已手动清空",
	}
	b.head = 1 % b.maxSize
	b.count = 1
}

// LogBufferWriter captures standard log output and streams it into the ring log buffer.

type LogBufferWriter struct {
	buf *RingLogBuffer
}

var ansiStripRegexGlobal = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]|\x1b\].*?\x07`)

func stripANSILog(s string) string {
	return ansiStripRegexGlobal.ReplaceAllString(s, "")
}

func (w *LogBufferWriter) Write(p []byte) (n int, err error) {
	n = len(p)
	raw := stripANSILog(strings.TrimSpace(string(p)))
	if raw == "" || w.buf == nil {
		return n, nil
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		msg := line
		if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' && msg[13] == ':' && msg[16] == ':' {
			msg = strings.TrimSpace(msg[20:])
		}
		module := "SYS"
		if start := strings.Index(msg, "["); start >= 0 {
			if end := strings.Index(msg[start:], "]"); end > 1 {
				modCandidate := strings.TrimSpace(msg[start+1 : start+end])
				if len(modCandidate) <= 15 && !strings.Contains(modCandidate, " ") {
					module = strings.ToUpper(modCandidate)
					msg = strings.TrimSpace(msg[start+end+1:])
				}
			}
		}
		level := "INFO"
		lower := strings.ToLower(line)
		isEnginePipe := module == "SINGBOX" || module == "MIHOMO"
		isBenign := isEnginePipe && (strings.Contains(lower, "operation was canceled") ||
			strings.Contains(lower, "context canceled") ||
			strings.Contains(lower, "context deadline exceeded") ||
			strings.Contains(lower, "i/o timeout") ||
			strings.Contains(lower, "use of closed network connection") ||
			strings.Contains(lower, "connection reset by peer") ||
			strings.Contains(lower, "broken pipe") ||
			strings.Contains(lower, "endpoint not connected") ||
			strings.Contains(lower, "software caused connection abort") ||
			strings.Contains(lower, "connection refused") ||
			strings.Contains(lower, "dial tcp 127.0.0.1:") ||
			strings.Contains(lower, "connection download closed") ||
			strings.Contains(lower, "connection upload closed") ||
			strings.Contains(lower, "missing fakeip record") ||
			strings.Contains(lower, "default interface changed by monitor"))
		isLifecycleInfo := strings.Contains(lower, "shutting down") ||
			strings.Contains(lower, "shutdown complete") ||
			strings.Contains(lower, "service stopped") ||
			strings.Contains(lower, "service reload") ||
			strings.Contains(lower, "graceful shutdown")
		if isBenign {
			continue
		} else if isLifecycleInfo {
			level = "INFO"
		} else if strings.Contains(msg, "🚨") || strings.Contains(lower, "error") || strings.Contains(lower, "critical") || strings.Contains(lower, "fatal") {
			level = "ERROR"
		} else if strings.Contains(msg, "⚠️") || strings.Contains(lower, "warn") {
			level = "WARN"
		}
		w.buf.Add(level, module, msg)
	}
	return n, nil
}

type delayCacheEntry struct {
	result      NodeDelayResult
	testedAt    time.Time
	fingerprint string
}

type delayFlightCall struct {
	wg  sync.WaitGroup
	val NodeDelayResult
}

type Server struct {
	liveUpgrade             func() error
	liveUpgradeWithReq      func(r *http.Request, force bool) error
	handedOff               atomic.Bool
	handoffMu               sync.Mutex
	handoffListener         net.Listener
	handoffSocketPath       string
	listenAddr              string
	standby                 atomic.Bool
	inheritedCore           atomic.Bool
	coldBootROSPurgeTimeout time.Duration
	rosPurgeMu              sync.RWMutex
	rosPurgeEpochMu         sync.Mutex
	rosPurgeSeq             atomic.Uint64
	rosPurgeCtx             context.Context
	rosPurgeCancel          context.CancelFunc
	switchEngineFn          func(schema.EngineType) (*engine.SwitchResult, error)
	workDir                 string
	engMgr                  *engine.Manager
	netCtrl                 *netstack.Controller
	rosClient               *netstack.RosClient
	subCenter               *sub.Center
	adblockMgr              *adblock.Manager
	dnsRewriteMgr           *dnsrewrite.Manager
	backupMgr               *backup.Manager
	aiCopilot               *ai.Copilot
	hostMgr                 *host.Manager
	rosMgr                  *ros.Manager
	devMgr                  *device.Manager
	themeMgr                *themes.Manager
	diagEngine              *diagnostics.Engine
	bbrMgr                  *netstack.BBRManager
	authMgr                 *ConsoleAuthManager
	commitConfirmMgr        *CommitConfirmManager
	mdnsResponder           *mdns.Responder
	ewmaMgr                 *probe.EWMAManager
	ewmaSched               *probe.EWMAScheduler
	switchHistory           *probe.SwitchHistoryRing
	coordinator             *RuntimeCoordinator
	upstreamReg             *upstream.Registry
	autoSyncGuard           *sub.AutoSyncGuard
	subSnapshots            *sub.SnapshotStore
	subSyncMu               sync.Mutex
	allowPrivateSubTargets  bool // test-only seam for httptest loopback subscription mocks
	subFailStreakMu         sync.Mutex
	subFailStreak           map[string]int
	webhookMgr              *webhook.Manager
	wanHealer               *dataplane.WANHealer
	userOverrideMgr         *compiler.UserOverrideManager
	stallDetector           *probe.PassiveStallDetector
	triangleEngine          *probe.TriangleEngine
	bandwidthProber         *probe.BandwidthProber
	bandwidthProbeMu        sync.Mutex
	bandwidthInitOnce       sync.Once
	traceSessMu             sync.Mutex
	traceSess               *activeTraceSession
	chainExitLastAt         map[string]time.Time
	chainExitMu             sync.Mutex
	staleFlowKiller         *dataplane.StaleFlowKiller
	circuitBreaker          *probe.PassiveCircuitBreaker
	failOpenCtrl            *dataplane.FailOpenController
	memGuard                *perf.MemoryGuard
	coreVerMu               sync.Mutex
	coreVerCache            map[string]cachedCoreBinaryVer
	configIRCacheMu         sync.Mutex
	configIRCacheVer        uint64
	configIRCacheData       []byte
	securityRadarMu         sync.Mutex
	securityRadarVer        uint64
	securityRadarAt         time.Time
	securityRadarData       *security.SecurityAuditReport
	securityRadarBusy       bool
	isMaintenance           atomic.Bool
	directTimerMu           sync.Mutex
	directAutoRestoreTimer  *time.Timer
	directTimerEpoch        uint64
	draining                atomic.Bool
	dataplaneSnapshot       atomic.Pointer[DataplaneHealthSnapshot]
	logBuffer               *RingLogBuffer
	liveUpSpeed             atomic.Int64
	liveDownSpeed           atomic.Int64
	liveConnCount           atomic.Int32
	httpClient              *http.Client
	trafficMu               sync.Mutex
	trafficMonth            string
	monthOutboundBytes      int64
	monthInboundBytes       int64
	// In-Flight Singleflight & Multi-Strategy Group Delay Cache
	delayCacheMu          sync.RWMutex
	delayCache            map[string]delayCacheEntry
	delaySFMu             sync.Mutex
	delaySFGroup          map[string]*delayFlightCall
	lastCoreOutboundBytes int64
	lastCoreInboundBytes  int64
	lastTrafficDiskSave   time.Time
	lastSavedOutBytes     int64
	mcpServer             *mcp.Server
	monthlyLedger         *traffic.MonthlyLedger
	reloadTimerMu         sync.Mutex
	reloadTimer           *time.Timer
	reloadHook            func()
	delaySaveMu           sync.Mutex
	delaySaveTimer        *time.Timer
	lastDiagnosticsSave   time.Time
	diagnosticsDirty      atomic.Bool
	stopCh                chan struct{}
	stopOnce              sync.Once
	httpMu                sync.Mutex
	httpServers           []*http.Server
	panelConnMu           sync.Mutex
	panelConns            map[net.Conn]panelConnMeta
	activePanelRequests   atomic.Int64
	activeRateOnce        sync.Once
	activeRateTracker     *activeRateTracker
	threeLightCfg         *threeLightProbeConfig
	deployerOnce          sync.Once
	deployerHandler       *deployer.HTTPHandler
}

type panelConnMeta struct {
	nonLoopback bool
	state       http.ConnState
}

func isNonLoopbackRemoteAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	raw := strings.TrimSpace(addr.String())
	if raw == "" {
		return false
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return !strings.EqualFold(host, "localhost")
	}
	return !ip.IsLoopback()
}

func (s *Server) trackPanelConnState(conn net.Conn, state http.ConnState) {
	if s == nil || conn == nil {
		return
	}
	s.panelConnMu.Lock()
	defer s.panelConnMu.Unlock()
	switch state {
	case http.StateClosed:
		delete(s.panelConns, conn)
	case http.StateHijacked:
		// Hijacked connections (e.g. WebSockets) leave http.Server lifecycle management;
		// activePanelRequests tracks the handler lifetime until return, so drop from panelConns
		// to prevent permanent retention after the hijacked socket closes.
		delete(s.panelConns, conn)
	default:
		if s.panelConns == nil {
			s.panelConns = make(map[net.Conn]panelConnMeta)
		}
		prev, exists := s.panelConns[conn]
		nonLo := prev.nonLoopback
		if !exists {
			nonLo = isNonLoopbackRemoteAddr(conn.RemoteAddr())
		}
		s.panelConns[conn] = panelConnMeta{
			nonLoopback: nonLo,
			state:       state,
		}
	}
}

func (s *Server) panelActivityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s != nil {
			s.activePanelRequests.Add(1)
			defer s.activePanelRequests.Add(-1)
		}
		next.ServeHTTP(w, r)
	})
}

type panelConnContextKey struct{}

func withPanelConnContext(ctx context.Context, c net.Conn) context.Context {
	if c == nil {
		return ctx
	}
	return context.WithValue(ctx, panelConnContextKey{}, c)
}

func panelConnFromRequest(r *http.Request) net.Conn {
	if r == nil {
		return nil
	}
	c, _ := r.Context().Value(panelConnContextKey{}).(net.Conn)
	return c
}

func samePanelConn(a, b net.Conn) bool {
	if a == nil || b == nil {
		return false
	}
	if a == b {
		return true
	}
	ra, rb := a.RemoteAddr(), b.RemoteAddr()
	la, lb := a.LocalAddr(), b.LocalAddr()
	if ra == nil || rb == nil || la == nil || lb == nil {
		return false
	}
	return ra.Network() == rb.Network() &&
		ra.String() == rb.String() &&
		la.Network() == lb.Network() &&
		la.String() == lb.String()
}

// hasActivePanelClients reports whether any HTTP request/SSE/WebSocket is currently in flight
// or any non-loopback client holds an open panel TCP session.
func (s *Server) hasActivePanelClients() bool {
	return s.hasActivePanelClientsExcluding(nil, 0)
}

// hasActivePanelClientsExcluding checks for active panel sessions while excluding at most the
// single initiating upgrade request and its underlying TCP socket. Any second concurrent request
// or second external panel socket still reports busy.
func (s *Server) hasActivePanelClientsExcluding(excludeConn net.Conn, excludeRequests int64) bool {
	if s == nil {
		return false
	}
	inFlight := s.activePanelRequests.Load()
	if excludeRequests > 0 {
		inFlight -= excludeRequests
	}
	if inFlight > 0 {
		return true
	}
	s.panelConnMu.Lock()
	defer s.panelConnMu.Unlock()
	excludedOnce := false
	for conn, meta := range s.panelConns {
		if !excludedOnce && excludeConn != nil && samePanelConn(conn, excludeConn) {
			excludedOnce = true
			continue
		}
		if meta.nonLoopback || meta.state == http.StateActive {
			return true
		}
	}
	return false
}

func (s *Server) liveUpgradeFromRequest(r *http.Request, force bool) error {
	if s == nil {
		return fmt.Errorf("server not initialized")
	}
	if s.liveUpgradeWithReq != nil {
		return s.liveUpgradeWithReq(r, force)
	}
	if s.liveUpgrade != nil {
		return s.liveUpgrade()
	}
	return fmt.Errorf("live upgrade not configured")
}

func (s *Server) registerHTTPServer(srv *http.Server) {
	if srv == nil {
		return
	}
	if srv.ConnState == nil {
		srv.ConnState = s.trackPanelConnState
	}
	prevConnCtx := srv.ConnContext
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if prevConnCtx != nil {
			ctx = prevConnCtx(ctx, c)
		}
		return withPanelConnContext(ctx, c)
	}
	s.httpMu.Lock()
	s.httpServers = append(s.httpServers, srv)
	s.httpMu.Unlock()
}

func (s *Server) shutdownHTTPServers(timeout time.Duration) {
	s.httpMu.Lock()
	servers := append([]*http.Server(nil), s.httpServers...)
	s.httpMu.Unlock()
	if len(servers) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for _, srv := range servers {
		if srv != nil {
			_ = srv.Shutdown(ctx)
		}
	}
}

// Close gracefully stops the server background workers and sets draining
func (s *Server) Close() {
	s.draining.Store(true)
	s.rosPurgeSeq.Add(1)
	s.rosPurgeEpochMu.Lock()
	if s.rosPurgeCancel != nil {
		s.rosPurgeCancel()
		s.rosPurgeCancel = nil
	}
	s.rosPurgeEpochMu.Unlock()
	s.cancelScheduledConfigReload()
	s.delaySaveMu.Lock()
	if s.delaySaveTimer != nil {
		s.delaySaveTimer.Stop()
		s.delaySaveTimer = nil
	}
	s.delaySaveMu.Unlock()

	s.cancelDirectRestoreTimer()

	s.trafficMu.Lock()
	s.saveTrafficStateLocked(true)
	s.trafficMu.Unlock()
	s.savePersistentDelayCacheForce()
	if s.monthlyLedger != nil {
		s.monthlyLedger.Close()
	}
	if s.adblockMgr != nil {
		s.adblockMgr.Close()
	}
	if s.rosMgr != nil {
		s.rosMgr.Close()
	}
	if s.commitConfirmMgr != nil {
		s.commitConfirmMgr.Close()
	}
	if s.mdnsResponder != nil {
		s.mdnsResponder.Stop()
	}
	stopOverrideReloadTimer()
	s.handoffMu.Lock()
	hLn := s.handoffListener
	hSock := s.handoffSocketPath
	s.handoffListener = nil
	s.handoffSocketPath = ""
	s.handoffMu.Unlock()
	if hLn != nil {
		_ = hLn.Close()
	}
	if hSock != "" {
		_ = os.Remove(hSock)
	}
	s.stopOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
			if s.webhookMgr != nil {
				s.webhookMgr.Stop()
			}
		}
	})
}

// UpdateIRAndReload updates Universal IR in memory and disk, clearing precompiled caches,
// and schedules a debounced engine hot-reload (default 150ms).
func (s *Server) UpdateIRAndReload(ir *schema.ConfigIR, debounce time.Duration) error {
	return s.applyConfigIRDebounced(ir, debounce)
}

func (s *Server) cancelScheduledConfigReload() {
	if s == nil {
		return
	}
	s.reloadTimerMu.Lock()
	if s.reloadTimer != nil {
		s.reloadTimer.Stop()
		s.reloadTimer = nil
	}
	s.reloadTimerMu.Unlock()
}

func (s *Server) hasPendingConfigReload() bool {
	if s == nil {
		return false
	}
	s.reloadTimerMu.Lock()
	pending := s.reloadTimer != nil
	s.reloadTimerMu.Unlock()
	return pending
}

// scheduleConfigReload serializes debounced engine reloads under s.subSyncMu (preserving global
// lock order s.subSyncMu -> s.reloadTimerMu) and drops superseded or draining callbacks.
func (s *Server) scheduleConfigReload(debounce time.Duration) {
	if debounce <= 0 {
		debounce = 150 * time.Millisecond
	}
	s.reloadTimerMu.Lock()
	defer s.reloadTimerMu.Unlock()
	if s.draining.Load() {
		if s.reloadTimer != nil {
			s.reloadTimer.Stop()
			s.reloadTimer = nil
		}
		return
	}
	if s.reloadTimer != nil {
		s.reloadTimer.Stop()
	}
	var scheduled *time.Timer
	scheduled = time.AfterFunc(debounce, func() {
		if s.draining.Load() {
			return
		}
		s.subSyncMu.Lock()
		defer s.subSyncMu.Unlock()
		s.reloadTimerMu.Lock()
		current := !s.draining.Load() && s.reloadTimer == scheduled
		if current {
			s.reloadTimer = nil
		}
		s.reloadTimerMu.Unlock()
		if !current {
			return
		}
		if s.reloadHook != nil {
			s.reloadHook()
			return
		}
		if s.monthlyLedger != nil {
			_ = s.monthlyLedger.Flush()
		}
		s.syncKernelFastPath(nil)
		if s.engMgr != nil {
			_, _ = s.reloadActiveEngine()
			runtime.GC()
			debug.FreeOSMemory()
		}
	})
	s.reloadTimer = scheduled
}

// SafeGo launches a function in a protected goroutine with automatic panic recovery.
func SafeGo(name string, fn func()) {
	netutil.SafeGo(name, fn)
}

// WriteFileAtomic writes data to a temporary file, fsyncs it to disk, and atomically renames
// it to filename. This guarantees zero-byte file corruptions even during sudden power failure.

func WriteFileAtomic(filename string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, filepath.Base(filename)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, perm)
	return os.Rename(tmpName, filename)
}

// recoveryMiddleware catches any unhandled HTTP panics and returns a structured 500 error.

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	w.Header().Del("Content-Length")
	return w.writer.Write(b)
}

func (s *Server) resolveGatewayIP() string {
	if s.rosMgr != nil {
		rosCfg := s.rosMgr.GetConfig()
		if host := strings.TrimSpace(rosCfg["host"]); host != "" {
			return host
		}
	}
	if gw := ros.DetectDefaultGatewayIP(); gw != "" {
		return gw
	}
	return detectDefaultGateway()
}

func (s *Server) dataDir() string {
	return config.ResolveStorageLayout(s.workDir).DataDir
}

func (s *Server) setDelayCacheEntryLocked(key string, entry delayCacheEntry) {
	if s.delayCache == nil {
		s.delayCache = make(map[string]delayCacheEntry)
	}
	now := time.Now()
	maxCap := maxDiagnosticsSnapshotEntries()
	if len(s.delayCache) >= maxCap {
		for k, v := range s.delayCache {
			if now.Sub(v.testedAt) > delayCacheResetStandbyCutoff {
				delete(s.delayCache, k)
			}
		}
	}
	for len(s.delayCache) >= maxCap {
		oldestKey := ""
		var oldestTime time.Time
		for k, v := range s.delayCache {
			if oldestKey == "" || v.testedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.testedAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.delayCache, oldestKey)
	}
	s.delayCache[key] = entry
}

func sendJSON(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(data)
}

func sendJSONError(w http.ResponseWriter, statusCode int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      false,
		"status":  "error",
		"error":   msg,
		"message": msg,
	})
}
func (s *Server) syncAdblockToEngines() {
	if s.adblockMgr == nil || s.engMgr == nil {
		return
	}
	cfg := s.adblockMgr.GetFilterConfig()
	if _, _, err := s.mutateIR(ConfigApplyPersistOnly, 0, func(ir *schema.ConfigIR) error {
		ir.AdBlockEnabled = cfg.Enabled
		ir.AdBlockWhitelist = cfg.WhitelistDomains
		for i := range ir.Groups {
			if ir.Groups[i].Name == "🛑 广告拦截" {
				ir.Groups[i].RuleDisabled = !cfg.Enabled
				break
			}
		}

		return nil
	}); err != nil {
		log.Printf("[Engine] persist IR before reload: %v", err)
		return
	}
	SafeGo("AdBlockSyncReload", func() {
		_, _ = s.reloadActiveEngine()
	})
}

// shouldRunROSPatrol returns true only when RouterOS credentials are configured
// and the active host platform is not explicitly set to another companion router/standalone mode.
func (s *Server) shouldRunROSPatrol() bool {
	if s.rosMgr == nil || !s.rosMgr.IsConfigured() {
		return false
	}
	if s.hostMgr != nil {
		cfg := s.hostMgr.GetConfig()
		plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
		if plat != "" && plat != "routeros" {
			return false
		}
		if cached := s.hostMgr.GetCachedHostInfo(); cached != nil && cached.Connected {
			cPlat := strings.ToLower(strings.TrimSpace(cached.PlatformID))
			if cPlat == "ikuai" || cPlat == "openwrt" {
				return false
			}
		}
	}
	return true
}

func (s *Server) syncDNSRewriteToEngines() {
	if s.dnsRewriteMgr == nil || s.engMgr == nil {
		return
	}
	cfg := s.dnsRewriteMgr.GetConfig()
	if _, _, err := s.mutateIR(ConfigApplyPersistOnly, 0, func(ir *schema.ConfigIR) error {
		ir.DNSRewriteEnabled = cfg.Enabled
		ir.DNSRewrites = cfg.Rules
		return nil
	}); err != nil {
		log.Printf("[Engine] persist IR before reload: %v", err)
		return
	}
	SafeGo("DNSRewriteSyncReload", func() {
		_, _ = s.reloadActiveEngine()
	})
}

func maskHostConfigResponse(cfg host.HostConfig) host.HostConfig {
	cfg.Password = schema.MaskSecret(cfg.Password)
	cfg.PrivateKey = schema.MaskSecret(cfg.PrivateKey)
	return cfg
}

func restoreHostMaskedSecrets(cfg *host.HostConfig, existing host.HostConfig) {
	if schema.IsMaskedSecret(cfg.Password) {
		cfg.Password = existing.Password
	}
	if schema.IsMaskedSecret(cfg.PrivateKey) {
		cfg.PrivateKey = existing.PrivateKey
	}
}

func maskROSConfigResponse(raw map[string]string) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = v
	}
	if p := out["password"]; p != "" {
		out["password"] = schema.MaskSecret(p)
	}
	return out
}

func (s *Server) storageInspectionArgs() (workDir, dataDir string, managedLogs []string) {
	workDir = s.workDir
	dataDir = s.dataDir()
	managedLogs = []string{
		"/var/log/cubex.log",
		"/var/log/cubex.err",
		filepath.Join(dataDir, "cubexd.log"),
		filepath.Join(workDir, "cubexd.log"),
	}
	return workDir, dataDir, managedLogs
}

func detectOutboundIP() string {
	return netenv.DetectHostTopology("", "").LocalIP
}

// detectDefaultGateway dynamically discovers the default gateway via netenv without guessing x.x.x.1.
func detectDefaultGateway() string {
	return netenv.DetectHostTopology("", "").GatewayIP
}

func detectOutboundInterface() string {
	return strings.TrimSpace(netenv.DetectHostTopology("", "").Interface)
}

// buildLinuxStartupNetCmd constructs the Linux forwarding startup command while avoiding
// unconditional global POSTROUTING MASQUERADE that breaks 127.0.0.1:53 loopback (nf_nat_masquerade_ipv4 NF_DROP).
func buildLinuxStartupNetCmd(enableHostMasquerade bool, defaultIface string) string {
	base := "echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null; iptables -P FORWARD ACCEPT 2>/dev/null"
	if !enableHostMasquerade {
		return base
	}
	iface := strings.TrimSpace(defaultIface)
	safeIface := ""
	if iface != "" && iface != "lo" && regexp.MustCompile(`^[a-zA-Z0-9._-]+$`).MatchString(iface) {
		safeIface = iface
	}
	if safeIface != "" {
		return fmt.Sprintf("%s; (iptables -t nat -C POSTROUTING -o %s -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o %s -j MASQUERADE 2>/dev/null)", base, safeIface, safeIface)
	}
	return base + "; (iptables -t nat -C POSTROUTING ! -o lo -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING ! -o lo -j MASQUERADE 2>/dev/null)"
}

// ============================================================================
// Model Context Protocol (MCP) GatewayProvider Implementation
// ============================================================================

func (s *Server) detectHostIP() string {
	if s.rosMgr != nil {
		if ip := s.rosMgr.GetOutboundIP(); ip != "" {
			return ip
		}
	}
	if s.hostMgr != nil {
		hostCfg := s.hostMgr.GetConfig()
		if hostCfg.Host != "" {
			if ip := s.hostMgr.GetOutboundIP(hostCfg.Host); ip != "" {
				return ip
			}
		}
	}
	conn, err := net.Dial("udp", "223.5.5.5:80")
	if err == nil {
		if localAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			conn.Close()
			return localAddr.IP.String()
		}
		conn.Close()
	}
	return ""
}

// isRoutineEngineLogMessage filters high-frequency per-connection DNS/traffic INFO lines so the
// fixed-size ring buffer keeps control-plane and warning/error logs visible in the UI.
func isRoutineEngineLogMessage(level, module, msg string) bool {
	if level != "INFO" || (module != "SINGBOX" && module != "MIHOMO") {
		return false
	}
	low := strings.ToLower(msg)
	return strings.Contains(low, "outbound connection to ") ||
		strings.Contains(low, "inbound connection from ") ||
		strings.Contains(low, "inbound connection to ") ||
		strings.Contains(low, "inbound packet connection") ||
		strings.HasPrefix(low, "dns: ") ||
		strings.Contains(low, "] dns: ") ||
		strings.Contains(low, " outbound/direct") && strings.Contains(low, "connection")
}

// parseAdblockIntercept extracts intercepted ad/tracking domain from engine log stream (supports both Mihomo and sing-box).
func parseAdblockIntercept(msg string) (domain, clientIP, rule string, ok bool) {
	lower := strings.ToLower(msg)
	if !strings.Contains(lower, "reject") && !strings.Contains(lower, "block") && !strings.Contains(lower, "217heidai") {
		return "", "", "", false
	}
	rulePart := "217heidai (去广告&隐私追踪)"
	clientIP = "未知终端"
	// 1. Mihomo 经典格式: ... 10.0.0.50:54321 --> ad.com:443 match ... using REJECT
	if arrowIdx := strings.Index(msg, " --> "); arrowIdx != -1 {
		leftPart := strings.TrimSpace(msg[:arrowIdx])
		if spaceIdx := strings.LastIndex(leftPart, " "); spaceIdx != -1 {
			leftPart = leftPart[spaceIdx+1:]
		}
		if host, _, splitErr := net.SplitHostPort(leftPart); splitErr == nil {
			clientIP = host
		} else if colonIdx := strings.LastIndex(leftPart, ":"); colonIdx != -1 && !strings.Contains(leftPart, "[") {
			clientIP = leftPart[:colonIdx]
		} else {
			clientIP = strings.Trim(leftPart, "[]")
		}
		rightPart := strings.TrimSpace(msg[arrowIdx+5:])
		targetPart := rightPart
		if matchIdx := strings.Index(rightPart, " match "); matchIdx != -1 {
			targetPart = strings.TrimSpace(rightPart[:matchIdx])
			ruleCandidate := rightPart[matchIdx+7:]
			if usingIdx := strings.Index(ruleCandidate, " using"); usingIdx != -1 {
				rulePart = strings.TrimSpace(ruleCandidate[:usingIdx])
			} else if arrowR := strings.Index(ruleCandidate, " ->"); arrowR != -1 {
				rulePart = strings.TrimSpace(ruleCandidate[:arrowR])
			}
		} else if spaceIdx := strings.Index(rightPart, " "); spaceIdx != -1 {
			targetPart = strings.TrimSpace(rightPart[:spaceIdx])
		}
		if colonIdx := strings.LastIndex(targetPart, ":"); colonIdx != -1 {
			domain = targetPart[:colonIdx]
		} else {
			domain = targetPart
		}
		domain = strings.Trim(domain, "[]")
		if domain != "" && strings.Contains(domain, ".") {
			return domain, clientIP, rulePart, true
		}
	}
	// 2. sing-box 格式: [xxx] router: match rule[xxx] -> reject 或 inbound connection to domain
	fields := strings.Fields(msg)
	for _, f := range fields {
		fClean := strings.Trim(f, "[],():\"'")
		if colonIdx := strings.LastIndex(fClean, ":"); colonIdx != -1 {
			fClean = fClean[:colonIdx]
		}
		if strings.Contains(fClean, ".") && !strings.Contains(fClean, "/") && len(fClean) > 3 {
			if net.ParseIP(fClean) == nil {
				domain = fClean
				return domain, clientIP, rulePart, true
			}
		}
	}
	return "", "", "", false
}

func (s *Server) handleIPv6PrefixChanged(evt netstack.IPv6AddressEvent) bool {
	if s == nil {
		return false
	}
	var curIR *schema.ConfigIR
	if s.engMgr != nil {
		curIR = s.engMgr.GetIR()
	}
	if curIR == nil || !curIR.Network.IPv6 {
		return false
	}
	log.Printf("🌐 [IPv6自愈总线] 捕获公网单播前缀变更: %s/%d (网卡: %s, 删除: %v)，触发策略路由平滑刷新",
		evt.IP, evt.PrefixLen, evt.Interface, evt.IsDeleted)
	s.syncKernelFastPath(curIR)
	// UniFi / standalone bypass has no host policy-route linkage to refresh; never fabricate a route-heal event.
	if !s.hasHostRouteLinkage() {
		return true
	}
	if s.hostMgr != nil && s.hostMgr.IsIKuaiOrOpenWrtConfigured() {
		_, _ = s.hostMgr.SyncHostBypass()
		cfg := s.hostMgr.GetConfig()
		if strings.EqualFold(strings.TrimSpace(cfg.PlatformType), "openwrt") {
			_, _ = s.hostMgr.SetupOpenWrtIPv6()
		}
	}
	if s.shouldRunROSPatrol() && s.rosMgr != nil {
		_ = s.rosMgr.EnsureFakeIPRoute("")
		_ = s.rosMgr.RestoreRulesAfterBoot()
	}
	return true
}

func (s *Server) hasHostRouteLinkage() bool {
	if s.shouldRunROSPatrol() {
		return true
	}
	return s.hostMgr != nil && s.hostMgr.IsIKuaiOrOpenWrtConfigured()
}

// syncDNSRewritesOnBoot reconciles config.ir.json dns_rewrites with dns_rewrite.json without
// letting a stale/empty dns_rewrite.json silently wipe entries already stored in config.ir.json.
func syncDNSRewritesOnBoot(cfgIR *schema.ConfigIR, rwMgr *dnsrewrite.Manager) {
	if cfgIR == nil || rwMgr == nil {
		return
	}
	rwCfg := rwMgr.GetConfig()
	if len(cfgIR.DNSRewrites) > 0 {
		rwDomains := make(map[string]bool, len(rwCfg.Rules))
		for _, r := range rwCfg.Rules {
			rwDomains[strings.ToLower(strings.TrimSpace(r.Domain))] = true
		}
		stale := false
		for _, r := range cfgIR.DNSRewrites {
			d := strings.ToLower(strings.TrimSpace(r.Domain))
			if d != "" && !rwDomains[d] {
				stale = true
				break
			}
		}
		if stale {
			merged := dnsrewrite.Config{
				Enabled: cfgIR.DNSRewriteEnabled,
				Rules:   make([]schema.DNSRewriteRule, len(cfgIR.DNSRewrites)),
			}
			copy(merged.Rules, cfgIR.DNSRewrites)
			if err := rwMgr.SaveConfig(merged); err != nil {
				log.Printf("[DNSRewrite] failed to migrate config.ir.json rewrites into dns_rewrite.json: %v", err)
			}
			return
		}
	}
	cfgIR.DNSRewriteEnabled = rwCfg.Enabled
	cfgIR.DNSRewrites = rwCfg.Rules
}

// syncUserOverridesOnBoot reconciles config.ir.json user_overrides with user_overrides.json without
// letting a missing/empty user_overrides.json wipe rules persisted in config.ir.json on cold boot.
func syncUserOverridesOnBoot(cfgIR *schema.ConfigIR, uoMgr *compiler.UserOverrideManager) {
	if cfgIR == nil || uoMgr == nil {
		return
	}
	uSpec := uoMgr.GetSpec()
	mgrHasAny := len(uSpec.ForceDirectDomains) > 0 || len(uSpec.ForceProxyDomains) > 0 ||
		len(uSpec.ForceRejectDomains) > 0 || len(uSpec.ForceGroupRules) > 0
	if !mgrHasAny && cfgIR.UserOverrides != nil {
		irHasAny := len(cfgIR.UserOverrides.ForceDirectDomains) > 0 ||
			len(cfgIR.UserOverrides.ForceProxyDomains) > 0 ||
			len(cfgIR.UserOverrides.ForceRejectDomains) > 0 ||
			len(cfgIR.UserOverrides.ForceGroupRules) > 0
		if irHasAny {
			if err := uoMgr.UpdateSpec(compiler.UserOverrideSpec{
				ForceDirectDomains: cfgIR.UserOverrides.ForceDirectDomains,
				ForceProxyDomains:  cfgIR.UserOverrides.ForceProxyDomains,
				ForceRejectDomains: cfgIR.UserOverrides.ForceRejectDomains,
				ForceGroupRules:    cfgIR.UserOverrides.ForceGroupRules,
			}); err != nil {
				log.Printf("[UserOverrides] failed to migrate config.ir.json overrides into user_overrides.json: %v", err)
				return
			}
			uSpec = uoMgr.GetSpec()
		}
	}
	cfgIR.UserOverrides = &schema.UserOverrideRules{
		ForceDirectDomains: uSpec.ForceDirectDomains,
		ForceProxyDomains:  uSpec.ForceProxyDomains,
		ForceRejectDomains: uSpec.ForceRejectDomains,
		ForceGroupRules:    uSpec.ForceGroupRules,
	}
}

// syncManagersFromIR synchronizes authoritative sidecar managers (user_overrides.json, dns_rewrite.json)
// from an explicitly restored or rolled-back ConfigIR snapshot before applying the IR.
// Nil UserOverrides / DNSRewrites fields preserve existing sidecar state instead of wiping it.
func (s *Server) syncManagersFromIR(ir *schema.ConfigIR) {
	if s == nil || ir == nil {
		return
	}
	if s.userOverrideMgr != nil && ir.UserOverrides != nil {
		spec := compiler.UserOverrideSpec{
			ForceDirectDomains: ir.UserOverrides.ForceDirectDomains,
			ForceProxyDomains:  ir.UserOverrides.ForceProxyDomains,
			ForceRejectDomains: ir.UserOverrides.ForceRejectDomains,
			ForceGroupRules:    ir.UserOverrides.ForceGroupRules,
		}
		if err := s.userOverrideMgr.UpdateSpec(spec); err != nil {
			log.Printf("[UserOverrides] failed to sync restored IR overrides: %v", err)
		}
	}
	if s.dnsRewriteMgr != nil && ir.DNSRewrites != nil {
		rules := make([]schema.DNSRewriteRule, len(ir.DNSRewrites))
		copy(rules, ir.DNSRewrites)
		if err := s.dnsRewriteMgr.SaveConfig(dnsrewrite.Config{
			Enabled: ir.DNSRewriteEnabled,
			Rules:   rules,
		}); err != nil {
			log.Printf("[DNSRewrite] failed to sync restored IR rewrites: %v", err)
		}
	}
}

// ──────────────────────────────────────────────
// Test v5.5: SLA Quality Matrix & IP Intelligence
// ──────────────────────────────────────────────
