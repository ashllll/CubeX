package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"github.com/zyeyefyass/CubeX/internal/backup"
	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/diagnostics"
	"github.com/zyeyefyass/CubeX/internal/dnsrewrite"
	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/host"
	"github.com/zyeyefyass/CubeX/internal/perf"
	"github.com/zyeyefyass/CubeX/internal/probe"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/telemetry"
	"github.com/zyeyefyass/CubeX/internal/themes"
	"github.com/zyeyefyass/CubeX/internal/webui"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	// 1. Subscription Routes
	mux.HandleFunc("/sub/karing", s.subCenter.HandleKaring)
	mux.HandleFunc("/sub/singbox", s.subCenter.HandleSingBox)
	mux.HandleFunc("/sub/clash", s.subCenter.HandleClash)
	mux.HandleFunc("/sub/mihomo", s.subCenter.HandleClash)
	mux.HandleFunc("/sub/shadowrocket", s.subCenter.HandleShadowrocket)
	mux.HandleFunc("/sub/rules/", s.subCenter.HandleRuleFile)
	// 2. REST API v1 & High-Availability Healthz
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if s.draining.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("draining\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	// /healthz/dataplane & /api/v1/health/dataplane 统一应用层防假死探针 (带 1.5s 主动切核宽限态与合成 DNS 哨兵)
	mux.HandleFunc("/healthz/dataplane", s.healthzDataplaneHandler())
	mux.HandleFunc("/api/v1/health/dataplane", s.healthzDataplaneHandler())
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok","healthy":true}`))
	})
	mux.HandleFunc("/api/v1/doctor/export-card", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		panelPort := 2026
		if _, pStr, err := net.SplitHostPort(r.Host); err == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
				panelPort = p
			}
		} else if envPort := strings.TrimSpace(os.Getenv("CUBEX_PORT")); envPort != "" {
			if p, pErr := strconv.Atoi(envPort); pErr == nil && p > 0 && p <= 65535 {
				panelPort = p
			}
		}
		activeCore := string(s.engMgr.GetActiveEngine())
		mbps, nodeName, hasSpeed := s.ensureBandwidthProber().LatestCachedSummary()
		doc := diagnostics.RunDoctorCardWithOptions(r.Context(), detectOutboundIP(), panelPort, "198.18.0.0/15", s.workDir, diagnostics.DoctorOptions{
			ActiveCoreAlive: s.engMgr.IsCoreReady(),
			ActiveCoreName:  activeCore,
			CachedMbps:      mbps,
			CachedNode:      nodeName,
			HasCachedSpeed:  hasSpeed,
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": map[string]any{
				"markdown": doc.GenerateDesensitizedCard(version, activeCore),
				"report":   doc.DesensitizedCopy(),
			},
		})
	})
	mux.HandleFunc("/api/v1/doctor/auto-fix", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var req diagnostics.DoctorAutoFixRequest
		if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, true); isMaxBytesErr(err) {
			sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
			return
		}
		panelPort := 2026
		if _, pStr, err := net.SplitHostPort(r.Host); err == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
				panelPort = p
			}
		}
		report := diagnostics.RunDoctorAutoFix(r.Context(), detectOutboundIP(), panelPort, s.workDir, req)
		s.logBuffer.Add("INFO", "DOCTOR_AUTOFIX", fmt.Sprintf("体检安全一键代修完成: 已修复 %d 项 (复检通过=%v)", report.FixedCount, report.TransparentForwardAfter.OK))
		if report.FixedCount > 0 {
			telemetry.GetGlobalFlightRecorder().Record(telemetry.CatDoctorFix, "INFO", fmt.Sprintf("体检一键代修完成，已自动修复 %d 项网络配置", report.FixedCount), 0)
		} else {
			telemetry.GetGlobalFlightRecorder().Record(telemetry.CatDoctorFix, "INFO", "体检一键巡检完成，当前底层配置均已就绪", 0)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": report,
		})
	})
	mux.HandleFunc("/api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("/api/v1/auth/login", s.handleAuthLogin)
	mux.HandleFunc("/api/v1/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("/api/v1/auth/password", s.handleAuthPassword)
	mux.HandleFunc("/api/status", s.handleSystemStatus)
	mux.HandleFunc("/api/v1/status", s.handleSystemStatus)
	mux.HandleFunc("/api/v1/system/status", s.handleSystemStatus)
	mux.HandleFunc("/api/v1/system/capabilities", s.handleSystemCapabilities)
	mux.HandleFunc("/api/v1/system/webhook", s.handleSystemWebhookDispatch)
	mux.HandleFunc("/api/v1/system/webhook/test", s.handleSystemWebhookTest)

	// v9.9.5 Theme Engine API routes
	mux.HandleFunc("/api/v1/themes", s.handleThemesList)
	mux.HandleFunc("/api/v1/themes/activate", s.handleThemeActivate)
	mux.HandleFunc("/api/v1/themes/import", s.handleThemeImport)
	mux.HandleFunc("/api/v1/themes/", s.handleThemesSub)
	mux.HandleFunc("/api/v1/safety/commit-confirm/status", s.handleCommitConfirmStatus)
	mux.HandleFunc("/api/v1/safety/commit-confirm", s.handleCommitConfirm)
	mux.HandleFunc("/api/v1/safety/commit-rollback", s.handleCommitRollback)
	mux.HandleFunc("/api/v1/system/reload-config", s.handleReloadConfig)
	mux.HandleFunc("/api/v1/host/hot-restart", s.handleHostHotRestart)
	mux.HandleFunc("/api/v1/system/reboot", s.handleSystemReboot)
	mux.HandleFunc("/api/v1/config/ir", s.handleConfigIR)
	mux.HandleFunc("/api/v1/config/ui_state", s.handleUIState)
	mux.HandleFunc("/api/v1/engine/switch", s.handleEngineSwitch)
	mux.HandleFunc("/api/v1/engine/mode", s.handleEngineMode)
	mux.HandleFunc("/api/v1/engine/pause", s.handleEnginePause)
	mux.HandleFunc("/api/v1/netstack/bypass", s.handleNetstackBypass)
	// QoS 智能流控与动态调度器 (维度一)
	// 双核规则增量热补丁与冷启动零等待 (维度二)
	// 物理双 WAN 动态感知与对等运营商分流 (维度三)
	// 全链路一秒体检自省与极简故障自愈 (维度四)
	mux.HandleFunc("/api/v1/diagnostics/run", s.handleDiagnosticsRun)
	mux.HandleFunc("/api/v1/diagnostics/heal", s.handleDiagnosticsHeal)
	// ── Test v7.0 四大核心架构维度路由 ──
	// 维度一：TCP BBRv3 与 Happy Eyeballs v2 极速并发
	// 维度二：全网拓扑动态绘制与多宿主邻居透视
	// 维度三：全家终端精细化带宽画像与单设备 VIP 抢占流控
	// 维度四：7x24h 智能哨兵巡检与异常自愈黑匣子
	// ── Test v7.1 四大核心架构演进路由 ──
	// 维度一：QUIC 0-RTT 极速连接迁移
	// 维度二：三大极客场景模式一键切换
	mux.HandleFunc("/api/v1/profile/family-scenes", s.handleFamilyScenes)
	// 维度三：全网 24h 流量时光机与历史回溯
	// 维度四：DNS 主动防劫持盲测雷达与未登记设备动态隔离沙盒
	// ── Test v7.2 三大进阶演进路由 ──
	// 维度一：双宽带多路径智能分流与毫秒容灾
	// 维度二：全链路微突发抖动探测雷达
	// 维度三：AI 全维网络健康周报
	// ── 智能自愈主动干预总线与驱动级 XDP/QoS 演进路由 ──
	// 维度一：AI 智能自愈主动干预总线
	// 维度二：Linux / PVE 网卡级 XDP / eBPF 零拷贝快转
	// 维度三：局域网边缘弱网智能识别与动态微流控
	// ── Test v7.4 三大深度协同与物理防护路由 ──
	// 维度一：软路由硬件 NAT 流表加速深度协同
	// 维度二：全链路智能 MTU / MSS 动态自协商与分片消除雷达
	// 维度三：局域网全拓扑 ARP 动态防欺骗与非法 DHCP 探针
	// ── DNS 负缓存免疫与常访域名预取引擎 ──
	// ── 宿主底座策略路由影子巡检与防篡改自愈器 ──
	// ── Test v7.5 核心进阶架构路由 ──
	// 维度一：高防风控自适应会话粘滞一致性哈希调度
	// 维度二：双引擎内存极简回收与连接池热清洗
	// ── Test v7.6 核心进阶架构路由 ──
	// 维度一：RFC 8305 Happy Eyeballs v2 双栈竞速与 IPv6 零侧漏阻断引擎
	// 维度二：Linux 原生 Splice 零拷贝与 Socket 直通数据流管道
	// 维度三：RouterOS / 爱快 20ms 双向心跳与热修补影子总线
	// ── Test v7.8 核心进阶架构路由 ──
	// 维度一：UDP 智能避障与并发极速竞速总线
	// 维度二：软路由硬件加速快路径与内核旁路协同
	// 维度三：全屋智能设备行为沙盒与异常上传拦截
	// 维度四：AI 伴生管家三秒全网根因拓扑雷达与一键自愈
	// ── Test v7.8 四大核心演进架构路由 ──
	// 维度一：流媒体 4K 秒开专项诊断与单流吞吐深度体检卡
	// 维度二：微流吞吐采样与多出口拥塞自适应智能切流
	// 维度三：基于 BPF/XDP 的极速网络数据流旁路短路直通
	// 维度四：全协议 DNS 泄漏深度阻断与客户端网格防污染
	// ── Test v7.9 四大核心演进架构路由 ──
	// 维度一：多通道多路径智能微流并发聚合
	// 维度二：微秒级流量特征感知与智能 QoS 抢占调度
	// 维度三：运营商级智能 ECS 保真与 Anycast 就近调度总线
	// 维度四：局域网全协议零信任微隔离与设备沙盒
	// ── Test v8.0 三大核心演进架构路由 ──
	// 核心一：RFC 9000 原生 QUIC / HTTP3 智能识别与零拷贝旁路透传
	// 当前档位 QUIC 智能降级开关（quic_block → quic_policy）
	mux.HandleFunc("/api/v1/network/quic-degradation", s.handleQUICDegradation)
	// 核心二：多宽带出口毫秒级智能避障与动态选路
	// 核心三：软路由宿主一键全量冷热灾备与秒级还原 (单文件原子快照)
	mux.HandleFunc("/api/v1/security/radar", s.handleSecurityRadar)
	mux.HandleFunc("/api/v1/security/remediate", s.handleSecurityRemediate)
	mux.HandleFunc("/api/v1/config/subscriptions/batch-add", s.handleSubBatchAdd)
	mux.HandleFunc("/api/v1/config/subscriptions/update", s.handleSubUpdate)
	mux.HandleFunc("/api/v1/config/subscriptions/snapshots", s.handleSubSnapshots)
	mux.HandleFunc("/api/v1/config/subscriptions/rollback", s.handleSubRollback)
	mux.HandleFunc("/api/v1/config/subscriptions/speedtest", s.handleSubSpeedTest)
	mux.HandleFunc("/api/v1/config/subscriptions/quality", s.handleSubQualityMatrix)
	mux.HandleFunc("/api/v1/health/full-audit", s.handleFullHealthAudit)
	mux.HandleFunc("/api/v1/config/proxies/speedtest", s.handleProxiesSpeedTest)
	mux.HandleFunc("/api/v1/config/subscriptions/delete", s.handleSubDelete)
	mux.HandleFunc("/api/v1/config/subscriptions/toggle", s.handleSubToggle)
	mux.HandleFunc("/api/v1/config/subscriptions/node/batch-add", s.handleNodeBatchAdd)

	mux.HandleFunc("/api/v1/config/subscriptions/node/update", s.handleNodeUpdate)
	mux.HandleFunc("/api/v1/config/subscriptions/node/test-exit", s.handleNodeExitQuickCheck)
	mux.HandleFunc("/api/v1/config/subscriptions/node/delete", s.handleNodeDelete)
	mux.HandleFunc("/api/v1/config/subscriptions/node/toggle", s.handleNodeToggle)
	mux.HandleFunc("/api/v1/engine/group/select", s.handleGroupSelect)
	mux.HandleFunc("/api/v1/engine/group/status", s.handleGroupStatus)
	mux.HandleFunc("/api/v1/traffic/monthly", s.handleTrafficMonthly)
	mux.HandleFunc("/api/v1/engine/proxy/delay", s.handleProxyDelay)
	mux.HandleFunc("/api/v1/config/routing/group/add", s.handleCustomGroupAdd)
	mux.HandleFunc("/api/v1/config/routing/minimal-toggle", s.handleMinimalGroupsToggle)
	mux.HandleFunc("/api/v1/groups/rule-toggle", s.handleGroupRuleToggle)

	mux.HandleFunc("/api/v1/config/routing/group/delete", s.handleCustomGroupDelete)
	mux.HandleFunc("/api/v1/config/subscriptions/edit", s.handleSubEdit)
	mux.HandleFunc("/api/v1/sub/portable/info", s.handlePortableSubInfo)
	mux.HandleFunc("/api/v1/sub/portable/rotate", s.handlePortableSubRotate)
	mux.HandleFunc("/api/v1/sub/portable/toggle", s.handlePortableSubToggle)
	mux.HandleFunc("/api/v1/ros/script", s.handleRosScript)
	mux.HandleFunc("/api/v1/ros/conntrack/clean", s.handleRosConntrackClean)
	// 5. Host Base Probing & Firewall Linkage
	mux.HandleFunc("/api/v1/host/info", s.handleHostInfo)
	mux.HandleFunc("/api/v1/host/preview", s.handleHostPreview)
	mux.HandleFunc("/api/v1/host/config", s.handleHostConfig)
	mux.HandleFunc("/api/v1/host/test", s.handleHostTest)
	mux.HandleFunc("/api/v1/host/firewall/apply", s.handleHostFirewallApply)
	mux.HandleFunc("/api/v1/host/bypass/remove", s.handleHostBypassRemove)
	// 6. RouterOS v7 REST API Inspection & 1-Click Linkage
	mux.HandleFunc("/api/v1/ros/inspect", s.handleROSInspect)
	mux.HandleFunc("/api/v1/ros/apply", s.handleROSApply)
	mux.HandleFunc("/api/v1/ros/config", s.handleROSConfig)
	// 7. 4-Tier Version Overview & Upgrades (CubeX, Cores, GeoData, Host)
	mux.HandleFunc("/api/v1/system/overview", s.handleSystemOverview)
	mux.HandleFunc("/api/v1/system/storage", s.handleSystemStorage)
	mux.HandleFunc("/api/v1/system/storage/clean", s.handleSystemStorageClean)

	mux.HandleFunc("/api/v1/upgrade/core", s.handleUpgradeCore)
	mux.HandleFunc("/api/v1/upgrade/geodata", s.handleUpgradeGeoData)
	mux.HandleFunc("/api/v1/upgrade/panel", s.handleUpgradePanel)
	mux.HandleFunc("/api/v1/host/upgrade/check", s.handleHostUpgradeCheck)
	mux.HandleFunc("/api/v1/host/upgrade/execute", s.handleHostUpgradeExecute)
	// 8. Adblock & Domain Filter Hub
	mux.HandleFunc("/api/v1/adblock/stats", s.handleAdblockStats)
	mux.HandleFunc("/api/v1/adblock/config", s.handleAdblockConfig)
	mux.HandleFunc("/api/v1/adblock/toggle", s.handleAdblockToggle)
	mux.HandleFunc("/api/v1/adblock/source/add", s.handleAdblockSourceAdd)
	mux.HandleFunc("/api/v1/adblock/source/update", s.handleAdblockSourceUpdate)
	mux.HandleFunc("/api/v1/adblock/source/delete", s.handleAdblockSourceDelete)
	mux.HandleFunc("/api/v1/adblock/source/toggle", s.handleAdblockSourceToggle)
	mux.HandleFunc("/api/v1/adblock/source/refresh", s.handleAdblockSourceRefresh)
	mux.HandleFunc("/api/v1/adblock/whitelist/add", s.handleAdblockWhitelistAdd)
	mux.HandleFunc("/api/v1/adblock/whitelist/delete", s.handleAdblockWhitelistDelete)
	// 8.1. DNS Rewrite (CNAME & Static A Record Mapping)
	mux.HandleFunc("/api/v1/dns/rewrite/config", s.handleDNSRewriteConfig)
	mux.HandleFunc("/api/v1/dns/rewrite/toggle", s.handleDNSRewriteToggle)
	mux.HandleFunc("/api/v1/dns/rewrite/rule/add", s.handleDNSRewriteRuleAdd)
	mux.HandleFunc("/api/v1/dns/rewrite/rule/update", s.handleDNSRewriteRuleUpdate)
	mux.HandleFunc("/api/v1/dns/rewrite/rule/delete", s.handleDNSRewriteRuleDelete)
	mux.HandleFunc("/api/v1/dns/rewrite/rule/toggle", s.handleDNSRewriteRuleToggle)
	mux.HandleFunc("/api/v1/dns/rewrite/reset", s.handleDNSRewriteReset)
	mux.HandleFunc("/api/v1/dns/fake-ip-filter", s.handleFakeIPFilter)
	// 9. Time Machine Backup & Restore
	mux.HandleFunc("/api/v1/backup/export", s.handleBackupExport)
	mux.HandleFunc("/api/v1/backup/import", s.handleBackupImport)
	// 10. AI Copilot
	mux.HandleFunc("/api/v1/ai/config", s.handleAIConfig)
	// 10.2 Realtime Telemetry & Traffic Speed (Overview Module)
	mux.HandleFunc("/api/v1/telemetry/traffic", s.handleTelemetryTraffic)
	// 10.3 Native Model Context Protocol (MCP Server JSON-RPC 2.0 / SSE)
	mux.Handle("/api/v1/mcp", s.mcpServer)
	// 11. LAN Devices & Per-Device Policy Matrix (listing & toggle unified on /api/v1/host/router/clients*)
	mux.HandleFunc("/api/v1/devices/alias", s.handleDeviceAlias)
	mux.HandleFunc("/api/v1/devices/verify", s.handleDeviceVerify)
	// 11.1 Router Panorama & Hardware Telemetry (方向一：主路由全景透视驾驶舱)
	mux.HandleFunc("/api/v1/host/router/hardware", s.handleRouterHardware)
	mux.HandleFunc("/api/v1/host/router/clients", s.handleRouterClients)
	mux.HandleFunc("/api/v1/host/router/clients/toggle", s.handleDeviceToggle)
	mux.HandleFunc("/api/v1/host/router/clients/batch", s.handleDeviceBatch)
	// 12. Host Unified Auto-Setup & Compatible Aliases
	mux.HandleFunc("/api/v1/host/auto-setup", s.handleHostAutoSetup)
	mux.HandleFunc("/api/v1/host/ikuai/docker-params", s.handleIkuaiDockerParams)
	mux.HandleFunc("/api/v1/host/ikuai/sync", s.handleIkuaiSync)
	mux.HandleFunc("/api/v1/host/openwrt/inspect", s.handleOpenWrtInspect)
	mux.HandleFunc("/api/v1/host/openwrt/apply", s.handleOpenWrtApply)
	mux.HandleFunc("/api/v1/host/triad/matrix", s.handleHostTriadMatrix)
	mux.HandleFunc("/api/v1/host/triad/heal", s.handleHostTriadHeal)
	// 12.1 HA Drain & Upstream 4D Matrix & EWMA Closed-Loop Routing
	mux.HandleFunc("/api/v1/ha/drain", s.handleHADrain)
	mux.HandleFunc("/api/v1/probe/ewma/matrix", s.handleEWMAMatrix)
	mux.HandleFunc("/api/v1/probe/switch-history", s.handleSwitchHistory)
	mux.HandleFunc("/api/v1/probe/group-bandwidth", s.handleGroupBandwidthProbe)
	mux.HandleFunc("/api/v1/upstream/matrix", s.handleUpstreamMatrix)
	mux.HandleFunc("/api/v1/upstream/upgrade", s.handleUpstreamUpgrade)
	// 12.2 Telemetry SSE Stream & FlightRecorder Blackbox (v9.0 LTS + v10.1.1 24h Health Timeline)
	mux.Handle("/api/v1/telemetry/stream", telemetry.GetGlobalSSEBroadcaster())
	mux.HandleFunc("/api/v1/telemetry/timeline", func(w http.ResponseWriter, r *http.Request) {
		hours := 24
		if v := strings.TrimSpace(r.URL.Query().Get("hours")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 24 {
				hours = n
			}
		}
		limit := 100
		if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1024 {
				limit = n
			}
		}
		category := strings.TrimSpace(r.URL.Query().Get("category"))
		snap := telemetry.GetGlobalFlightRecorder().Timeline24H(hours, category, limit)
		sendJSON(w, map[string]any{
			"code": 0,
			"data": snap,
		})
	})
	mux.HandleFunc("/api/v1/diag/bundle", telemetry.ServeDiagnosticBundle(
		telemetry.GetGlobalFlightRecorder(),
		func() string {
			if s.engMgr != nil {
				return string(s.engMgr.GetActiveEngine())
			}
			return "mihomo"
		},
		func() []byte {
			if s.engMgr != nil {
				if ir := s.engMgr.GetIR(); ir != nil {
					scrubbed := scrubIRForDiagnostics(ir)
					b, _ := json.Marshal(scrubbed)
					return b
				}
			}
			return nil
		},
	))
	mux.HandleFunc("/api/v1/ros/routing/clean-and-reapply", s.handleROSCleanAndReapply)
	mux.HandleFunc("/api/v1/ros/clean-and-reapply", s.handleROSCleanAndReapply)
	mux.HandleFunc("/api/v1/ros/ipv6/setup", s.handleROSIpv6Setup)
	mux.HandleFunc("/api/v1/system/latency", s.handleSystemLatency)
	mux.HandleFunc("/api/v1/rules/trace", s.handleRulesTrace)
	mux.HandleFunc("/api/v1/rules/session/start", s.handleSessionTraceStart)
	mux.HandleFunc("/api/v1/rules/session/status", s.handleSessionTraceStatus)
	mux.HandleFunc("/api/v1/rules/session/stop", s.handleSessionTraceStop)

	// 12.3 v9.4.0 User Overrides & Top-N Client Inspector
	mux.HandleFunc("/api/v1/rules/overrides", s.handleRuleOverrides)
	// 13. Ring Log Terminal & Desensitized Diagnostic Package Export
	mux.HandleFunc("/api/v1/system/logs", s.handleSystemLogs)
	mux.HandleFunc("/api/v1/system/diagnose/export", s.handleSystemDiagnoseExport)
	mux.HandleFunc("/api/v1/health/radar", s.handleHealthRadar)
	// 14. Intelligence & AutoPilot: Triangle Engine, Target Routing, Boolean Grouping, Connections Tree, IP Perspective & AutoPilot
	s.registerV97Routes(mux)
	s.registerV98Routes(mux)
	s.registerV994Routes(mux)
	s.registerDeployerRoutes(mux)
	// 3. Static Web UI (Precompressed Gzip Direct Streaming & Zero-CPU / Zero-Copy)
	efs := getEmbeddedFS()
	hasDeployPage := hasEmbeddedFile(efs, "deploy.html")
	precompressedServer := webui.NewPrecompressedFileServer(efs)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/sub/") {
			http.NotFound(w, r)
			return
		}
		// 严防离线假在线：对根页面、/deploy 与 html 禁用强缓存
		if r.URL.Path == "/" || r.URL.Path == "/deploy" || r.URL.Path == "/deploy/" || strings.HasSuffix(r.URL.Path, ".html") {
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Expires", "0")
		}
		if hasDeployPage && (r.URL.Path == "/deploy" || r.URL.Path == "/deploy/") {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/deploy.html"
			precompressedServer.ServeHTTP(w, r2)
			return
		}
		precompressedServer.ServeHTTP(w, r)
	})
}

func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				buf := make([]byte, 2048)
				n := runtime.Stack(buf, false)
				log.Printf("❌ [HTTP] Panic in handler %s %s: %v\nStack:\n%s\n", r.Method, r.URL.Path, rec, string(buf[:n]))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": "Internal server error",
				})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	writer *gzip.Writer
}

func (w *gzipResponseWriter) WriteHeader(status int) {
	w.Header().Del("Content-Length")
	w.ResponseWriter.WriteHeader(status)
}

func (w *gzipResponseWriter) Flush() {
	if w.writer != nil {
		_ = w.writer.Flush()
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Static assets are handled by PrecompressedFileServer directly with 0 CPU overhead
		if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/sub/") {
			next.ServeHTTP(w, r)
			return
		}
		// CRITICAL GUARD: Exempt pre-compressed gzip archives and theme assets (video & image streams) from gzip middleware
		// This prevents double-compression on .tar.gz/.json.gz downloads and preserves HTTP 206 Partial Content for media.
		if strings.HasPrefix(r.URL.Path, "/api/v1/system/backup/") || r.URL.Path == "/api/v1/diag/bundle" ||
			strings.HasPrefix(r.URL.Path, "/sub/rules/") ||
			(strings.Contains(r.URL.Path, "/themes/") && strings.Contains(r.URL.Path, "/assets/")) {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodOptions || r.Method == http.MethodHead ||
			!strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			r.Header.Get("Upgrade") != "" ||
			strings.Contains(r.Header.Get("Accept"), "text/event-stream") ||
			strings.HasSuffix(r.URL.Path, "/stream") {
			next.ServeHTTP(w, r)
			return
		}
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Vary", "Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		defer gz.Close()
		gzw := &gzipResponseWriter{ResponseWriter: w, writer: gz}
		next.ServeHTTP(gzw, r)
	})
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if isTrustedOrigin(origin, r.Host) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, X-Deployer-Token, Last-Event-ID")
			} else if isSameOriginRequest(origin, r) {
				w.Header().Set("Vary", "Origin")
			} else if r.Method == http.MethodOptions || strings.HasPrefix(r.URL.Path, "/api/") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":    false,
					"error": "cross-origin request blocked (if accessing console via plain-HTTP custom FQDN or MagicDNS, configure CUBEX_ALLOWED_ORIGINS)",
				})
				return
			}
		} else {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, X-Deployer-Token, Last-Event-ID")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// getCgroupMemoryMB reads host cgroup memory usage for the container (standard in Docker, Podman, PVE LXC, fnOS).

type cachedCoreBinaryVer struct {
	modTimeUnixNano int64
	size            int64
	version         string
}

func (s *Server) invalidateCoreVersionCache() {
	s.coreVerMu.Lock()
	s.coreVerCache = nil
	s.coreVerMu.Unlock()
}

func parseSingboxBinaryVer(raw string) string {
	fields := strings.Fields(raw)
	for i, field := range fields {
		if (field == "version" || field == "v") && i+1 < len(fields) {
			ver := strings.TrimSpace(fields[i+1])
			if ver != "" && strings.Contains(ver, ".") {
				if !strings.HasPrefix(ver, "v") {
					ver = "v" + ver
				}
				return ver
			}
		}
		if (strings.HasPrefix(field, "v") || strings.HasPrefix(field, "1.")) && strings.Contains(field, ".") {
			if !strings.HasPrefix(field, "v") {
				return "v" + field
			}
			return field
		}
	}
	return ""
}

func parseMihomoBinaryVer(raw string) string {
	for _, field := range strings.Fields(raw) {
		if strings.HasPrefix(field, "v") && strings.Contains(field, ".") {
			return field
		}
		if strings.HasPrefix(field, "1.") && strings.Contains(field, ".") {
			return "v" + field
		}
	}
	return ""
}

func (s *Server) probeCachedCoreBinaryVersion(binName string, args []string, parseFn func(string) string) string {
	binPath, err := engine.ResolveCoreBinaryPath(s.workDir, binName)
	if err != nil || binPath == "" {
		return ""
	}
	st, err := os.Stat(binPath)
	if err != nil || st == nil || st.IsDir() {
		return ""
	}
	modNano := st.ModTime().UnixNano()
	fSize := st.Size()
	s.coreVerMu.Lock()
	if s.coreVerCache != nil {
		if entry, ok := s.coreVerCache[binPath]; ok && entry.modTimeUnixNano == modNano && entry.size == fSize && entry.version != "" {
			s.coreVerMu.Unlock()
			return entry.version
		}
	}
	s.coreVerMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, cmdErr := exec.CommandContext(ctx, binPath, args...).CombinedOutput()
	if cmdErr != nil {
		return ""
	}
	ver := parseFn(string(out))
	if ver == "" {
		return ""
	}
	s.coreVerMu.Lock()
	if s.coreVerCache == nil {
		s.coreVerCache = make(map[string]cachedCoreBinaryVer, 2)
	}
	s.coreVerCache[binPath] = cachedCoreBinaryVer{
		modTimeUnixNano: modNano,
		size:            fSize,
		version:         ver,
	}
	s.coreVerMu.Unlock()
	return ver
}

func (s *Server) resolveLiveCoreVersions() (string, string) {
	defSB, defMH := config.MetaCoreVersions(filepath.Join(s.workDir, "meta.json"))
	sbVer := s.probeCachedCoreBinaryVersion("sing-box", []string{"version"}, parseSingboxBinaryVer)
	mhVer := s.probeCachedCoreBinaryVersion("mihomo", []string{"-v"}, parseMihomoBinaryVer)
	// 若本地 bin/ 未命中且 rosMgr 处于无远程阻塞态（未配置远程 RouterOS 凭据），进一步从 rosMgr.GetOverview() 获取实时探测版本
	if (sbVer == "" || mhVer == "") && s.rosMgr != nil && !s.rosMgr.IsConfigured() {
		ov := s.rosMgr.GetOverview()
		if sbVer == "" {
			if v, _ := ov["singbox_curr_version"].(string); strings.TrimSpace(v) != "" {
				sbVer = strings.TrimSpace(v)
			}
		}
		if mhVer == "" {
			if v, _ := ov["mihomo_curr_version"].(string); strings.TrimSpace(v) != "" {
				mhVer = strings.TrimSpace(v)
			}
		}
	}
	if sbVer == "" {
		sbVer = defSB
	}
	if mhVer == "" {
		mhVer = defMH
	}
	return sbVer, mhVer
}

func (s *Server) buildCapabilitiesPayload(ir *schema.ConfigIR) map[string]any {
	sbVer, mhVer := s.resolveLiveCoreVersions()
	platformID := runtime.GOOS
	containerType := ""
	if s.hostMgr != nil {
		platformID, containerType = s.hostMgr.DetectLocalSummary()
	}
	_ = host.HostInfo{}
	faultStatus := s.engMgr.GetEngineFaultStatus()
	rosConfigured := s.rosMgr != nil && s.rosMgr.IsConfigured()
	hostConfigured := s.hostMgr != nil && s.hostMgr.IsIKuaiOrOpenWrtConfigured()
	ipv6Enabled := false
	if ir != nil {
		ipv6Enabled = ir.Network.IPv6
	}
	sbPath, sbErr := engine.ResolveCoreBinaryPath(s.workDir, "sing-box")
	mhPath, mhErr := engine.ResolveCoreBinaryPath(s.workDir, "mihomo")
	sbErrMsg, mhErrMsg := "", ""
	if sbErr != nil {
		sbErrMsg = sbErr.Error()
	}
	if mhErr != nil {
		mhErrMsg = mhErr.Error()
	}
	return map[string]any{
		"version": version,
		"core_versions": map[string]string{
			"sing_box": sbVer,
			"mihomo":   mhVer,
		},
		"core_binaries": map[string]any{
			"sing_box": map[string]any{
				"ready": sbErr == nil,
				"path":  sbPath,
				"error": sbErrMsg,
			},
			"mihomo": map[string]any{
				"ready": mhErr == nil,
				"path":  mhPath,
				"error": mhErrMsg,
			},
		},
		"platform_id":    platformID,
		"container_type": containerType,
		"capabilities": map[string]bool{
			"tun_ready":            faultStatus.TunReady,
			"ipv6":                 ipv6Enabled,
			"ros_configured":       rosConfigured,
			"host_configured":      hostConfigured,
			"store_mode":           s.isStoreSafeMode(),
			"in_docker":            isSupervisedContainerEnv(),
			"core_binaries_ready":  sbErr == nil && mhErr == nil,
			"singbox_binary_ready": sbErr == nil,
			"mihomo_binary_ready":  mhErr == nil,
		},
	}
}

func (s *Server) handleSystemCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ir := s.engMgr.GetIR()
	payload := s.buildCapabilitiesPayload(ir)
	payload["ok"] = true
	payload["status"] = "ok"
	sendJSON(w, payload)
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	ir := s.engMgr.GetIR()
	lastRes := s.engMgr.GetLastResult()

	memSnap := s.getLiveMemorySnapshot()
	appRSS := memSnap.appVmRSS
	coreRSS := memSnap.coreVmRSS
	totalOverhead := appRSS + coreRSS
	faultStatus := s.engMgr.GetEngineFaultStatus()
	lifecycle := s.engMgr.GetLifecycleSnapshot()
	coreReady := s.engMgr.IsCoreReady()
	initialized := len(ir.Proxies) > 0 || len(ir.Subscriptions) > 0
	caps := s.buildCapabilitiesPayload(ir)
	storeLayout := config.ResolveStorageLayout(s.workDir)
	statusCode := "healthy"
	statusLabel := "运行正常"
	degraded := false
	if faultStatus.CircuitBroken {
		statusCode = "circuit_broken"
		statusLabel = "双核熔断保护中"
		degraded = true
	} else if ir.Meta.ProxyPaused {
		statusCode = "paused"
		statusLabel = "分流已暂停 · 全网直连"
	} else if !initialized {
		statusCode = "uninitialized"
		statusLabel = "待导入订阅或运行部署向导"
	} else if !coreReady {
		statusCode = "core_offline"
		statusLabel = "代理核心未就绪"
		degraded = true
	}
	resp := map[string]any{
		"version":         version,
		"core_versions":   caps["core_versions"],
		"core_binaries":   caps["core_binaries"],
		"platform_id":     caps["platform_id"],
		"container_type":  caps["container_type"],
		"capabilities":    caps["capabilities"],
		"storage_mode":    storeLayout.Mode,
		"core_ready":      coreReady,
		"lifecycle_state": lifecycle.State,
		"state_truth": map[string]any{
			"online":           true,
			"core_ready":       coreReady,
			"lifecycle_state":  lifecycle.State,
			"lifecycle_detail": lifecycle.Detail,
			"lifecycle_seq":    lifecycle.TransitionSeq,
			"circuit_broken":   faultStatus.CircuitBroken,
			"initialized":      initialized,
			"paused":           ir.Meta.ProxyPaused,
			"degraded":         degraded,
			"status_code":      statusCode,
			"status_label":     statusLabel,
		},

		"host_ip": s.detectHostIP(),

		"uptime_seconds": int64(time.Since(startTime).Seconds()),

		"active_engine": s.engMgr.GetActiveEngine(),

		"edition": ir.Meta.Edition,

		"proxy_mode": ir.Meta.ProxyMode,

		"global_target": ir.Meta.GlobalTarget,

		"proxy_paused": ir.Meta.ProxyPaused,

		"pre_pause_mode": ir.Meta.PrePauseMode,

		"direct_until_unix": ir.Meta.DirectUntilUnix,

		"server_unix": time.Now().Unix(),

		"active_profile": ir.Meta.ActiveProfile,

		"memory_mb": appRSS + coreRSS,

		"app_memory_mb": appRSS,

		"app_vmrss_mb": memSnap.appVmRSS,

		"core_vmrss_mb": memSnap.coreVmRSS,

		"core_pid": memSnap.corePID,

		"mem_source": memSnap.memSource,

		"memory_alloc_mb": float64(m.Alloc) / 1024 / 1024,

		"memory_sys_mb": float64(m.Sys) / 1024 / 1024,

		"core_memory_mb": coreRSS,

		"total_overhead_mb": totalOverhead,

		"memory_bytes": int64(totalOverhead * 1024 * 1024),

		"goroutines": runtime.NumGoroutine(),

		"os": runtime.GOOS,

		"arch": runtime.GOARCH,

		"last_switch_res": lastRes,

		"engine_circuit_broken": faultStatus.CircuitBroken,

		"engine_fault_reason": faultStatus.CircuitBrokenReason,

		"last_core_error": faultStatus.LastCoreError,

		"tun_ready": faultStatus.TunReady,

		"tun_detail": faultStatus.TunDetail,

		"tun_interface": ir.Network.TunInterface,

		"tproxy_port": ir.Network.TProxyPort,

		"dns_port": ir.Network.DNSPort,

		"clash_api_port": ir.Network.ClashAPIPort,

		"total_proxies": len(ir.Proxies),

		"total_subscriptions": len(ir.Subscriptions),

		"initialized": len(ir.Proxies) > 0 || len(ir.Subscriptions) > 0,
		"store_mode":  s.isStoreSafeMode(),
		"in_docker":   isSupervisedContainerEnv(),

		"total_groups":                len(ir.Groups),
		"subscription_quota_warnings": schema.OverQuotaSubscriptions(ir.Subscriptions),
	}
	sendJSON(w, resp)
}

func (s *Server) isStoreSafeMode() bool {
	storeEnv := strings.TrimSpace(os.Getenv("CUBEX_STORE_MODE"))
	if storeEnv == "false" || storeEnv == "0" {
		return false
	}
	ir := s.engMgr.GetIR()
	if ir != nil {
		if len(ir.Subscriptions) > 0 || len(ir.Proxies) > 0 {
			return false
		}
	}
	return storeEnv == "true" || storeEnv == "1"
}

// ═══════════════════════════════════════════════════════════════════
// v9.9.5 Theme Engine API Handlers
// ═══════════════════════════════════════════════════════════════════

func (s *Server) handleThemesList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.themeMgr == nil {
		sendJSON(w, map[string]any{"ok": false, "error": "theme manager not initialized"})
		return
	}
	resp := s.themeMgr.ListThemes()
	sendJSON(w, resp)
}

func (s *Server) handleThemeActivate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.themeMgr == nil {
		http.Error(w, "theme manager not initialized", http.StatusInternalServerError)
		return
	}
	var req struct {
		ID           string `json:"id"`
		PlaybackMode string `json:"playback_mode"`
	}
	if err := decodeJSONBody(w, r, 4<<20, &req, false); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	if err := s.themeMgr.ActivateTheme(req.ID, req.PlaybackMode); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sendJSON(w, map[string]any{
		"ok":            true,
		"active_theme":  req.ID,
		"playback_mode": req.PlaybackMode,
	})
}

func (s *Server) handleThemeImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.themeMgr == nil {
		http.Error(w, "theme manager not initialized", http.StatusInternalServerError)
		return
	}
	// Hard limit request body to 35 MB (short-circuit oversized Content-Length before streaming/ImportTheme precheck)
	if r.ContentLength > themes.MaxPackageSizeBytes {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, themes.MaxPackageSizeBytes)
	var stream io.Reader
	var size int64 = r.ContentLength
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(35 * 1024 * 1024); err != nil {
			if isMaxBytesErr(err) {
				sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
				return
			}
			http.Error(w, "failed to parse multipart form: "+err.Error(), http.StatusBadRequest)
			return
		}
		file, header, err := r.FormFile("theme")
		if err != nil {
			file, header, err = r.FormFile("file")
		}
		if err != nil {
			http.Error(w, "missing theme file in form", http.StatusBadRequest)
			return
		}
		defer file.Close()
		stream = file
		size = header.Size
	} else {
		stream = r.Body
	}
	if size > themes.MaxPackageSizeBytes {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	meta, err := s.themeMgr.ImportTheme(stream, size)
	if err != nil {
		if isMaxBytesErr(err) {
			sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sendJSON(w, map[string]any{
		"ok":    true,
		"theme": meta,
	})
}

func (s *Server) handleThemesSub(w http.ResponseWriter, r *http.Request) {
	if s.themeMgr == nil {
		http.Error(w, "theme manager not initialized", http.StatusInternalServerError)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/themes/")
	path = strings.TrimPrefix(path, "/api/themes/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if r.Method == http.MethodDelete && len(parts) == 1 {
		id := strings.TrimSpace(parts[0])
		if id == "" {
			http.Error(w, "invalid theme id", http.StatusBadRequest)
			return
		}
		if err := s.themeMgr.DeleteTheme(id); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sendJSON(w, map[string]any{"ok": true, "deleted": id})
		return
	}
	if r.Method == http.MethodGet && len(parts) >= 3 && parts[1] == "assets" {
		themeID := parts[0]
		fileName := parts[2]
		filePath, err := s.themeMgr.GetThemeAsset(themeID, fileName)
		if err != nil {
			http.Error(w, "asset not found: "+err.Error(), http.StatusNotFound)
			return
		}
		f, err := os.Open(filePath)
		if err != nil {
			http.Error(w, "failed to open asset", http.StatusInternalServerError)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			http.Error(w, "failed to stat asset", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Accept-Ranges", "bytes")
		http.ServeContent(w, r, fileName, info.ModTime(), f)
		return
	}
	http.Error(w, "Not found", http.StatusNotFound)
}

func (s *Server) handleUIState(w http.ResponseWriter, r *http.Request) {
	stateFile := filepath.Join(s.dataDir(), "ui_state.json")
	if r.Method == http.MethodGet {
		if b, err := os.ReadFile(stateFile); err == nil && len(b) > 0 {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(b)
			return
		}
		sendJSON(w, map[string]any{"ok": true, "state": map[string]any{}})
		return
	}
	if r.Method == http.MethodPost {
		var payload map[string]any
		if err := decodeJSONBody(w, r, 4<<20, &payload, false); err != nil {
			writeDecodeJSONError(w, err)
			return
		}
		_ = os.MkdirAll(filepath.Dir(stateFile), 0755)
		b, mErr := json.MarshalIndent(payload, "", "  ")
		if mErr != nil {
			http.Error(w, mErr.Error(), http.StatusInternalServerError)
			return
		}
		if wErr := WriteFileAtomic(stateFile, b, 0644); wErr != nil {
			http.Error(w, wErr.Error(), http.StatusInternalServerError)
			return
		}
		sendJSON(w, map[string]any{"ok": true})
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleConfigIR(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		ver := s.engMgr.IRVersion()
		s.configIRCacheMu.Lock()
		if s.configIRCacheData != nil && s.configIRCacheVer == ver {
			data := s.configIRCacheData
			s.configIRCacheMu.Unlock()
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(data)
			return
		}
		s.configIRCacheMu.Unlock()
		ir := s.engMgr.GetIR()
		data, err := json.Marshal(ir)
		if err != nil {
			sendJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		data = append(data, '\n')
		// Only cache if the IR did not change while this snapshot was being built.
		if s.engMgr.IRVersion() == ver {
			s.configIRCacheMu.Lock()
			s.configIRCacheVer = ver
			s.configIRCacheData = data
			s.configIRCacheMu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(data)
		return
	}
	if r.Method == http.MethodPatch {
		var patchReq struct {
			TunStack string `json:"tun_stack"`
			Network  *struct {
				TunStack string `json:"tun_stack"`
			} `json:"network"`
		}
		if err := decodeJSONBody(w, r, 1<<20, &patchReq, false); err != nil {
			writeDecodeJSONError(w, err)
			return
		}
		rawStack := patchReq.TunStack
		if patchReq.Network != nil && strings.TrimSpace(patchReq.Network.TunStack) != "" {
			rawStack = patchReq.Network.TunStack
		}
		if err := s.acquireConfigWriteLock(); err != nil {
			sendJSONError(w, http.StatusConflict, err.Error())
			return
		}
		curIR := s.engMgr.GetIR()
		if curIR == nil {
			s.subSyncMu.Unlock()
			sendJSONError(w, http.StatusInternalServerError, "系统配置尚未初始化")
			return
		}
		curIR.Network.TunStack = rawStack
		curIR.UpdatedAt = time.Now()
		err := s.applyConfigIR(curIR)
		s.subSyncMu.Unlock()
		if err != nil {
			if msg, ok := configValidationMessage(err); ok {
				sendJSONError(w, http.StatusBadRequest, msg)
				return
			}
			sendJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		sendJSON(w, map[string]any{
			"ok":         true,
			"status":     "saved",
			"tun_stack":  curIR.Network.TunStack,
			"updated_at": curIR.UpdatedAt,
		})
		return
	}
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			if isMaxBytesErr(err) {
				sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
				return
			}
			sendJSONError(w, http.StatusBadRequest, "读取配置请求体失败: "+err.Error())
			return
		}
		var newIR schema.ConfigIR
		if err := json.Unmarshal(rawBody, &newIR); err != nil {
			sendJSONError(w, http.StatusBadRequest, "配置 JSON 解析失败: "+err.Error())
			return
		}
		// Validate payload BEFORE mutating userOverrideMgr or dns_rewrite.json (zero partial state on 400).
		if err := ValidateConfigIR(&newIR); err != nil {
			if msg, ok := configValidationMessage(err); ok {
				sendJSONError(w, http.StatusBadRequest, msg)
				return
			}
			sendJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		// Inspect raw JSON keys to detect omitted vs explicit fields on legacy PUT clients.
		var rawTop map[string]json.RawMessage
		_ = json.Unmarshal(rawBody, &rawTop)
		hasExplicitAllowLAN := false
		if rawNet, ok := rawTop["network"]; ok {
			var netMap map[string]json.RawMessage
			if json.Unmarshal(rawNet, &netMap) == nil {
				_, hasExplicitAllowLAN = netMap["allow_lan"]
			}
		}
		newIR.UpdatedAt = time.Now()
		if err := s.acquireConfigWriteLock(); err != nil {
			sendJSONError(w, http.StatusConflict, err.Error())
			return
		}
		if !hasExplicitAllowLAN {
			if curIR := s.engMgr.GetIR(); curIR != nil {
				newIR.Network.AllowLAN = curIR.Network.AllowLAN
			} else {
				newIR.Network.AllowLAN = true
			}
		}
		var prevUOSpec *compiler.UserOverrideSpec
		var prevRWCfg *dnsrewrite.Config
		if s.userOverrideMgr != nil {
			curSpec := s.userOverrideMgr.GetSpec()
			if newIR.UserOverrides != nil {
				specCopy := curSpec
				prevUOSpec = &specCopy
				merged := compiler.UserOverrideSpec{
					ForceDirectDomains: newIR.UserOverrides.ForceDirectDomains,
					ForceProxyDomains:  newIR.UserOverrides.ForceProxyDomains,
					ForceRejectDomains: newIR.UserOverrides.ForceRejectDomains,
					ForceGroupRules:    newIR.UserOverrides.ForceGroupRules,
				}
				// Preserve existing force_group_rules if legacy client omitted the field.
				hasForceGroupRules := false
				if rawUO, ok := rawTop["user_overrides"]; ok {
					var uoMap map[string]json.RawMessage
					if json.Unmarshal(rawUO, &uoMap) == nil {
						_, hasForceGroupRules = uoMap["force_group_rules"]
					}
				}
				if !hasForceGroupRules {
					merged.ForceGroupRules = curSpec.ForceGroupRules
				}
				if uErr := s.userOverrideMgr.UpdateSpec(merged); uErr != nil {
					s.subSyncMu.Unlock()
					log.Printf("[ConfigIR] failed to update user overrides: %v", uErr)
					sendJSONError(w, http.StatusInternalServerError, "保存自定义分流覆盖失败: "+uErr.Error())
					return
				}
			}
		}
		if s.dnsRewriteMgr != nil {
			_, hasRewrites := rawTop["dns_rewrites"]
			_, hasRewriteEnabled := rawTop["dns_rewrite_enabled"]
			if hasRewrites || hasRewriteEnabled {
				rwCfg := s.dnsRewriteMgr.GetConfig()
				rwCopy := rwCfg
				prevRWCfg = &rwCopy
				if hasRewriteEnabled {
					rwCfg.Enabled = newIR.DNSRewriteEnabled
				}
				if hasRewrites {
					rwCfg.Rules = newIR.DNSRewrites
					if rwCfg.Rules == nil {
						rwCfg.Rules = []schema.DNSRewriteRule{}
					}
				}
				if rwErr := s.dnsRewriteMgr.SaveConfig(rwCfg); rwErr != nil {
					if prevUOSpec != nil && s.userOverrideMgr != nil {
						_ = s.userOverrideMgr.UpdateSpec(*prevUOSpec)
					}
					s.subSyncMu.Unlock()
					log.Printf("[ConfigIR] failed to sync dns_rewrite.json: %v", rwErr)
					sendJSONError(w, http.StatusInternalServerError, "保存 DNS 重写规则失败: "+rwErr.Error())
					return
				}
				newIR.DNSRewriteEnabled = rwCfg.Enabled
				newIR.DNSRewrites = rwCfg.Rules
			}
		}
		err = s.applyConfigIR(&newIR)
		if err != nil {
			if prevUOSpec != nil && s.userOverrideMgr != nil {
				_ = s.userOverrideMgr.UpdateSpec(*prevUOSpec)
			}
			if prevRWCfg != nil && s.dnsRewriteMgr != nil {
				_ = s.dnsRewriteMgr.SaveConfig(*prevRWCfg)
			}
		}
		s.subSyncMu.Unlock()
		if err != nil {
			if msg, ok := configValidationMessage(err); ok {
				sendJSONError(w, http.StatusBadRequest, msg)
				return
			}
			sendJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		sendJSON(w, map[string]any{"ok": true, "status": "saved", "updated_at": newIR.UpdatedAt})
		return
	}
	sendJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
}

// handleQUICDegradation 读写当前档位的 QUIC 智能降级开关。
// GET 返回开关与生效中的 quic_policy；POST 落盘后立即热重载内核（无运行中内核时返回 saved）。
func (s *Server) handleQUICDegradation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ir := s.engMgr.GetIR()
	if ir == nil {
		http.Error(w, "IR not initialized", http.StatusInternalServerError)
		return
	}
	enabled := false
	profile := ""
	for _, p := range ir.Profiles {
		if p.ID == ir.Meta.ActiveProfile {
			profile, enabled = p.ID, p.QuicBlock
			break
		}
	}
	payload := func(status string) map[string]any {
		return map[string]any{
			"status":      status,
			"enabled":     enabled,
			"quic_policy": ir.Network.QUICPolicy,
			"profile":     profile,
		}
	}
	if r.Method == http.MethodGet {
		if profile == "" {
			http.Error(w, "未找到当前档位: "+ir.Meta.ActiveProfile, http.StatusBadRequest)
			return
		}
		sendJSON(w, payload("ok"))
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSONBody(w, r, 1<<20, &req, false); err != nil || req.Enabled == nil {
		if isMaxBytesErr(err) {
			sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
			return
		}
		http.Error(w, "请求体格式有误，需提供 enabled 布尔值", http.StatusBadRequest)
		return
	}
	if profile == "" {
		http.Error(w, "未找到当前档位: "+ir.Meta.ActiveProfile, http.StatusBadRequest)
		return
	}
	enabled = *req.Enabled
	applyMode := ConfigApplyReload
	if s.engMgr.GetActiveEngine() == "" {
		applyMode = ConfigApplyPersistOnly
	}
	updatedIR, _, err := s.mutateIR(applyMode, 0, func(cur *schema.ConfigIR) error {
		found := false
		for i := range cur.Profiles {
			if cur.Profiles[i].ID == cur.Meta.ActiveProfile {
				cur.Profiles[i].QuicBlock = *req.Enabled
				profile = cur.Profiles[i].ID
				found = true
				break
			}
		}
		if !found {
			return &ConfigValidationError{Message: "未找到当前档位: " + cur.Meta.ActiveProfile}
		}
		return nil
	})
	if updatedIR != nil {
		ir = updatedIR
	}
	if err != nil {
		if msg, ok := configValidationMessage(err); ok {
			http.Error(w, msg, http.StatusBadRequest)
			return
		}
		if reloadErr := configApplyReloadCause(err); reloadErr != nil {
			resp := payload("saved_with_warning")
			resp["warning"] = reloadErr.Error()
			sendJSON(w, resp)
			return
		}
		http.Error(w, "保存配置失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if applyMode == ConfigApplyPersistOnly {
		sendJSON(w, payload("saved"))
		return
	}
	sendJSON(w, payload("applied"))
}

// 维度三：全网 24h 流量时光机与历史回溯

// 维度四：DNS 主动防劫持盲测雷达与未登记设备动态隔离沙盒

// ── 智能自愈与 XDP/QoS 演进接口 ──

// 维度一：AI 智能自愈主动干预总线

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	desensitize := r.URL.Query().Get("desensitize") == "true"
	var b *backup.BackupData
	var err error
	if desensitize {
		b, err = s.backupMgr.ExportDesensitizedBackup(version)
	} else {
		b, err = s.backupMgr.ExportBackup(version)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sendJSON(w, b)
}

func (s *Server) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, backup.MaxBackupUploadBytes+1))
	if len(rawBody) > backup.MaxBackupUploadBytes {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "备份过大")
		return
	}
	if err != nil {
		http.Error(w, "backup payload invalid or too large", http.StatusBadRequest)
		return
	}
	if backup.IsPrivacyDiagnosticBundle(rawBody) {
		w.WriteHeader(http.StatusBadRequest)
		sendJSON(w, map[string]any{"status": "error", "error": "该文件为零隐私社区诊断包（restorable=false），仅用于排障反馈，禁止作为配置备份恢复"})
		return
	}

	var b backup.BackupData

	if err := json.Unmarshal(rawBody, &b); err != nil {

		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}
	payload := b.IR
	if len(payload) == 0 {
		payload = b.State
	}
	restoredIR, err := backup.DecodeBackupIR(payload)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		sendJSON(w, map[string]any{"status": "error", "error": "备份中的核心配置无效"})
		return
	}
	if err := s.acquireConfigWriteLock(); err != nil {
		w.WriteHeader(http.StatusConflict)
		sendJSON(w, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	defer s.subSyncMu.Unlock()
	if err := s.backupMgr.ImportBackup(&b); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		sendJSON(w, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	restoredIR.NormalizeDefaults()
	s.syncManagersFromIR(restoredIR)
	if s.hostMgr != nil {
		s.hostMgr.ReloadConfig()
	}
	if s.rosMgr != nil {
		s.rosMgr.ReloadConfig()
	}
	if s.devMgr != nil {
		s.devMgr.Reload()
	}
	if _, err := s.applyConfigIRReload(restoredIR); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		if reloadErr := configApplyReloadCause(err); reloadErr != nil {
			sendJSON(w, map[string]any{"status": "error", "error": "已保存备份，内核加载失败，" + reloadErr.Error()})
			return
		}
		sendJSON(w, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	sendJSON(w, map[string]any{
		"status":      "restored",
		"message":     "配置快照已成功恢复并装载！",
		"sub_count":   len(restoredIR.Subscriptions),
		"proxy_count": len(restoredIR.Proxies),
	})
}

func (s *Server) handleAIConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if s.aiCopilot != nil {
			sendJSON(w, s.aiCopilot.GetConfig())
		} else {
			sendJSON(w, map[string]any{"provider": "qwen", "model": "qwen-plus"})
		}
		return
	}
	if r.Method == http.MethodPost {
		var req map[string]any
		if err := decodeJSONBody(w, r, 4<<20, &req, false); err != nil {
			writeDecodeJSONError(w, err)
			return
		}
		if s.aiCopilot != nil {
			if err := s.aiCopilot.SaveConfig(req); err != nil {
				sendJSON(w, map[string]any{"status": "error", "error": err.Error()})
				return
			}
		}
		sendJSON(w, map[string]any{"status": "ok", "message": "AI 管家配置已成功更新并持久化！"})
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleSystemOverview(w http.ResponseWriter, r *http.Request) {
	if s.rosMgr == nil {
		sendJSON(w, map[string]any{"cubex_version": version, "panel_curr_version": version, "panel_latest_version": version, "panel_update_avail": false})
		return
	}
	overview := s.rosMgr.GetOverview()
	overview["cubex_version"] = version
	overview["panel_curr_version"] = version
	latestVer, _ := overview["panel_latest_version"].(string)
	if latestVer == "" || !ros.IsVersionNewer(latestVer, version) {
		overview["panel_latest_version"] = version
		overview["panel_update_avail"] = false
	} else {
		overview["panel_update_avail"] = true
	}
	mihomoAvail, _ := overview["mihomo_update_avail"].(bool)
	singboxAvail, _ := overview["singbox_update_avail"].(bool)
	panelAvail, _ := overview["panel_update_avail"].(bool)
	overview["update_available"] = mihomoAvail || singboxAvail || panelAvail
	overview["active_engine"] = s.engMgr.GetActiveEngine()
	overview["uptime_seconds"] = int64(time.Since(startTime).Seconds())
	cachedHost := s.hostMgr.GetCachedHostInfo()
	if cachedHost != nil {
		overview["host_info"] = cachedHost
	}
	sendJSON(w, overview)
}

func (s *Server) upgradeCoreSafely(target schema.EngineType) (ver string, standby bool, rolledBack bool, isLatest bool, err error) {
	active := s.engMgr.GetActiveEngine()
	standby = active != target
	restartFn := func() error {
		if standby {
			// 备核升级只刷新备核预编译配置，绝不打断或切换当前正在承载流量的活跃引擎
			s.engMgr.WarmStandbyConfigs()
			return nil
		}
		_, switchErr := s.engMgr.SwitchEngine(target)
		return switchErr
	}
	if target == schema.EngineMihomo {
		ver, err = s.rosMgr.UpgradeMihomoCore(restartFn)
	} else {
		ver, err = s.rosMgr.UpgradeSingboxCore(restartFn)
	}
	if err != nil {
		msg := err.Error()
		isLatest = strings.Contains(msg, "already at latest version")
		rolledBack = strings.Contains(msg, "已自动回滚") || strings.Contains(msg, "rolled back")
		return ver, standby, rolledBack, isLatest, err
	}
	s.invalidateCoreVersionCache()
	return ver, standby, false, false, nil
}

func (s *Server) handleSwitchHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limit := 64
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	records := []probe.SwitchHistoryRecord{}
	total := 0
	if s.switchHistory != nil {
		records = s.switchHistory.ListNewestFirst(limit)
		total = s.switchHistory.Count()
	}
	sendJSON(w, map[string]any{
		"ok":      true,
		"records": records,
		"total":   total,
	})
}

func (s *Server) handleUpgradeCore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Core string `json:"core"` // "mihomo" or "singbox"
	}
	if err := decodeJSONBody(w, r, 4<<20, &req, true); isMaxBytesErr(err) {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	var target schema.EngineType
	var displayName string
	switch req.Core {
	case "", "mihomo":
		target = schema.EngineMihomo
		displayName = "Mihomo"
	case "singbox", "sing-box":
		target = schema.EngineSingbox
		displayName = "sing-box"
	default:
		sendJSON(w, map[string]any{"status": "error", "error": "unknown core type: " + req.Core})
		return
	}
	ver, standby, rolledBack, isLatest, err := s.upgradeCoreSafely(target)
	if err != nil {
		if isLatest {
			sendJSON(w, map[string]any{
				"status":  "latest",
				"version": ver,
				"message": fmt.Sprintf("%s 内核已是官方最新稳定版 (%s)", displayName, ver),
			})
			return
		}
		sendJSON(w, map[string]any{
			"status":      "error",
			"rolled_back": rolledBack,
			"error":       err.Error(),
		})
		return
	}
	msg := fmt.Sprintf("%s 内核已成功热更至 %s，活跃引擎已无感平滑生效", displayName, ver)
	if standby {
		msg = fmt.Sprintf("备核 %s 已成功升级至 %s（当前活跃引擎保持零中断运行，下次切换即刻生效）", displayName, ver)
	}
	sendJSON(w, map[string]any{
		"status":  "upgraded",
		"version": ver,
		"standby": standby,
		"message": msg,
	})
}

func (s *Server) handleUpgradeGeoData(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if r.URL.Query().Get("check") == "true" {
			hasUpdate, ver, _ := s.rosMgr.CheckGeoDataUpdate()
			status := s.rosMgr.GetGeoDataStatus()
			status.HasUpdate = hasUpdate
			if ver != "" {
				status.LatestVersion = ver
			}
			sendJSON(w, status)
			return
		}
		status := s.rosMgr.GetGeoDataStatus()
		sendJSON(w, status)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	reloadFn := func() error {
		if s.engMgr == nil || !s.engMgr.IsCoreReady() {
			return nil
		}
		_, err := s.reloadActiveEngine()
		return err
	}
	if r.URL.Query().Get("async") == "1" {
		started, alreadyRunning := s.rosMgr.StartGeoDataUpdateAsync(reloadFn, func(res *ros.GeoUpdateResult, err error) {
			if err == nil && res != nil && res.TotalRules > 0 && s.adblockMgr != nil {
				s.adblockMgr.SetCachedRules(res.TotalRules)
			}
		})
		sendJSON(w, map[string]any{
			"success":         true,
			"status":          "running",
			"is_updating":     true,
			"started":         started,
			"already_running": alreadyRunning,
		})
		return
	}
	type syncOutcome struct {
		res *ros.GeoUpdateResult
		err error
	}
	doneCh := make(chan syncOutcome, 1)
	SafeGo("GeoDataSync", func() {
		res, err := s.rosMgr.UpdateGeoData(reloadFn)
		if err == nil && res != nil && res.TotalRules > 0 && s.adblockMgr != nil {
			s.adblockMgr.SetCachedRules(res.TotalRules)
		}
		doneCh <- syncOutcome{res: res, err: err}
	})
	select {
	case out := <-doneCh:
		if out.err != nil {
			sendJSON(w, map[string]any{"success": false, "error": out.err.Error()})
			return
		}
		sendJSON(w, out.res)
	case <-r.Context().Done():
		// Client closed HTTP connection; detached background update keeps running to completion.
		return
	}
}

var dockerEnvMarkerPath = "/.dockerenv"

func isSupervisedContainerEnv() bool {
	if strings.TrimSpace(os.Getenv("CUBEX_SUPERVISED")) == "1" {
		return true
	}
	if _, err := os.Stat(dockerEnvMarkerPath); err == nil {
		return true
	}
	return false
}

func executePanelRestart(
	s *Server,
	isContainer bool,
	serviceRestartFn func() bool,
	spawnDetachedFn func(string, []string) error,
	exitFn func(int),
) {
	if s != nil {
		s.Close()
		if s.engMgr != nil {
			s.engMgr.Stop()
		}
	}
	if isContainer {
		log.Printf("[CubeX] Supervised container environment detected: skipping self-spawn and exiting cleanly for supervisor respawn")
		if exitFn != nil {
			exitFn(0)
		}
		return
	}
	if serviceRestartFn != nil && serviceRestartFn() {
		return
	}
	if spawnDetachedFn != nil {
		if exe, err := os.Executable(); err == nil {
			log.Printf("[CubeX] Self-spawning detached binary %s...", exe)
			_ = spawnDetachedFn(exe, os.Args[1:])
		}
	}
	if exitFn != nil {
		exitFn(0)
	}
}

type hostServiceDeps struct {
	lookPath   func(string) (string, error)
	runCheck   func(name string, args ...string) error
	startCmd   func(name string, args ...string) error
	fileExists func(path string) bool
}

func defaultHostServiceDeps() hostServiceDeps {
	return hostServiceDeps{
		lookPath: exec.LookPath,
		runCheck: func(name string, args ...string) error {
			return exec.Command(name, args...).Run()
		},
		startCmd: func(name string, args ...string) error {
			return exec.Command(name, args...).Start()
		},
		fileExists: func(path string) bool {
			_, err := os.Stat(path)
			return err == nil
		},
	}
}

func restartSystemdUnit(deps hostServiceDeps, unit string) bool {
	if deps.startCmd != nil {
		if err := deps.startCmd("systemctl", "restart", "--no-block", unit); err == nil {
			log.Printf("[CubeX] Executing systemctl restart --no-block %s...", unit)
			return true
		}
		if err := deps.startCmd("systemctl", "restart", unit); err == nil {
			log.Printf("[CubeX] Executing systemctl restart %s...", unit)
			return true
		}
	}
	return false
}

func hasHostBinary(deps hostServiceDeps, bin string) bool {
	if deps.lookPath == nil {
		return false
	}
	_, err := deps.lookPath(bin)
	return err == nil
}

// detectAndRestartHostService 按实际宿主 init 系统自动识别并重启 CubeX 守护服务。
func detectAndRestartHostService(deps hostServiceDeps) (string, bool) {
	if hasHostBinary(deps, "systemctl") {
		systemdUnits := []string{"cubex.service", "cubexd.service"}
		if deps.runCheck != nil {
			for _, unit := range systemdUnits {
				if deps.runCheck("systemctl", "is-active", "--quiet", unit) == nil {
					if restartSystemdUnit(deps, unit) {
						return unit, true
					}
				}
			}
			for _, unit := range systemdUnits {
				if deps.runCheck("systemctl", "cat", unit) == nil {
					if restartSystemdUnit(deps, unit) {
						return unit, true
					}
				}
			}
		}
	}
	if hasHostBinary(deps, "rc-service") && deps.fileExists != nil && deps.startCmd != nil {
		for _, svc := range []string{"cubexd", "cubex"} {
			if deps.fileExists("/etc/init.d/" + svc) {
				log.Printf("[CubeX] Executing rc-service %s restart...", svc)
				if err := deps.startCmd("rc-service", svc, "restart"); err == nil {
					return "openrc:" + svc, true
				}
			}
		}
	}
	if deps.fileExists != nil && deps.startCmd != nil && deps.fileExists("/etc/init.d/cubex") {
		log.Printf("[CubeX] Executing /etc/init.d/cubex restart (procd/init)...")
		if err := deps.startCmd("/etc/init.d/cubex", "restart"); err == nil {
			return "procd:cubex", true
		}
	}
	return "", false
}

func restartDetectedHostService() bool {
	_, ok := detectAndRestartHostService(defaultHostServiceDeps())
	return ok
}

func (s *Server) resolveListenPort() int {
	if s != nil {
		if _, pStr, err := net.SplitHostPort(strings.TrimSpace(s.listenAddr)); err == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
				return p
			}
		}
	}
	return 2026
}

func (s *Server) shouldUseLiveUpgradeDirectly() bool {
	if s == nil || (s.liveUpgrade == nil && s.liveUpgradeWithReq == nil) {
		return false
	}
	// Preserve direct invocation when UpgradePanel manager is absent (e.g., supervised unit tests).
	if s.rosMgr == nil {
		return true
	}
	candidates := []string{}
	if s.workDir != "" {
		candidates = append(candidates, filepath.Join(s.workDir, "bin", "cubexd.next"))
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		candidates = append(candidates, exe+".next")
	}
	for _, next := range candidates {
		if st, err := os.Stat(next); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

func (s *Server) schedulePanelRestart() error {
	log.Printf("[CubeX] Restarting process for upgrade...")
	SafeGo("PanelRestart", func() {
		time.Sleep(100 * time.Millisecond)
		executePanelRestart(
			s,
			isSupervisedContainerEnv(),
			restartDetectedHostService,
			func(exe string, args []string) error {
				cmd := exec.Command(exe, args...)
				cmd.Dir = filepath.Dir(exe)
				return cmd.Start()
			},
			os.Exit,
		)
	})
	return nil
}

func isSensitiveDiagKey(k string) bool {
	low := strings.ToLower(strings.TrimSpace(k))
	for _, needle := range []string{
		"password", "passwd", "uuid", "secret", "token",
		"private-key", "private_key", "privatekey",
		"preshared-key", "preshared_key", "pre-shared-key", "pre_shared_key",
		"api-key", "api_key", "apikey",
		"auth-str", "auth_str", "auth",
		"short-id", "short_id", "shortid",
		"obfs-password", "obfs_password",
		"sub_url", "sub-url",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func scrubDiagValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if isSensitiveDiagKey(k) {
				if s, ok := item.(string); ok {
					if s != "" {
						out[k] = "***REDACTED***"
					} else {
						out[k] = ""
					}
				} else if item != nil {
					out[k] = "***REDACTED***"
				} else {
					out[k] = nil
				}
				continue
			}
			out[k] = scrubDiagValue(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = scrubDiagValue(item)
		}
		return out
	default:
		return val
	}
}

func scrubIRForDiagnostics(ir *schema.ConfigIR) *schema.ConfigIR {
	if ir == nil {
		return nil
	}
	cp := ir.Clone()
	if cp.Network.ClashSecret != "" {
		cp.Network.ClashSecret = "***REDACTED***"
	}
	for i := range cp.Subscriptions {
		if cp.Subscriptions[i].URL != "" {
			cp.Subscriptions[i].URL = "***REDACTED***"
		}
	}
	for i := range cp.Proxies {
		if cp.Proxies[i].Password != "" {
			cp.Proxies[i].Password = "***REDACTED***"
		}
		if cp.Proxies[i].UUID != "" {
			cp.Proxies[i].UUID = "***REDACTED***"
		}
		if len(cp.Proxies[i].RawConfig) > 0 {
			if scrubbed, ok := scrubDiagValue(cp.Proxies[i].RawConfig).(map[string]any); ok {
				cp.Proxies[i].RawConfig = scrubbed
			}
		}
	}
	return cp
}

func (s *Server) handleUpgradePanel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	force := r.URL.Query().Get("force") == "1" || strings.EqualFold(r.URL.Query().Get("force"), "true")
	if s.shouldUseLiveUpgradeDirectly() {
		if err := s.liveUpgradeFromRequest(r, force); err != nil {
			sendJSON(w, map[string]any{"status": "error", "error": err.Error()})
			return
		}
		sendJSON(w, map[string]any{"status": "upgraded"})
		return
	}
	ver, err := s.rosMgr.UpgradePanel(force, s.schedulePanelRestart)
	if err != nil {
		if strings.Contains(err.Error(), "already at the latest version") || strings.Contains(err.Error(), "已是最新") {
			sendJSON(w, map[string]any{"status": "already_latest", "version": ver, "message": "CubeX 系统已是最新版本"})
			return
		}
		sendJSON(w, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	sendJSON(w, map[string]any{"status": "upgraded", "version": ver})
}

func (s *Server) handleSystemLogs(w http.ResponseWriter, r *http.Request) {
	if (r.Method == http.MethodPost && r.URL.Query().Get("action") == "clear") || r.Method == http.MethodDelete {
		s.logBuffer.Clear()
		sendJSON(w, map[string]any{
			"status":  "cleared",
			"message": "环形实时日志已成功清空",
		})
		return
	}
	limit := 500
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 {
			limit = l
		}
	}
	logs := s.logBuffer.GetLogs(limit)
	sendJSON(w, map[string]any{
		"status":   "success",
		"total":    len(logs),
		"max_size": 500,
		"logs":     logs,
	})
}

func (s *Server) handleSystemDiagnoseExport(w http.ResponseWriter, r *http.Request) {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	meta := map[string]any{
		"brand":           "CubeX",
		"version":         version,
		"export_time":     time.Now().Format(time.RFC3339),
		"uptime_seconds":  int64(time.Since(startTime).Seconds()),
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"num_cpu":         runtime.NumCPU(),
		"goroutines":      runtime.NumGoroutine(),
		"memory_alloc_mb": float64(memStats.Alloc) / (1024 * 1024),
		"memory_sys_mb":   float64(memStats.Sys) / (1024 * 1024),
	}
	lastRes := s.engMgr.GetLastResult()
	faultStatus := s.engMgr.GetEngineFaultStatus()
	engineRunning := true
	if (lastRes != nil && !lastRes.Success) || faultStatus.CircuitBroken {
		engineRunning = false
	}
	probePort := func(network, addr string, timeout time.Duration) bool {
		conn, err := net.DialTimeout(network, addr, timeout)
		if err == nil {
			conn.Close()
			return true
		}
		return false
	}
	dnsPort := 53
	clashPort := 0
	mixedPort := 0
	if ir := s.engMgr.GetIR(); ir != nil {
		if ir.Network.DNSPort > 0 {
			dnsPort = ir.Network.DNSPort
		}
		clashPort = ir.Network.ClashAPIPort
		mixedPort = ir.Network.MixedPort
	}
	liveHealth := map[string]any{
		"dns_53":         probePort("udp", fmt.Sprintf("127.0.0.1:%d", dnsPort), 250*time.Millisecond),
		"clash_api_9090": probePort("tcp", config.ResolveClashAPIAddr(clashPort), 250*time.Millisecond),
		"mixed_7890":     probePort("tcp", config.ResolveMixedProxyAddr(mixedPort), 250*time.Millisecond),
	}
	engineStatus := map[string]any{
		"active_engine": s.engMgr.GetActiveEngine(),
		"running":       engineRunning,
		"core_pid":      s.engMgr.GetCurrentProcPID(),
		"last_switch":   lastRes,
		"fault_status":  faultStatus,
		"health_probes": liveHealth,
	}
	localHost := s.hostMgr.DetectLocalHostInfo()
	safeHost := map[string]any{
		"platform_id":    localHost.PlatformID,
		"os_name":        localHost.OSName,
		"hostname":       "***DESENSITIZED***",
		"kernel_version": localHost.KernelVersion,
		"arch":           localHost.Arch,
		"cpu_cores":      localHost.CPUCores,
		"cpu_load":       localHost.CPULoad,
		"memory_total":   localHost.MemoryTotal,
		"memory_used":    localHost.MemoryUsed,
		"is_container":   localHost.IsContainer,
		"container_type": localHost.ContainerType,
		"ip_forward":     localHost.IPForward,
	}
	gatewayRouter := map[string]any{
		"connected": false,
		"status":    "not_linked",
	}
	if gw := s.hostMgr.GetGatewayRouterInfo(); gw != nil {
		gatewayRouter = map[string]any{
			"connected":           gw.Connected,
			"platform_id":         gw.PlatformID,
			"os_name":             gw.OSName,
			"hostname":            "***DESENSITIZED***",
			"kernel_version":      gw.KernelVersion,
			"arch":                gw.Arch,
			"cpu_cores":           gw.CPUCores,
			"cpu_load":            gw.CPULoad,
			"memory_total":        gw.MemoryTotal,
			"memory_used":         gw.MemoryUsed,
			"ip_forward":          gw.IPForward,
			"firewall_configured": gw.FirewallConfigured,
		}
	}
	rosStatus := s.rosMgr.GetOverview()
	safeROS := map[string]any{
		"connected":      rosStatus["ros_connected"],
		"version":        rosStatus["ros_version"],
		"model":          rosStatus["ros_model"],
		"routing_synced": rosStatus["routing_synced"],
	}
	subSummary := []map[string]any{}
	proxyTypeCount := make(map[string]int)
	ir := s.engMgr.GetIR()
	if ir != nil {
		for _, sub := range ir.Subscriptions {
			subSummary = append(subSummary, map[string]any{
				"id":         sub.ID,
				"name":       sub.Name,
				"node_count": sub.NodeCount,
				"url":        "***DESENSITIZED_TOKEN_STRIPPED***",
			})
		}
		for _, p := range ir.Proxies {
			proxyTypeCount[p.Type]++
		}
	}
	adStats := s.adblockMgr.GetStats(true, 0)
	rawLogs := s.logBuffer.GetLogs(500)
	recentLogs := make([]LogEntry, len(rawLogs))
	for i, entry := range rawLogs {
		entry.Message = scrubDiagnosticLogText(entry.Message)
		recentLogs[i] = entry
	}
	pack := map[string]any{
		"cubex_diagnostic_report": true,
		"desensitized":            true,
		"compliance":              "ZERO_CREDENTIAL_LEAKAGE_STRICT",
		"meta":                    meta,
		"engine":                  engineStatus,
		"local_host":              safeHost,
		"gateway_router":          gatewayRouter,
		"host":                    safeHost,
		"routeros":                safeROS,
		"subscriptions_summary":   subSummary,
		"proxy_protocols_summary": proxyTypeCount,
		"adblock_stats":           adStats,
		"recent_logs":             recentLogs,
	}
	// If mode=json requested, return JSON object directly (e.g. for frontend inspection)
	if r.URL.Query().Get("mode") == "json" {
		sendJSON(w, pack)
		return
	}
	filename := fmt.Sprintf("cubex_diagnostic_%s.json", time.Now().Format("20060102_150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(pack)
}

func (s *Server) handleTrafficMonthly(w http.ResponseWriter, r *http.Request) {
	if s.monthlyLedger == nil {
		sendJSON(w, map[string]any{"ok": false, "error": "ledger not initialized"})
		return
	}
	summary := s.monthlyLedger.GetMonthlySummary()
	sendJSON(w, map[string]any{
		"ok":             true,
		"year_month":     summary.YearMonth,
		"uplink":         summary.Uplink,
		"downlink":       summary.Downlink,
		"total":          summary.Total,
		"uplink_human":   summary.UplinkHuman,
		"downlink_human": summary.DownlinkHuman,
		"total_human":    summary.TotalHuman,
		"updated_at":     summary.UpdatedAt,
	})
}

func (s *Server) handleSystemStorage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	wDir, dDir, logs := s.storageInspectionArgs()
	rep := perf.InspectStorageFootprint(wDir, dDir, logs)
	sendJSON(w, map[string]any{
		"ok":      true,
		"storage": rep,
	})
}

func (s *Server) handleSystemStorageClean(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	wDir, dDir, logs := s.storageInspectionArgs()
	res := perf.CleanSafeStorageFootprint(wDir, dDir, logs)
	if s.logBuffer != nil && res.FreedBytes > 0 {
		s.logBuffer.Add("INFO", "STORAGE", fmt.Sprintf("手动安全瘦身完成: 释放 %.2f MiB（截断日志 %d 个，清理缓存/旧备份 %d 个）",
			res.FreedMB, res.TruncatedLogs, res.RemovedFiles))
	}
	sendJSON(w, map[string]any{
		"ok":     true,
		"result": res,
	})
}
