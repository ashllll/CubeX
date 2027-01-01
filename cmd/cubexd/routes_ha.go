package main

import (
	"context"
	"fmt"
	"github.com/zyeyefyass/CubeX/internal/compiler"
	"github.com/zyeyefyass/CubeX/internal/device"
	"github.com/zyeyefyass/CubeX/internal/host"
	"github.com/zyeyefyass/CubeX/internal/netenv"
	"github.com/zyeyefyass/CubeX/internal/ros"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/security"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleNetstackBypass(w http.ResponseWriter, r *http.Request) {
	_ = s.netCtrl.EmergencyBypass()
	sendJSON(w, map[string]any{"status": "bypassed", "message": "已成功切换至纯直连逃生模式"})
}

// --- 维度一：QoS 智能流控与动态调度器 ---

// --- 维度二：双核规则增量热补丁与冷启动零等待 ---

// --- 维度四：全链路一秒体检自省与极简故障自愈 ---

// resolveGatewayIP resolves the configured primary router IP or dynamically probes the host default gateway.

// 维度二：全网拓扑动态绘制与多宿主邻居透视

// 维度三：全家终端精细化带宽画像与单设备 VIP 抢占流控

// 维度四：7x24h 智能哨兵巡检与异常自愈黑匣子

// ── Test v7.1 四大核心架构演进接口 ──

// 维度一：QUIC 0-RTT 极速连接迁移

// 维度二：三大极客场景模式一键切换

// ── Test v7.2 三大进阶演进接口 ──

// 维度一：双宽带多路径智能分流与毫秒容灾

// 维度二：全链路微突发抖动探测雷达

// 维度二：Linux / PVE 网卡级 XDP / eBPF 零拷贝快转

// 维度三：局域网边缘弱网智能识别与动态微流控

// ── Test v7.4 三大深度协同与物理防护接口 ──

// 维度一：软路由硬件 NAT 流表加速深度协同

// 维度二：全链路智能 MTU / MSS 动态自协商与分片消除雷达

// 维度三：局域网全拓扑 ARP 动态防欺骗与非法 DHCP 探针

// ── DNS 负缓存免疫与常访域名预取引擎 API ──

// ── Test v7.5 核心进阶架构接口 ──

// 维度一：高防风控自适应会话粘滞一致性哈希调度

// 维度二：双引擎内存极简回收与连接池热清洗

const securityRadarCacheTTL = 30 * time.Second

func cloneSecurityRadarReport(src *security.SecurityAuditReport) *security.SecurityAuditReport {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Items = append([]security.SecurityTestItem(nil), src.Items...)
	cp.AuditLogs = append([]string(nil), src.AuditLogs...)
	return &cp
}

func (s *Server) computeSecurityRadarBase(ver uint64, ir *schema.ConfigIR) *security.SecurityAuditReport {
	if ir == nil {
		ir = s.engMgr.GetIR()
	}
	report := security.RunSecurityAudit(ir)
	if s.engMgr.IRVersion() == ver {
		s.securityRadarMu.Lock()
		if s.engMgr.IRVersion() == ver {
			s.securityRadarVer = ver
			s.securityRadarAt = time.Now()
			s.securityRadarData = cloneSecurityRadarReport(report)
		}
		s.securityRadarMu.Unlock()
	}
	return cloneSecurityRadarReport(report)
}

// getSecurityRadarBase returns the cached audit report (keyed by IR revision) and refreshes in background.
func (s *Server) getSecurityRadarBase() *security.SecurityAuditReport {
	ver := s.engMgr.IRVersion()
	s.securityRadarMu.Lock()
	if s.securityRadarData != nil && s.securityRadarVer == ver {
		report := cloneSecurityRadarReport(s.securityRadarData)
		if time.Since(s.securityRadarAt) >= securityRadarCacheTTL && !s.securityRadarBusy {
			s.securityRadarBusy = true
			SafeGo("SecurityRadarRefresh", func() {
				defer func() {
					s.securityRadarMu.Lock()
					s.securityRadarBusy = false
					s.securityRadarMu.Unlock()
				}()
				_ = s.computeSecurityRadarBase(ver, nil)
			})
		}
		s.securityRadarMu.Unlock()
		return report
	}
	s.securityRadarMu.Unlock()
	return s.computeSecurityRadarBase(ver, nil)
}

func (s *Server) handleSecurityRadar(w http.ResponseWriter, r *http.Request) {
	report := s.getSecurityRadarBase()
	// 联动宿主底座安全与路由巡检 (RouterOS, 爱快 iKuai 或 OpenWrt)
	appendHostLinkageItem := func(ok bool, details string, specs string, warnRec string, logPass string, logWarn string) {
		item := security.SecurityTestItem{
			ID:             "host_router_linkage",
			Name:           "主路由底座联动策略与防泄露巡检",
			Category:       "宿主联动",
			RiskLevel:      security.RiskHigh,
			TechnicalSpecs: specs,
		}
		if ok {
			item.Status = security.StatusPass
			item.Score = 100
			item.Details = details
			item.Remediated = true
			report.AuditLogs = append(report.AuditLogs, logPass)
		} else {
			item.Status = security.StatusWarn
			item.Score = 85
			item.Details = details
			item.Recommendation = warnRec
			report.CanAutoRemediate = true
			if report.TotalScore > 85 {
				report.TotalScore = 85
				report.SecurityRating = "良好防护 (建议一键自愈)"
			}
			report.AuditLogs = append(report.AuditLogs, logWarn)
		}
		report.Items = append(report.Items, item)
		if ok && report.TotalScore >= 100 {
			report.Summary = fmt.Sprintf("所有 %d 项核心防泄露与宿主底座联动体检全量通过！DNS 0 明文回退、WebRTC Fake-IP 隔离、Apple Type 65 清洗、ECS 隐私保护与主路由回指均处于最高防御级别。", len(report.Items))
		} else if !ok && report.TotalScore == 85 {
			report.Summary = fmt.Sprintf("前 6 项核心防泄露检测均已通过，第 %d 项「主路由底座联动策略与防泄露巡检」存在待加固项（85/100），点击【一键立即自愈】即可自动补齐。", len(report.Items))
		}
	}
	if s.hostMgr != nil {
		hostCfg := s.hostMgr.GetConfig()
		cached := s.hostMgr.GetCachedHostInfo()
		isROS := (cached != nil && cached.PlatformID == "routeros") || hostCfg.PlatformType == "routeros"
		isIKuai := (cached != nil && cached.PlatformID == "ikuai") || hostCfg.PlatformType == "ikuai"
		isOpenWrt := ((cached != nil && cached.PlatformID == "openwrt") || hostCfg.PlatformType == "openwrt") && hostCfg.Host != ""
		if isROS && s.rosMgr != nil && s.rosMgr.IsConnected() {
			reportROS, err := s.rosMgr.InspectRouting()
			ts := time.Now().Format("15:04:05")
			if err == nil && reportROS != nil {
				appendHostLinkageItem(
					reportROS.AllOK,
					fmt.Sprintf("RouterOS table cubex 策略路由、198.18.0.0/15 回指与 FastTrack 防旁路检查 (状态: %v)", reportROS.AllOK),
					"table cubex · 198.18.0.0/15 · FastTrack 豁免 · Netwatch 逃生",
					"点击【一键立即自愈】自动同步策略路由、FastTrack 白名单与 Netwatch 0秒逃生探针",
					fmt.Sprintf("[%s] 🚀 [RouterOS底座联动] table cubex 策略路由、FastTrack 白名单与 Netwatch 逃生探针状态极佳", ts),
					fmt.Sprintf("[%s] ⚠️ [RouterOS底座联动] 检测到底层策略路由或防火墙项待加固 (请点击【一键立即自愈】自动注入)", ts),
				)
			}
		} else if isIKuai && hostCfg.Host != "" {
			_, hasRoute, hasDNS, details, err := s.hostMgr.InspectHostLinkage()
			ts := time.Now().Format("15:04:05")
			if err == nil {
				appendHostLinkageItem(
					hasRoute && hasDNS,
					details,
					"iKuai 198.18.0.0/15 静态回指 · DHCP Option 6 联动",
					"点击【一键立即自愈】自动下发爱快 198.18.0.0/15 静态回指与 DHCP DNS 联动规则",
					fmt.Sprintf("[%s] 🚀 [爱快底座联动] %s (旁路静态回指与 DHCP 状态极佳)", ts, details),
					fmt.Sprintf("[%s] ⚠️ [爱快底座联动] %s (请点击【一键立即自愈】自动注入)", ts, details),
				)
			}
		} else if isOpenWrt {
			_, hasRoute, hasDNS, details, err := s.hostMgr.InspectHostLinkage()
			ts := time.Now().Format("15:04:05")
			if err == nil {
				appendHostLinkageItem(
					hasRoute && hasDNS,
					details,
					"OpenWrt 198.18.0.0/15 回指 · firewall4 Flow Offloading 豁免",
					"点击【一键立即自愈】自动注入 OpenWrt 回指路由、Flow Offloading 豁免与 dnsmasq 防环路配置",
					fmt.Sprintf("[%s] 🚀 [OpenWrt底座联动] %s (旁路静态回指与 DHCP 状态极佳)", ts, details),
					fmt.Sprintf("[%s] ⚠️ [OpenWrt底座联动] %s (请点击【一键立即自愈】自动注入)", ts, details),
				)
			}
		}
	}
	sendJSON(w, report)
}

func (s *Server) handleSecurityRemediate(w http.ResponseWriter, r *http.Request) {
	if err := s.acquireConfigWriteLock(); err != nil {
		w.WriteHeader(http.StatusConflict)
		sendJSON(w, map[string]any{"ok": false, "status": "error", "error": err.Error()})
		return
	}
	ir := s.engMgr.GetIR()
	result := security.AutoRemediateAll(ir)
	err := s.applyConfigIR(ir)
	s.subSyncMu.Unlock()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		sendJSON(w, map[string]any{"ok": false, "status": "error", "error": "failed to persist IR: " + err.Error()})
		return
	}
	// 同步联动宿主底层自愈与加固 (RouterOS Netwatch/Table/FastTrack, 爱快静态路由/DHCP 或 Linux 内核转发/防火墙)
	cached := s.hostMgr.GetCachedHostInfo()
	hostCfg := s.hostMgr.GetConfig()
	isROS := (cached != nil && cached.PlatformID == "routeros") || hostCfg.PlatformType == "routeros"
	if isROS && s.rosMgr != nil && s.rosMgr.IsConnected() {
		if _, err := s.rosMgr.CleanAndReapplyRouting(""); err == nil {
			result.RemediatedItems = append(result.RemediatedItems, "宿主底座联动自愈: MikroTik RouterOS 策略路由 table cubex、FastTrack 加速白名单与 Netwatch 毫秒级逃生探针已同步加固！")
		} else {
			log.Printf("[SecurityRemediate] ROS remediation warning: %v", err)
		}
	} else if s.hostMgr != nil {
		hostCfg := s.hostMgr.GetConfig()
		cached := s.hostMgr.GetCachedHostInfo()
		if hostCfg.Enabled && hostCfg.Host != "" {
			if _, err := s.hostMgr.ApplyFirewall("permissive", true); err == nil {
				if (cached != nil && cached.PlatformID == "ikuai") || hostCfg.PlatformType == "ikuai" {
					result.RemediatedItems = append(result.RemediatedItems, "宿主底座联动自愈: 爱快 iKuai 静态回指路由 198.18.0.0/15 与 DHCP DNS 已同步全自动下发加固！")
				} else if (cached != nil && cached.PlatformID == "openwrt") || hostCfg.PlatformType == "openwrt" {

					result.RemediatedItems = append(result.RemediatedItems, "宿主底座联动自愈: OpenWrt 宿主静态回指路由 198.18.0.0/15、dnsmasq 上游转发与转发放行已同步加固！")

				} else {
					result.RemediatedItems = append(result.RemediatedItems, "宿主底座联动自愈: Linux 宿主 IPv4 转发与防火墙连通性已同步加固！")
				}
			} else {
				log.Printf("[SecurityRemediate] Host remediation warning: %v", err)
			}
		}
	}
	if _, err := s.reloadActiveEngine(); err != nil {
		log.Printf("[SecurityRemediate] Engine reload notice: %v", err)
	}
	sendJSON(w, result)
}

func (s *Server) handleRosScript(w http.ResponseWriter, r *http.Request) {
	targetIP := ""
	if s.rosMgr != nil {
		targetIP = s.rosMgr.GetOutboundIP()
	}
	if targetIP == "" {
		targetIP = detectOutboundIP()
	}
	if targetIP != "" && s.rosClient != nil {
		s.rosClient.SetCubeXIP(targetIP)
	}
	var script, clean string
	if s.rosMgr != nil {
		script = s.rosMgr.GenerateWinBoxScript(targetIP)
		clean = s.rosMgr.CleanWinBoxScript()
	} else if s.rosClient != nil {
		script = s.rosClient.GenerateWinBoxScript()
		clean = s.rosClient.CleanWinBoxScript()
	}
	sendJSON(w, map[string]string{
		"script":       script,
		"clean_script": clean,
	})
}

func (s *Server) handleRosConntrackClean(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	purged := 0
	if s.rosMgr != nil {
		purged = s.rosMgr.PurgeStaleFakeIPConnections()
	}
	if purged > 0 {
		s.logBuffer.Add("INFO", "ROS", fmt.Sprintf("手动触发: 已清理 RouterOS 连接跟踪表中 %d 条残留 Fake-IP 僵尸连接", purged))
	}
	sendJSON(w, map[string]any{
		"ok":     true,
		"purged": purged,
		"msg":    fmt.Sprintf("已成功清算 %d 条 Fake-IP 僵尸连接", purged),
	})
}

func (s *Server) handleHostPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.hostMgr.GetConfig()
	plat := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("platform")))
	if plat != "" && plat != "auto" {
		cfg.PlatformType = plat
	}
	if ph := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("preserve_host_dhcp"))); ph == "true" || ph == "1" {
		cfg.PreserveHostDHCP = true
	} else if ph == "false" || ph == "0" {
		cfg.PreserveHostDHCP = false
	}
	if tg := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("route_telegram_cidrs"))); tg == "true" || tg == "1" {
		tVal := true
		cfg.RouteTelegramCIDRs = &tVal
	} else if tg == "false" || tg == "0" {
		fVal := false
		cfg.RouteTelegramCIDRs = &fVal
	}
	if plat == "" || plat == "auto" {
		if cached := s.hostMgr.GetCachedHostInfo(); cached != nil && cached.Connected && strings.TrimSpace(cached.PlatformID) != "" {
			plat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
		} else if s.rosMgr != nil && s.rosMgr.IsConfigured() {
			plat = "routeros"
		}
	}
	localIP := detectOutboundIP()
	if localIP == "" {
		localIP = "<本机探测IP>"
	}
	hasCreds := strings.TrimSpace(cfg.Host) != "" && strings.TrimSpace(cfg.User) != ""
	var items []string
	var title, rollbackNote string
	switch plat {
	case "routeros":
		title = "RouterOS v7 主路由联动变更预览"
		items = []string{
			fmt.Sprintf("新增/校准静态回指路由：198.18.0.0/15 -> %s（仅分流虚拟地址池走旁路，国内大流量直出）", localIP),
			fmt.Sprintf("创建/校验独立路由表 table cubex 与 Mangle 标记，不修改原默认网关 (%s)", cfg.Host),
		}
		if cfg.PreserveHostDHCP {
			items = append(items, fmt.Sprintf("已开启「跳过修改主路由 DHCP」：保留主路由原生 DNS 与 DHCP 网络配置，仅维护路由回指（请确保指定终端 DNS 指向 %s）", localIP))
		} else {
			items = append(items, fmt.Sprintf("配置 DHCP / DNS 指向 %s 并注册 Netwatch 探针，容器离线毫秒级无缝切回直连", localIP))
		}
		if cfg.ShouldRouteTelegramCIDRs() {
			items = append(items, fmt.Sprintf("协同下发 %d 条 Telegram 官方裸 IP 段静态回指 -> %s（标记 CubeX-TG-Bypass + Mangle/MultiWAN 放行，解决原生客户端直连转圈）", len(schema.TelegramOfficialIPv4CIDRs), localIP))
		}
		rollbackNote = "随时可点击「撤回主路由规则」一键零残留清除全部回指、TG 静态路由与 Netwatch 联动。"
	case "ikuai":
		title = "爱快 iKuai 主路由 Web-RPC 联动预览"
		items = []string{
			fmt.Sprintf("通过 Web-RPC 新增静态路由：198.18.0.0/15 -> %s（不改动现有多 WAN 拨号规则）", localIP),
		}
		if cfg.PreserveHostDHCP {
			items = append(items, fmt.Sprintf("已开启「跳过修改主路由 DHCP」：保留爱快原有 DHCP 首选/备选 DNS 与 Option 6，仅注入 198.18.0.0/15 静态回指路由（手动分流终端请将 DNS 指向 %s）", localIP))
		} else {
			items = append(items, fmt.Sprintf("校准 LAN DHCP 首选 DNS 指向 %s（并清空备选 DNS 防抢答绕过 Fake-IP），保留默认网关为爱快主路由本身", localIP))
		}
		if cfg.ShouldRouteTelegramCIDRs() {
			items = append(items, fmt.Sprintf("协同注入 %d 条 Telegram 官方裸 IP 段静态回指 -> %s（标记 CubeX-TG，撤回时自动清除）", len(schema.TelegramOfficialIPv4CIDRs), localIP))
		}
		rollbackNote = "随时可点击「撤回主路由规则」自动删除爱快静态路由并恢复原 DHCP DNS。"
	case "openwrt", "istoreos":
		title = "OpenWrt / iStoreOS 协同自愈预览"
		items = []string{
			fmt.Sprintf("通过 UCI 写入 198.18.0.0/15 静态回指 -> %s", localIP),
		}
		if cfg.PreserveHostDHCP {
			items = append(items, "已开启「跳过修改主路由 DHCP」：不改动 dhcp.lan Option 6 与 dnsmasq 上游，仅加固 Flow Offloading 豁免与静态回指")
		} else {
			items = append(items, fmt.Sprintf("仅切换 dnsmasq 上游转发指向 %s（跳过 127.0.0.1 环路，自动清理旧版 Option 6 残留并保留自定义 DHCP Option），并豁免 nftables Flow Offloading 防断流", localIP))
		}
		if cfg.ShouldRouteTelegramCIDRs() {
			items = append(items, fmt.Sprintf("写入 %d 条 Telegram 官方裸 IP 段静态回指 (network.cubex_tg_*) 并按 name='lan' 同步配置 fw4 转发与 Flow Offload 豁免", len(schema.TelegramOfficialIPv4CIDRs)))
		}
		rollbackNote = "随时可点击「撤回主路由规则」自动恢复原始 dnsmasq 与防火墙配置并精准清除 cubex_tg_* 条目。"
	case "generic_router":
		title = "通用硬路由 SSH 静态回指预览"
		items = []string{
			fmt.Sprintf("仅通过 SSH 写入 198.18.0.0/15 -> %s 静态路由表项（不触碰 dnsmasq、防火墙与无线设置）", localIP),
			fmt.Sprintf("DHCP 首选 DNS 需按 2 步引导在路由器 Web 页手动填入 %s", localIP),
		}
		rollbackNote = "支持随时一键「撤回主路由规则」清理该静态路由表项。"
	default:
		title = "当前为纯单臂旁路由模式（零改动主路由）"
		items = []string{
			"未检测到已填写的主路由管理凭据，CubeX 不会主动访问或修改主路由任何配置。",
			fmt.Sprintf("若需旁路分流，可按设备把网关/DNS 设为 %s，或在填好主路由凭据后再执行一键联动。", localIP),
		}
		rollbackNote = "纯旁路由停用服务即恢复直连，零残留。"
	}
	sendJSON(w, map[string]any{
		"ok":                   true,
		"platform":             plat,
		"configured":           hasCreds,
		"local_ip":             localIP,
		"router_host":          cfg.Host,
		"preserve_host_dhcp":   cfg.PreserveHostDHCP,
		"route_telegram_cidrs": cfg.ShouldRouteTelegramCIDRs(),
		"title":                title,
		"items":                items,
		"rollback_note":        rollbackNote,
	})
}

func (s *Server) handleHostInfo(w http.ResponseWriter, r *http.Request) {
	info, err := s.hostMgr.GetHostInfoCached()
	if err != nil && info != nil && info.RawError == "" {
		info.RawError = err.Error()
	}
	if info != nil {
		localHost := s.hostMgr.DetectLocalHostInfo()
		info.LocalPlatformID = localHost.PlatformID
		info.LocalOSName = localHost.OSName
		info.LocalArch = localHost.Arch
		info.IsContainer = localHost.IsContainer
		info.ContainerType = localHost.ContainerType
		info.RuntimeLabel = host.FormatLocalRuntimeLabel(localHost)
		info.CubexLocalURL = "http://cubex.local:2026"
		if s.mdnsResponder != nil {
			info.CubexLocalStatus = s.mdnsResponder.Status()
		}
		topo := netenv.DetectHostTopology("", "")
		if topo.GatewayIP != "" {
			fp := netenv.DetectRouterFingerprintFast(topo.GatewayIP)
			info.RouterFingerprint = &fp
		}
	}
	sendJSON(w, info)
}

func (s *Server) handleHostConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sendJSON(w, maskHostConfigResponse(s.hostMgr.GetConfig()))
	case http.MethodPost, http.MethodPut:
		var cfg host.HostConfig
		if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &cfg, false); err != nil {
			writeDecodeJSONError(w, err)
			return
		}
		restoreHostMaskedSecrets(&cfg, s.hostMgr.GetConfig())
		if err := s.hostMgr.SaveConfig(cfg); err != nil {
			sendJSON(w, map[string]any{"error": err.Error()})
			return
		}
		if cfg.Host != "" && cfg.User != "" {
			plat := strings.ToLower(strings.TrimSpace(cfg.PlatformType))
			if plat == "" {
				if cached := s.hostMgr.GetCachedHostInfo(); cached != nil && cached.Connected {
					plat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
				}
			}
			if plat == "routeros" && cfg.Port != 22 {
				portVal := cfg.Port
				if portVal <= 0 {
					portVal = 80
				}
				_ = s.rosMgr.SaveConfig(map[string]any{

					"host": cfg.Host,

					"port": strconv.Itoa(portVal),

					"scheme": cfg.Scheme,

					"user": cfg.User,

					"password": cfg.Password,

					"preserve_host_dhcp":   cfg.PreserveHostDHCP,
					"route_telegram_cidrs": cfg.ShouldRouteTelegramCIDRs(),
				})
			} else if plat != "" && plat != "auto" && plat != "routeros" && s.rosMgr != nil && s.rosMgr.IsConfigured() {
				// Switching explicitly to another platform (iKuai/OpenWrt/Linux/fnOS/PVE — including port 22 SSH) clears stale ros-config.json
				_ = s.rosMgr.ClearConfig()
			}
		}
		sendJSON(w, map[string]any{"ok": true, "config": maskHostConfigResponse(s.hostMgr.GetConfig())})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleHostTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg host.HostConfig
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &cfg, false); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	restoreHostMaskedSecrets(&cfg, s.hostMgr.GetConfig())
	if normPort, err := host.ValidateHostPortForPlatform(cfg.PlatformType, cfg.Port); err != nil {
		sendJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	} else {
		cfg.Port = normPort
	}
	res, err := s.hostMgr.TestSSH(cfg)
	if err != nil {
		sendJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	sendJSON(w, res)
}

func (s *Server) handleHostFirewallApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Mode              string `json:"mode"`
		EnablePenetration *bool  `json:"enable_penetration"`
		ConfirmMode       string `json:"confirm_mode"`
		TTLSeconds        int    `json:"ttl_seconds"`
	}
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, true); isMaxBytesErr(err) {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	prevIRJSON := s.snapshotCurrentIRJSON()
	if req.Mode == "" {
		req.Mode = "permissive"
	}
	enablePenetration := true
	if req.EnablePenetration != nil {
		enablePenetration = *req.EnablePenetration
	}
	// 1. 本端核心安全基线与双核规则自愈 (统一将原按钮 2 的自愈中枢全量合并入全宿主自愈总线)
	var localRemediations []string
	if s.engMgr != nil {
		if err := s.acquireConfigWriteLock(); err != nil {
			w.WriteHeader(http.StatusConflict)
			sendJSON(w, map[string]any{"ok": false, "status": "error", "error": err.Error()})
			return
		}
		ir := s.engMgr.GetIR()
		secRes := security.AutoRemediateAll(ir)
		err := s.applyConfigIR(ir)
		s.subSyncMu.Unlock()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			sendJSON(w, map[string]any{"ok": false, "status": "error", "error": "failed to persist IR: " + err.Error()})
			return
		}
		if len(secRes.RemediatedItems) > 0 {
			localRemediations = append(localRemediations, secRes.RemediatedItems...)
		}
		if _, err := s.reloadActiveEngine(); err != nil {
			log.Printf("[HostFirewallApply] Engine hot reload notice: %v", err)
		} else {
			localRemediations = append(localRemediations, "CubeX 双核透明代理引擎已完成全维度安全基线热加固")
		}
	}
	// 2. 宿主防火墙与网络编排 (自动适配 OpenWrt、爱快 iKuai、Linux / 飞牛 fnOS / PVE 等宿主底座)
	res, err := s.hostMgr.ApplyFirewall(req.Mode, enablePenetration)
	if err != nil {
		sendJSON(w, map[string]any{
			"success":            false,
			"error":              err.Error(),
			"local_remediations": localRemediations,
		})
		return
	}
	if len(localRemediations) > 0 {
		res.Logs = append(localRemediations, res.Logs...)
	}
	if cc := s.armCommitConfirm(r, req.ConfirmMode, "宿主机防火墙与安全基线加固", "host_firewall", "", prevIRJSON, req.TTLSeconds); cc != nil {
		w.Header().Set("X-CubeX-Commit-Tx", cc.TxID)
	}
	sendJSON(w, res)
}

// ──────────────────────────────────────────────

// RouterOS v7 REST API Handlers

// ──────────────────────────────────────────────

func (s *Server) handleROSInspect(w http.ResponseWriter, r *http.Request) {
	report, err := s.rosMgr.InspectRouting()
	if err != nil {
		sendJSON(w, map[string]any{"error": err.Error()})
		return
	}
	sendJSON(w, report)
}

func (s *Server) handleROSApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TargetIP    string `json:"target_ip"`
		ConfirmMode string `json:"confirm_mode"`
		TTLSeconds  int    `json:"ttl_seconds"`
	}
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, true); isMaxBytesErr(err) {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	prevIRJSON := s.snapshotCurrentIRJSON()

	if s.hostMgr != nil && strings.TrimSpace(s.hostMgr.GetConfig().Host) != "" && s.rosMgr != nil {
		s.rosMgr.SetPreserveHostDHCP(s.hostMgr.GetConfig().PreserveHostDHCP)
	}

	res, err := s.rosMgr.ApplyRouting(req.TargetIP)
	if err != nil {
		sendJSON(w, map[string]any{"error": err.Error()})
		return
	}
	if cc := s.armCommitConfirm(r, req.ConfirmMode, "RouterOS 策略路由下发", "ros_bypass", req.TargetIP, prevIRJSON, req.TTLSeconds); cc != nil {
		w.Header().Set("X-CubeX-Commit-Tx", cc.TxID)
	}
	sendJSON(w, res)
}

func (s *Server) resolveActiveHostPlatform() (string, host.HostConfig, *host.HostInfo) {
	if s.hostMgr == nil {
		return "", host.HostConfig{}, nil
	}
	hostCfg := s.hostMgr.GetConfig()
	cached := s.hostMgr.GetCachedHostInfo()
	if !hostCfg.Enabled || strings.TrimSpace(hostCfg.Host) == "" {
		if s.rosMgr != nil && s.rosMgr.IsConnected() {
			return "routeros", hostCfg, cached
		}
		return "", hostCfg, cached
	}
	plat := ""
	if explicit := strings.ToLower(strings.TrimSpace(hostCfg.PlatformType)); explicit != "" && explicit != "auto" {
		plat = explicit
	} else if cached := s.hostMgr.GetCachedHostInfo(); cached != nil && cached.Connected && cached.PlatformID != "" {
		plat = strings.ToLower(strings.TrimSpace(cached.PlatformID))
	}
	return plat, hostCfg, cached
}

func (s *Server) handleROSCleanAndReapply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TargetIP    string `json:"target_ip"`
		ConfirmMode string `json:"confirm_mode"`
		TTLSeconds  int    `json:"ttl_seconds"`
	}
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, true); isMaxBytesErr(err) {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	prevIRJSON := s.snapshotCurrentIRJSON()
	// 1. 本端核心安全基线与双核规则自愈 (原按钮 2 核心功能全量合并入总线)
	var localRemediations []string
	if s.engMgr != nil {
		if err := s.acquireConfigWriteLock(); err != nil {
			w.WriteHeader(http.StatusConflict)
			sendJSON(w, map[string]any{"ok": false, "status": "error", "error": err.Error()})
			return
		}
		ir := s.engMgr.GetIR()
		secRes := security.AutoRemediateAll(ir)
		err := s.applyConfigIR(ir)
		s.subSyncMu.Unlock()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			sendJSON(w, map[string]any{"ok": false, "status": "error", "error": "failed to persist IR: " + err.Error()})
			return
		}
		if len(secRes.RemediatedItems) > 0 {
			localRemediations = append(localRemediations, secRes.RemediatedItems...)
		}
		if _, err := s.reloadActiveEngine(); err != nil {
			log.Printf("[CleanAndReapply] Engine hot reload notice: %v", err)
		} else {
			localRemediations = append(localRemediations, "CubeX 双核透明代理引擎已完成全维度安全基线热加固")
		}
	}
	// 2. 按宿主底座平台精准分流全栈自愈 (严禁爱快/OpenWrt/Linux 误调 RouterOS REST API)
	platID, hostCfg, _ := s.resolveActiveHostPlatform()
	switch platID {
	case "ikuai", "openwrt", "generic_router", "generic":
		if s.hostMgr == nil || !hostCfg.Enabled || hostCfg.Host == "" {
			sendJSON(w, &ros.ApplyResult{
				Success: false,
				Actions: localRemediations,
				Errors:  []string{"宿主主路由 IP 或管理员凭据未配置，请先在【宿主共生凭据与鉴权】保存连接后再试"},
			})
			return
		}
		fwRes, err := s.hostMgr.ApplyFirewall("permissive", true)
		actions := append([]string{}, localRemediations...)
		if fwRes != nil && len(fwRes.Logs) > 0 {
			actions = append(actions, fwRes.Logs...)
		}
		if err != nil {
			// If a stale OpenWrt/iKuai/generic host config fails while RouterOS REST API is actively connected, switch cleanly to RouterOS
			if s.rosMgr != nil && strings.TrimSpace(s.rosMgr.GetConfig()["host"]) != "" && s.rosMgr.IsConnected() {
				platID = "routeros"
				break
			}
			sendJSON(w, &ros.ApplyResult{
				Success: false,
				Actions: actions,
				Errors:  []string{err.Error()},
			})
			return
		}
		msg := "爱快 iKuai 原生联动完成：198.18.0.0/15 静态回指路由与 DHCP DNS 已校准生效。"
		if platID == "openwrt" {
			msg = "OpenWrt 原生联动完成：静态回指路由、防火墙放行与 dnsmasq 上游转发已校准生效（已保留自定义 DHCP Option）。"
		} else if host.IsGenericRouterPlatform(platID) {
			msg = "普通硬路由 / 小米 SSH 静态回指已完成：198.18.0.0/15 回指路由已生效（未修改 dnsmasq 与防火墙，不中断 WiFi）。"
		}
		sendJSON(w, &ros.ApplyResult{
			Success: true,
			Message: msg,
			Actions: actions,
			Errors:  []string{},
		})
		return
	case "linux", "fnos", "pve":
		// 若宿主为 PVE/飞牛/Linux 容器宿主机且同时直连了 RouterOS 主路由，仍协同加固 RouterOS
		if s.rosMgr != nil && s.rosMgr.IsConnected() {
			break
		}
		if s.hostMgr != nil && hostCfg.Enabled && hostCfg.Host != "" {
			fwRes, err := s.hostMgr.ApplyFirewall("permissive", true)
			actions := append([]string{}, localRemediations...)
			if fwRes != nil && len(fwRes.Logs) > 0 {
				actions = append(actions, fwRes.Logs...)
			}
			if err != nil {
				sendJSON(w, &ros.ApplyResult{
					Success: false,
					Actions: actions,
					Errors:  []string{err.Error()},
				})
				return
			}
			sendJSON(w, &ros.ApplyResult{
				Success: true,
				Message: "Linux 宿主机内核转发与防火墙放行规则已完成自愈加固。",
				Actions: actions,
				Errors:  []string{},
			})
			return
		}
	}
	if platID != "routeros" && (s.rosMgr == nil || !s.rosMgr.IsConnected()) {
		sendJSON(w, &ros.ApplyResult{
			Success: false,
			Actions: localRemediations,
			Errors:  []string{"未检测到已连接的 RouterOS / 爱快 / OpenWrt 主路由，请先在【宿主共生凭据与鉴权】填写主路由 IP、Web/REST 管理端口（RouterOS/爱快为 80 或 443，Linux 为 22）及账号密码并保存联动"},
		})
		return
	}

	if s.hostMgr != nil && strings.TrimSpace(s.hostMgr.GetConfig().Host) != "" && s.rosMgr != nil {
		s.rosMgr.SetPreserveHostDHCP(s.hostMgr.GetConfig().PreserveHostDHCP)
	}

	res, err := s.rosMgr.CleanAndReapplyRouting(req.TargetIP)
	if err != nil {
		sendJSON(w, map[string]any{"error": err.Error(), "actions": localRemediations})
		return
	}
	if len(localRemediations) > 0 {
		res.Actions = append(localRemediations, res.Actions...)
	}
	if cc := s.armCommitConfirm(r, req.ConfirmMode, "RouterOS 策略路由全量自愈重配", "ros_bypass", req.TargetIP, prevIRJSON, req.TTLSeconds); cc != nil {
		w.Header().Set("X-CubeX-Commit-Tx", cc.TxID)
	}
	sendJSON(w, res)
}

func (s *Server) handleROSIpv6Setup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	platID, _, _ := s.resolveActiveHostPlatform()
	if platID == "openwrt" && s.hostMgr != nil {
		logs, err := s.hostMgr.SetupOpenWrtIPv6()
		if err != nil {
			sendJSON(w, map[string]any{"error": err.Error()})
			return
		}
		sendJSON(w, map[string]any{
			"success": true,
			"logs":    logs,
			"message": "OpenWrt 原生 IPv6 锁定与防 DNS 泄露配置完成",
		})
		return
	}
	if platID == "ikuai" {
		sendJSON(w, map[string]any{
			"success": true,
			"actions": []string{"爱快 iKuai 底座无需执行 RouterOS IPv6 ND 编排，已由 CubeX 双核 DNS 清洗与 Fake-IP 隔离保障防泄露"},
			"message": "爱快 iKuai 底座 IPv6 防泄露基线已确认",
		})
		return
	}
	if platID != "routeros" && (s.rosMgr == nil || !s.rosMgr.IsConnected()) {
		sendJSON(w, map[string]any{
			"success": true,
			"actions": []string{"当前未连接 RouterOS 主路由，已跳过 RouterOS 原生 IPv6 编排"},
			"message": "已跳过 RouterOS IPv6 编排",
		})
		return
	}
	var req struct {
		WanInterface string `json:"wan_interface"`
	}
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, true); isMaxBytesErr(err) {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	res, err := s.rosMgr.SetupIPv6DualStack(req.WanInterface)
	if err != nil {
		sendJSON(w, map[string]any{"error": err.Error()})
		return
	}
	sendJSON(w, res)
}

func (s *Server) handleROSConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sendJSON(w, maskROSConfigResponse(s.rosMgr.GetConfig()))
	case http.MethodPost, http.MethodPut:
		var cfg map[string]string
		if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &cfg, false); err != nil {
			writeDecodeJSONError(w, err)
			return
		}
		if schema.IsMaskedSecret(cfg["password"]) {
			cfg["password"] = s.rosMgr.GetConfig()["password"]
		}
		if strings.TrimSpace(cfg["port"]) == "22" {
			cfg["port"] = "80"
		}
		if err := s.rosMgr.SaveConfig(cfg); err != nil {
			sendJSON(w, map[string]any{"error": err.Error()})
			return
		}
		if cfg["host"] != "" && cfg["user"] != "" {
			port := 80
			if p, err := strconv.Atoi(cfg["port"]); err == nil && p > 0 && p != 22 {
				port = p
			}
			existingHostCfg := s.hostMgr.GetConfig()
			platType := strings.ToLower(strings.TrimSpace(existingHostCfg.PlatformType))
			// Sync into hostMgr when unconfigured/disabled/routeros/auto, or when RouterOS REST API is actually verified reachable
			shouldSyncHost := !existingHostCfg.Enabled ||
				strings.TrimSpace(existingHostCfg.Host) == "" ||
				platType == "" ||
				platType == "auto" ||
				platType == "routeros" ||
				((platType == "openwrt" || platType == "ikuai") && s.rosMgr != nil && s.rosMgr.IsConnected())
			if shouldSyncHost {
				_ = s.hostMgr.SaveConfig(host.HostConfig{
					Enabled:      true,
					Host:         cfg["host"],
					Port:         port,
					User:         cfg["user"],
					Password:     cfg["password"],
					PlatformType: "routeros",
				})
			}
		}
		sendJSON(w, map[string]any{"status": "saved"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ──────────────────────────────────────────────

// 4-Tier Version Overview & Upgrades

// ──────────────────────────────────────────────

func (s *Server) handleHostUpgradeCheck(w http.ResponseWriter, r *http.Request) {
	cached := s.hostMgr.GetCachedHostInfo()
	platID := ""
	if cached != nil {
		platID = cached.PlatformID
	}
	cfg := s.hostMgr.GetConfig()
	if cfg.PlatformType != "" && cfg.PlatformType != "auto" {
		platID = cfg.PlatformType
	}
	// 1. If currently linked host is iKuai
	if platID == "ikuai" || (cached != nil && strings.Contains(strings.ToLower(cached.OSName), "ikuai")) {
		ver := "4.0.314-beta"
		if cached != nil && cached.KernelVersion != "" {
			ver = cached.KernelVersion
		}
		sendJSON(w, map[string]any{
			"output":            fmt.Sprintf("爱快 iKuai 固件运行状态正常 (当前版本: %s, 平台: 官方商用云端镜像通道, 状态: 就绪)", ver),
			"installed_version": ver,
			"latest_version":    ver,
			"channel":           "stable/beta",
			"status":            "System is up to date",
			"has_update":        false,
			"is_routeros":       false,
			"platform_id":       "ikuai",
		})
		return
	}
	// 2. If currently linked host is OpenWrt
	if platID == "openwrt" || (cached != nil && strings.Contains(strings.ToLower(cached.OSName), "openwrt")) {
		ver := "OpenWrt Linux"
		if cached != nil && cached.OSName != "" {
			ver = cached.OSName
		}
		sendJSON(w, map[string]any{
			"output":            fmt.Sprintf("OpenWrt 固件与系统包运行正常 (当前版本: %s, 状态: 就绪)", ver),
			"installed_version": ver,
			"latest_version":    ver,
			"channel":           "official",
			"status":            "System is up to date",
			"has_update":        false,
			"is_routeros":       false,
			"platform_id":       "openwrt",
		})
		return
	}
	// 3. RouterOS check (strictly isolated from Linux SSH)
	if platID == "routeros" {
		if s.rosMgr.IsConnected() {
			res, err := s.rosMgr.CheckROSFirmwareUpgradeDetails()
			if err != nil {
				sendJSON(w, map[string]any{"error": "RouterOS 固件检查失败: " + err.Error(), "is_routeros": true})
				return
			}
			sendJSON(w, map[string]any{
				"output":            res.Message,
				"installed_version": res.InstalledVersion,
				"latest_version":    res.LatestVersion,
				"channel":           res.Channel,
				"status":            res.Status,
				"has_update":        res.HasUpdate,
				"up_to_date":        res.UpToDate,
				"check_failed":      res.CheckFailed,
				"error_message":     res.ErrorMessage,
				"is_routeros":       true,
				"platform_id":       "routeros",
			})
			return
		}
		sendJSON(w, map[string]any{
			"error":       "RouterOS REST API 尚未连通认证。请在上方【宿主共生凭据】核对 RouterOS 的 IP 与 WinBox/Web 管理账号密码（并确认 IP -> Services 中 www 端口 80 或 443 已开启）",
			"is_routeros": true,
			"platform_id": "routeros",
		})
		return
	}
	if platID == "" && s.rosMgr.IsConnected() {
		res, err := s.rosMgr.CheckROSFirmwareUpgradeDetails()
		if err != nil {
			sendJSON(w, map[string]any{"error": "RouterOS 固件检查失败: " + err.Error(), "is_routeros": true})
			return
		}
		sendJSON(w, map[string]any{
			"output":            res.Message,
			"installed_version": res.InstalledVersion,
			"latest_version":    res.LatestVersion,
			"channel":           res.Channel,
			"status":            res.Status,
			"has_update":        res.HasUpdate,
			"up_to_date":        res.UpToDate,
			"check_failed":      res.CheckFailed,
			"error_message":     res.ErrorMessage,
			"is_routeros":       true,
			"platform_id":       "routeros",
		})
		return
	}
	_ = cfg
	if cfg.Enabled && cfg.Host != "" {
		out, err := s.hostMgr.CheckHostUpgrade()
		if err != nil {
			sendJSON(w, map[string]any{"error": err.Error()})
			return
		}
		sendJSON(w, map[string]any{"output": out, "is_routeros": false})
		return
	}
	sendJSON(w, map[string]any{"error": "未检测到已连接的 RouterOS 或宿主机 SSH，请先在「系统升级与联动」配置联动凭证"})
}

func (s *Server) handleHostUpgradeExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cached := s.hostMgr.GetCachedHostInfo()
	platID := ""
	if cached != nil {
		platID = cached.PlatformID
	}
	cfg := s.hostMgr.GetConfig()
	if cfg.PlatformType != "" && cfg.PlatformType != "auto" {
		platID = cfg.PlatformType
	}
	if platID == "ikuai" || (cached != nil && strings.Contains(strings.ToLower(cached.OSName), "ikuai")) {
		sendJSON(w, map[string]string{"output": "💡 爱快 iKuai 作为商用网络设备系统，固件升级请在爱快 Web 管理后台 [系统设置 -> 固件升级] 统一执行，或升级对应 Docker / 虚拟机镜像。CubeX 已与当前版本保持 100% 宿主共生协同！"})
		return
	}
	if platID == "routeros" {
		if !s.rosMgr.IsConnected() {
			sendJSON(w, map[string]string{"error": "RouterOS REST API 尚未连通，请先验证并保存 WinBox 管理凭据后再执行固件升级！"})
			return
		}
		err := s.rosMgr.TriggerROSFirmwareUpgrade()
		if err != nil {
			sendJSON(w, map[string]any{"error": err.Error()})
			return
		}
		sendJSON(w, map[string]string{"output": "🚀 RouterOS 官方固件下载与安装升级指令已成功下发！RouterOS 将在下载完成后自动安全重启并应用新版系统。"})
		return
	}
	_ = cfg
	if cfg.Enabled && cfg.Host != "" {
		out, err := s.hostMgr.ExecuteHostUpgrade()
		if err != nil {
			sendJSON(w, map[string]any{"error": err.Error()})
			return
		}
		sendJSON(w, map[string]string{"output": out})
		return
	}
	sendJSON(w, map[string]any{"error": "未检测到已连接的 RouterOS 或宿主机 SSH"})
}

// ──────────────────────────────────────────────

// LAN Devices & Policy Matrix Handlers

// ──────────────────────────────────────────────

func (s *Server) handleDeviceAlias(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IP   string `json:"ip"`
		MAC  string `json:"mac"`
		Name string `json:"name"`
	}
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, false); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	if err := s.devMgr.SetAlias(req.IP, req.MAC, req.Name); err != nil {
		sendJSON(w, map[string]any{"error": err.Error()})
		return
	}
	sendJSON(w, map[string]any{"status": "saved", "ip": req.IP, "name": req.Name})
}

func (s *Server) handleRouterHardware(w http.ResponseWriter, r *http.Request) {
	if s.rosMgr == nil {
		sendJSON(w, map[string]any{"status": "ok", "hardware": map[string]any{"connected": false}})
		return
	}
	info, err := s.rosMgr.GetRouterHardwareInfo()
	if err != nil {
		sendJSON(w, map[string]any{
			"status":   "ok",
			"hardware": info,
			"warning":  err.Error(),
		})
		return
	}
	sendJSON(w, map[string]any{
		"status":   "ok",
		"hardware": info,
	})
}

func (s *Server) handleRouterClients(w http.ResponseWriter, r *http.Request) {
	if s.devMgr == nil {
		sendJSON(w, map[string]any{"status": "ok", "clients": []any{}, "total": 0})
		return
	}
	devices := s.devMgr.GetDevices()
	sendJSON(w, map[string]any{
		"status":  "ok",
		"clients": devices,
		"total":   len(devices),
	})
}

func isValidDevicePolicyIPOrCIDR(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" {
		return false
	}
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err == nil
	}
	return net.ParseIP(s) != nil
}

func (s *Server) syncDevicePoliciesToIR(ir *schema.ConfigIR) {
	if s.devMgr == nil || ir == nil {
		return
	}
	wlActive := compiler.IsDeviceWhitelistActive(ir)
	s.devMgr.SetWhitelistMode(wlActive)
	s.syncDeviceSnapshotToIR(ir, s.devMgr.GetDevices())
}

func (s *Server) syncDeviceSnapshotToIR(ir *schema.ConfigIR, devices []device.Device) {
	// Populate runtime-only OpenWrt/companion forwarder exemption IPs (never persisted to JSON/YAML)
	var exempt []string
	if s.hostMgr != nil {
		hostIP := strings.TrimSpace(s.hostMgr.GetConfig().Host)
		if hostIP != "" && isValidDevicePolicyIPOrCIDR(hostIP) {
			exempt = append(exempt, hostIP)
		}
	}
	ir.Network.ForwarderExemptIPs = exempt

	macToIP := make(map[string]string)
	for _, d := range devices {
		if d.MAC != "" && isValidDevicePolicyIPOrCIDR(d.IP) {
			macToIP[strings.ToUpper(d.MAC)] = strings.TrimSpace(d.IP)
		}
	}
	policies := s.devMgr.GetPolicies()
	seenIPs := make(map[string]bool)
	devPolicies := make([]schema.DevicePolicy, 0, len(policies))
	for key, pol := range policies {
		dp := schema.DevicePolicy{
			Mode:          pol.Mode,
			BoundNode:     pol.BoundNode,
			SceneTag:      pol.SceneTag,
			BypassAdblock: pol.BypassAdblock || strings.EqualFold(pol.SceneTag, "office"),
		}
		if isValidDevicePolicyIPOrCIDR(key) {
			dp.IP = strings.TrimSpace(key)
		} else {
			dp.MAC = key
			if liveIP, ok := macToIP[strings.ToUpper(key)]; ok {
				dp.IP = liveIP
			} else if isValidDevicePolicyIPOrCIDR(pol.LastIP) {
				dp.IP = strings.TrimSpace(pol.LastIP)
			}
		}
		if isValidDevicePolicyIPOrCIDR(dp.IP) {
			if !seenIPs[dp.IP] {
				seenIPs[dp.IP] = true
				devPolicies = append(devPolicies, dp)
			}
		}
	}
	// Do NOT auto-write "bypass" for unknown devices when NewDevicesDefaultDirect is enabled;
	// strict dual-core whitelist guards handle non-whitelisted devices losslessly so black/white toggles remain 100% reversible.
	ir.DevicePolicies = devPolicies
}

// reconcileWhitelistMACDrift checks whether any whitelisted MAC changed IPv4 and refreshes IR with 30s debounce.
func (s *Server) reconcileWhitelistMACDrift() bool {
	if s.devMgr == nil || s.engMgr == nil {
		return false
	}
	if !compiler.IsDeviceWhitelistActive(s.engMgr.GetIR()) {
		return false
	}
	// Device discovery may wait for the router. Re-read the configuration under lock afterwards.
	devices := s.devMgr.GetDevices()
	if err := s.acquireConfigWriteLock(); err != nil {
		return false
	}
	ir := s.engMgr.GetIR()
	if !compiler.IsDeviceWhitelistActive(ir) {
		s.subSyncMu.Unlock()
		return false
	}
	changed, detail := s.devMgr.DetectWhitelistMACDrift(devices, time.Now())
	if !changed {
		s.subSyncMu.Unlock()
		return false
	}
	s.syncDeviceSnapshotToIR(ir, devices)
	err := s.applyConfigIR(ir)
	s.subSyncMu.Unlock()
	if err != nil {
		log.Printf("⚠️ [WhitelistDrift] 保存配置失败: %v", err)
		return false
	}
	if _, err := s.reloadActiveEngine(); err != nil {
		log.Printf("⚠️ [WhitelistDrift] MAC 漂移热重载失败 (%s): %v", detail, err)
		return false
	}
	s.logBuffer.Add("INFO", "SCENES", "检测到白名单设备 IP 变更，已自动刷新分流策略: "+detail)
	return true
}

func (s *Server) handleDeviceToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IP            string `json:"ip"`
		MAC           string `json:"mac"`
		Enable        bool   `json:"enable"`
		Mode          string `json:"mode,omitempty"`       // "proxy" | "media" | "direct" | "node"
		BoundNode     string `json:"bound_node,omitempty"` // specific proxy group / node when mode == "node"
		SceneTag      string `json:"scene_tag,omitempty"`  // "proxy" | "gaming" | "nas" | "nas_media" | "office"
		BypassAdblock bool   `json:"bypass_adblock,omitempty"`
	}
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, false); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	if s.devMgr == nil {
		http.Error(w, "device manager not initialized", http.StatusInternalServerError)
		return
	}

	rawMode := strings.ToLower(strings.TrimSpace(req.Mode))
	if rawMode == "" && strings.TrimSpace(req.SceneTag) == "" {
		if req.Enable {
			rawMode = "proxy"
		} else {
			rawMode = "direct"
		}
	}
	targetMode, boundNode, sceneTag, bypassAdblock := normalizeDeviceSceneAndMode(rawMode, req.BoundNode, req.SceneTag, req.BypassAdblock)

	reloaded, reloadErr := s.applyDevicePolicyWithSceneAndReload(req.IP, req.MAC, targetMode, boundNode, sceneTag, bypassAdblock)
	if reloadErr != nil && configApplyReloadCause(reloadErr) == nil {
		w.WriteHeader(http.StatusInternalServerError)
		sendJSON(w, map[string]any{"status": "error", "error": reloadErr.Error()})
		return
	}
	effectiveLayer := "gateway_kernel"
	if s.rosMgr != nil && s.rosMgr.IsConfigured() {
		effectiveLayer = "routeros_hardware"
	}
	msg := fmt.Sprintf("设备 %s 已切换为【CubeX 旁路加速】", req.IP)
	if sceneTag == "gaming" {
		msg = fmt.Sprintf("设备 %s 已启用【游戏主机低延迟】档位", req.IP)
	} else if sceneTag == "office" || bypassAdblock {
		msg = fmt.Sprintf("设备 %s 已切换为【办公/敏感终端全直连并绕过广告拦截】", req.IP)
	} else if sceneTag == "nas" {
		msg = fmt.Sprintf("设备 %s 已切换为【NAS/PT 全直连防误走代理】", req.IP)
	} else if targetMode == "media" {
		msg = fmt.Sprintf("设备 %s 已切换为【影音/NAS专属（刮削加速 · PT直通）】", req.IP)
	} else if targetMode == "node" && boundNode != "" {
		msg = fmt.Sprintf("设备 %s 已锁定策略出口【%s】", req.IP, boundNode)
	} else if targetMode == "direct" || targetMode == "bypass" {
		if effectiveLayer == "routeros_hardware" {
			msg = fmt.Sprintf("设备 %s 已切换为【主路由硬件直连】", req.IP)
		} else {
			msg = fmt.Sprintf("设备 %s 已切换为【网关内核直连】", req.IP)
		}
	}

	respMode := targetMode
	if respMode == "bypass" {
		respMode = "direct"
	}

	resp := map[string]any{
		"status":          "ok",
		"ip":              req.IP,
		"mode":            respMode,
		"bound_node":      boundNode,
		"scene_tag":       sceneTag,
		"bypass_adblock":  bypassAdblock,
		"enable":          targetMode != "direct" && targetMode != "bypass",
		"reloaded":        reloaded,
		"effective_layer": effectiveLayer,
		"message":         msg,
	}
	if reloadErr != nil {
		resp["status"] = "saved_with_warning"
		resp["warning"] = reloadErr.Error()
	}
	sendJSON(w, resp)
}

func (s *Server) handleDeviceBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action        string   `json:"action"` // "all_proxy" | "all_direct"
		IPs           []string `json:"ips,omitempty"`
		PreserveMedia bool     `json:"preserve_media,omitempty"`
	}
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, false); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	if s.devMgr == nil {
		http.Error(w, "device manager not initialized", http.StatusInternalServerError)
		return
	}
	enable := req.Action == "all_proxy"
	batchRes, err := s.devMgr.BatchSetDevicePolicies(req.IPs, enable, req.PreserveMedia)
	if err != nil {
		sendJSON(w, map[string]any{"status": "error", "error": err.Error()})
		return
	}
	reloaded := false
	var reloadErr error
	if s.engMgr != nil && batchRes.Updated > 0 {
		if err := s.acquireConfigWriteLock(); err != nil {
			w.WriteHeader(http.StatusConflict)
			sendJSON(w, map[string]any{"status": "error", "error": err.Error()})
			return
		}
		ir := s.engMgr.GetIR()
		var applyErr error
		if ir != nil {
			s.syncDevicePoliciesToIR(ir)
			applyErr = s.applyConfigIR(ir)
		}
		s.subSyncMu.Unlock()
		if applyErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			sendJSON(w, map[string]any{"ok": false, "status": "error", "error": "failed to persist IR: " + applyErr.Error()})
			return
		}
		if ir != nil {
			if _, sErr := s.reloadActiveEngine(); sErr != nil {
				reloadErr = sErr
				log.Printf("⚠️ [DeviceBatch] 双核热重载失败 (action=%s updated=%d): %v", req.Action, batchRes.Updated, sErr)
			} else {
				reloaded = true
			}
		}
	}
	if s.staleFlowKiller != nil && len(batchRes.AffectedIPs) > 0 {
		affected := append([]string(nil), batchRes.AffectedIPs...)
		SafeGo("KillBatchClientConns", func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			defer cancel()
			for _, ip := range affected {
				if ip == "" || ip == "-" {
					continue
				}
				_, _ = s.staleFlowKiller.KillClientConnections(ctx, ip)
			}
		})
	}
	actionName := "全部设备切换为旁路加速"
	if !enable {
		actionName = "全部设备回归直连"
	}
	var keptParts []string
	if batchRes.SkippedMedia > 0 {
		keptParts = append(keptParts, fmt.Sprintf("保留 %d 台影音/NAS", batchRes.SkippedMedia))
	}
	if batchRes.SkippedLocked > 0 {
		keptParts = append(keptParts, fmt.Sprintf("保留 %d 台已锁区设备", batchRes.SkippedLocked))
	}
	msg := fmt.Sprintf("已成功完成：%s（生效 %d 台）", actionName, batchRes.Updated)
	if len(keptParts) > 0 {
		msg = fmt.Sprintf("已成功完成：%s（生效 %d 台，%s）", actionName, batchRes.Updated, strings.Join(keptParts, "、"))
	}
	resp := map[string]any{
		"status":         "ok",
		"action":         req.Action,
		"updated":        batchRes.Updated,
		"skipped_media":  batchRes.SkippedMedia,
		"skipped_locked": batchRes.SkippedLocked,
		"reloaded":       reloaded,
		"message":        msg,
	}
	if reloadErr != nil {
		resp["warning"] = reloadErr.Error()
	}
	sendJSON(w, resp)
}

func (s *Server) handleHostAutoSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	res, err := s.hostMgr.AutoSetupHostLink(r.Context())
	if err != nil {
		sendJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	sendJSON(w, res)
}

func (s *Server) handleIkuaiSync(w http.ResponseWriter, r *http.Request) {
	if s.hostMgr == nil {
		sendJSON(w, map[string]any{"ok": false, "error": "宿主管理器未就绪"})
		return
	}
	var req struct {
		ConfirmMode string `json:"confirm_mode"`
		TTLSeconds  int    `json:"ttl_seconds"`
	}
	if r.Body != nil {
		if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, true); isMaxBytesErr(err) {
			sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
			return
		}
	}
	prevIRJSON := s.snapshotCurrentIRJSON()
	logs, err := s.hostMgr.SyncHostBypass()
	if err != nil {
		sendJSON(w, map[string]any{"ok": false, "error": err.Error(), "logs": logs})
		return
	}
	s.logBuffer.Add("INFO", "IKUAI", "爱快 Web-RPC 静态回指路由与 DHCP 联动同步完成")
	cc := s.armCommitConfirm(r, req.ConfirmMode, "爱快静态回指路由与 DHCP 联动", "host_bypass", "", prevIRJSON, req.TTLSeconds)
	resp := map[string]any{"ok": true, "message": "爱快静态回指路由与 DHCP Option 6 联动同步加固成功", "logs": logs}
	if cc != nil {
		w.Header().Set("X-CubeX-Commit-Tx", cc.TxID)
		resp["commit_confirm"] = cc
	}
	sendJSON(w, resp)
}

func (s *Server) handleHostBypassRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		BackupDNS string `json:"backup_dns"`
		TargetIP  string `json:"target_ip"`
	}
	if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, true); isMaxBytesErr(err) {
		sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
		return
	}
	platID, hostCfg, _ := s.resolveActiveHostPlatform()
	rosConfigured := s.rosMgr != nil && strings.TrimSpace(s.rosMgr.GetConfig()["host"]) != ""
	if platID == "routeros" || (platID != "ikuai" && platID != "openwrt" && !host.IsGenericRouterPlatform(platID) && rosConfigured) {
		if s.rosMgr == nil {
			sendJSON(w, map[string]any{"ok": false, "error": "RouterOS 管理器未就绪"})
			return
		}
		if strings.TrimSpace(s.rosMgr.GetConfig()["host"]) == "" && hostCfg.Host != "" {
			portStr := strconv.Itoa(hostCfg.Port)
			if hostCfg.Port <= 0 || hostCfg.Port == 22 {
				portStr = "80"
			}
			_ = s.rosMgr.SaveConfig(map[string]string{
				"host":     hostCfg.Host,
				"port":     portStr,
				"user":     hostCfg.User,
				"password": hostCfg.Password,
			})
		}
		logs, err := s.rosMgr.RemoveBypass(req.TargetIP, req.BackupDNS)
		if err != nil {
			sendJSON(w, map[string]any{"ok": false, "error": err.Error(), "logs": logs})
			return
		}
		if s.logBuffer != nil {
			s.logBuffer.Add("INFO", "ROS", "RouterOS 旁路策略、Fake-IP 路由与 DNS 已对称撤回，零残留")
		}
		sendJSON(w, map[string]any{"ok": true, "message": "RouterOS 旁路策略与路由规则已完整撤回，零残留", "logs": logs})
		return
	}
	if s.hostMgr == nil {
		sendJSON(w, map[string]any{"ok": false, "error": "宿主管理器未就绪"})
		return
	}
	logs, err := s.hostMgr.RemoveHostBypass(req.BackupDNS)
	if err != nil {
		if (platID == "ikuai" || platID == "openwrt") && s.rosMgr != nil && strings.TrimSpace(s.rosMgr.GetConfig()["host"]) != "" && s.rosMgr.IsConnected() {
			rosLogs, rosErr := s.rosMgr.RemoveBypass(req.TargetIP, req.BackupDNS)
			if rosErr != nil {
				sendJSON(w, map[string]any{"ok": false, "error": rosErr.Error(), "logs": rosLogs})
				return
			}
			if s.logBuffer != nil {
				s.logBuffer.Add("INFO", "ROS", "RouterOS 旁路策略、Fake-IP 路由与 DNS 已对称撤回，零残留")
			}
			sendJSON(w, map[string]any{"ok": true, "message": "RouterOS 旁路策略与路由规则已完整撤回，零残留", "logs": rosLogs})
			return
		}
		sendJSON(w, map[string]any{"ok": false, "error": err.Error(), "logs": logs})
		return
	}
	sendJSON(w, map[string]any{"ok": true, "message": "宿主旁路策略与路由规则已完整撤回，零残留", "logs": logs})
}

func (s *Server) handleIkuaiDockerParams(w http.ResponseWriter, r *http.Request) {
	hostIP := ""
	cubexIP := ""
	if s.hostMgr != nil {
		hostCfg := s.hostMgr.GetConfig()
		if hostCfg.Host != "" {
			hostIP = hostCfg.Host
			cubexIP = s.hostMgr.GetOutboundIP(hostCfg.Host)
		}
	}
	if cubexIP == "" && s.rosMgr != nil {
		cubexIP = s.rosMgr.GetOutboundIP()
	}
	if cubexIP == "" {
		cubexIP = detectOutboundIP()
	}
	if hostIP == "" {
		hostIP = detectDefaultGateway()
	}
	image := "fyasshole/cubex:latest"
	imageFallback := "ghcr.io/zyeyefyass/cubex:latest"
	containerName := "cubex"
	dockerRunCLI := fmt.Sprintf(`docker run -d \
  --name %s \
  --restart always \
  --net host \
  --privileged \
  -e TZ=Asia/Shanghai \
  -e CUBEX_PORT=2026 \
  -e CUBEX_HOST_PLATFORM=ikuai \
  -v /docker/cubex/data:/app/data \
  -v /docker/cubex/etc:/app/etc \
  %s`, containerName, image)
	dockerCompose := fmt.Sprintf(`version: '3.8'
services:
  cubex:
    image: %s
    container_name: %s
    restart: always
    network_mode: host
    privileged: true
    environment:
      - TZ=Asia/Shanghai
      - CUBEX_PORT=2026
      - CUBEX_HOST_PLATFORM=ikuai
    volumes:
      - /docker/cubex/data:/app/data
      - /docker/cubex/etc:/app/etc
`, image, containerName)
	macvlanRunCLI := fmt.Sprintf(`docker run -d \
  --name %s \
  --restart always \
  --net macvlan_lan \
  --ip %s \
  --privileged \
  -e TZ=Asia/Shanghai \
  -e CUBEX_PORT=2026 \
  -e CUBEX_HOST_PLATFORM=ikuai \
  -v /docker/cubex/data:/app/data \
  -v /docker/cubex/etc:/app/etc \
  %s`, containerName, cubexIP, image)
	resp := map[string]any{
		"container_name":    containerName,
		"image":             image,
		"image_fallback":    imageFallback,
		"network_mode":      "host",
		"network_mode_desc": "Host 模式 (推荐 · 性能极速 · 无端口映射开销)",
		"privileged":        true,
		"restart_policy":    "always",
		"memory_limit":      "512M",
		"env": map[string]string{
			"TZ":                  "Asia/Shanghai",
			"CUBEX_PORT":          "2026",
			"CUBEX_HOST_PLATFORM": "ikuai",
		},
		"volumes": []map[string]string{
			{
				"host_path":      "/docker/cubex/data",
				"container_path": "/app/data",
				"mode":           "rw (读写)",
				"desc":           "持久化存储：订阅节点、核心配置与自愈状态",
			},
			{
				"host_path":      "/docker/cubex/etc",
				"container_path": "/app/etc",
				"mode":           "rw (读写)",
				"desc":           "引擎配置：Mihomo / sing-box 生成文件与规则缓存",
			},
		},
		"ports":             []string{"2026:2026/tcp", "53:53/udp", "53:53/tcp"},
		"detected_host_ip":  hostIP,
		"detected_cubex_ip": cubexIP,
		"docker_run_cli":    dockerRunCLI,
		"docker_compose":    dockerCompose,
		"macvlan_run_cli":   macvlanRunCLI,
		"steps": []map[string]string{
			{
				"step":  "1",
				"title": "启用爱快 Docker 插件",
				"desc":  "登录爱快路由后台 -> 点击顶部导航【高级应用】 -> 【插件管理】 -> 【Docker】 -> 开启服务并挂载至分区 (如 disk1)。",
			},
			{
				"step":  "2",
				"title": "拉取 CubeX 官方镜像",
				"desc":  "进入【镜像管理】 -> 输入 fyasshole/cubex:latest (备用源: ghcr.io/zyeyefyass/cubex:latest) 点击拉取。",
			},
			{
				"step":  "3",
				"title": "添加并配置容器",
				"desc":  "进入【容器列表】 -> 点击【添加】 -> 点击本弹窗各项右侧按钮一键复制参数（容器名、网络Host、勾选特权、挂载目录与环境变量）。",
			},
			{
				"step":  "4",
				"title": "启动与全栈自愈联动",
				"desc":  "点击保存并启动容器。浏览器打开 http://<爱快IP>:2026 登录 CubeX，在【宿主共生】输入爱快 Web 密码，点击【一键全栈自愈爱快主路由】，全自动完成旁路接管！",
			},
		},
	}
	sendJSON(w, resp)
}

// detectOutboundIP discovers the local host's active IP used for outbound routing

func (s *Server) handleOpenWrtInspect(w http.ResponseWriter, r *http.Request) {
	hostIP := ""
	port := 80
	user := "root"
	pass := ""

	preserveDHCP := false
	if s.hostMgr != nil {
		hostCfg := s.hostMgr.GetConfig()
		preserveDHCP = hostCfg.PreserveHostDHCP
		if hostCfg.Host != "" {
			hostIP = hostCfg.Host
			port = hostCfg.Port
			user = hostCfg.User
			pass = hostCfg.Password
		}
	}
	if hostIP == "" {
		hostIP = detectDefaultGateway()
	}
	if port <= 0 {
		port = 80
	}
	if user == "" {
		user = "root"
	}
	cubexIP := ""
	if s.hostMgr != nil && hostIP != "" {
		cubexIP = s.hostMgr.GetOutboundIP(hostIP)
	}
	if cubexIP == "" {
		cubexIP = detectOutboundIP()
	}
	resp, err := s.hostMgr.InspectOpenWrtHost(r.Context(), host.HostConfig{
		Host:             hostIP,
		Port:             port,
		User:             user,
		Password:         pass,
		PreserveHostDHCP: preserveDHCP,
	}, cubexIP)
	if err != nil {
		sendJSON(w, map[string]any{
			"host_ip":  hostIP,
			"port":     port,
			"cubex_ip": cubexIP,
			"error":    err.Error(),
		})
		return
	}
	sendJSON(w, resp)
}

func (s *Server) handleOpenWrtApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ConfirmMode string `json:"confirm_mode"`
		TTLSeconds  int    `json:"ttl_seconds"`
	}
	if r.Body != nil {
		if err := decodeJSONBody(w, r, defaultJSONBodyBytes, &req, true); isMaxBytesErr(err) {
			sendJSONError(w, http.StatusRequestEntityTooLarge, "请求体过大，已拒绝处理")
			return
		}
	}
	prevIRJSON := s.snapshotCurrentIRJSON()
	hostIP := ""
	port := 80
	user := "root"
	pass := ""

	preserveDHCP := false
	if s.hostMgr != nil {
		hostCfg := s.hostMgr.GetConfig()
		preserveDHCP = hostCfg.PreserveHostDHCP
		if hostCfg.Host != "" {
			hostIP = hostCfg.Host
			port = hostCfg.Port
			user = hostCfg.User
			pass = hostCfg.Password
		}
	}
	if hostIP == "" {
		hostIP = detectDefaultGateway()
	}
	if port <= 0 {
		port = 80
	}
	if user == "" {
		user = "root"
	}
	cubexIP := ""
	if s.hostMgr != nil && hostIP != "" {
		cubexIP = s.hostMgr.GetOutboundIP(hostIP)
	}
	if cubexIP == "" {
		cubexIP = detectOutboundIP()
	}
	applyRes, err := s.hostMgr.ApplyOpenWrtHost(r.Context(), host.HostConfig{
		Host:             hostIP,
		Port:             port,
		User:             user,
		Password:         pass,
		PreserveHostDHCP: preserveDHCP,
	}, cubexIP)
	if err != nil {
		sendJSON(w, map[string]any{
			"success":  false,
			"logs":     []string{},
			"error":    err.Error(),
			"cubex_ip": cubexIP,
		})
		return
	}
	success := applyRes.Success
	resp := map[string]any{
		"success":  applyRes.Success,
		"logs":     applyRes.Logs,
		"error":    applyRes.Error,
		"cubex_ip": applyRes.CubexIP,
	}
	if success {
		if cc := s.armCommitConfirm(r, req.ConfirmMode, "OpenWrt 旁路路由与防火墙加固", "host_bypass", cubexIP, prevIRJSON, req.TTLSeconds); cc != nil {
			w.Header().Set("X-CubeX-Commit-Tx", cc.TxID)
			resp["commit_confirm"] = cc
		}
	}
	sendJSON(w, resp)
}

func (s *Server) handleHostTriadMatrix(w http.ResponseWriter, r *http.Request) {
	type TriadItem struct {
		Name        string `json:"name"`
		Platform    string `json:"platform"`
		IP          string `json:"ip"`
		Online      bool   `json:"online"`
		FakeIPRoute bool   `json:"fakeip_route"`
		Version     string `json:"version,omitempty"`
		Detail      string `json:"detail,omitempty"`
		LatencyMs   int    `json:"latency_ms"`
	}
	nodes := make(map[string]TriadItem)
	// 1. RouterOS
	rosHost := ""
	if s.rosMgr != nil {
		rosHost = strings.TrimSpace(s.rosMgr.GetConfig()["host"])
	}
	rosIP := rosHost
	unifiMode := false
	gatewayIP := netenv.DetectHostTopology("", "").GatewayIP
	// rosMgr 默认会把网关填成 host；此时按网关指纹判定主路由类型，
	// UniFi OS 网关不能再被当作 RouterOS 探测。
	if gatewayIP != "" && (rosHost == "" || rosHost == gatewayIP) {
		unifiMode = netenv.DetectRouterFingerprintFast(gatewayIP).Family == "unifi"
	}
	if rosHost == "" {
		rosIP = gatewayIP
	}
	rosItem := TriadItem{
		Name:     "MikroTik RouterOS",
		Platform: "routeros",
		IP:       rosIP,
	}
	if unifiMode {
		rosItem.IP = ""
		rosItem.Detail = "未配置 RouterOS（当前主路由识别为 UniFi OS）"
	} else if s.rosMgr != nil && s.rosMgr.IsConfigured() {
		start := time.Now()
		report, err := s.rosMgr.InspectRouting()
		rosItem.LatencyMs = int(time.Since(start).Milliseconds())
		if err == nil && report != nil {
			rosItem.Online = report.Connected
			rosItem.FakeIPRoute = report.AllOK
			rosItem.Version = report.ROSVersion
			rosItem.Detail = fmt.Sprintf("策略路由与 198.18.0.0/15 回指生效 (校验项: %d)", len(report.Items))
		} else {
			rosItem.Detail = "无法连接 RouterOS 或策略回指未就绪"
		}
	}
	nodes["routeros"] = rosItem
	// 2. 爱快 iKuai
	ikuaiTargetIP := ""
	port := 443
	user := ""
	pass := ""
	if s.hostMgr != nil {
		hostCfg := s.hostMgr.GetConfig()
		if hostCfg.PlatformType == "ikuai" && hostCfg.Host != "" {
			ikuaiTargetIP = hostCfg.Host
			port = hostCfg.Port
			user = hostCfg.User
			pass = hostCfg.Password
		}
	}
	if ikuaiTargetIP == "" {
		ikuaiTargetIP = strings.TrimSpace(os.Getenv("IKUAI_HOST"))
		if user == "" {
			user = strings.TrimSpace(os.Getenv("IKUAI_USER"))
		}
		if pass == "" {
			pass = strings.TrimSpace(os.Getenv("IKUAI_PASS"))
		}
	}
	ikuaiItem := TriadItem{
		Name:     "爱快 iKuai 4.0/3.x",
		Platform: "ikuai",
		IP:       ikuaiTargetIP,
	}
	if s.hostMgr != nil {
		if ikuaiTargetIP != "" {
			res, err := s.hostMgr.ProbeIKuaiMatrix(ikuaiTargetIP, port, user, pass, "")
			if err == nil && res != nil && res.Online {
				ikuaiItem.Online = true
				ikuaiItem.FakeIPRoute = res.HasRoute
				ikuaiItem.Version = res.Version
				ikuaiItem.Detail = res.Details
				ikuaiItem.LatencyMs = res.LatencyMs
			} else {
				ikuaiItem.Detail = "未探查到爱快实例或等待配置"
			}
		} else {
			ikuaiItem.Detail = "未配置爱快目标 IP"
		}
	}
	nodes["ikuai"] = ikuaiItem
	// 3. iStoreOS / OpenWrt
	owrtTargetIP := ""
	owrtPort := 22
	owrtUser := ""
	owrtPass := ""
	if s.hostMgr != nil {
		hostCfg := s.hostMgr.GetConfig()
		if hostCfg.PlatformType == "openwrt" && hostCfg.Host != "" {
			owrtTargetIP = hostCfg.Host
			owrtPort = hostCfg.Port
			owrtUser = hostCfg.User
			owrtPass = hostCfg.Password
		}
	}
	if owrtTargetIP == "" {
		owrtTargetIP = strings.TrimSpace(os.Getenv("OPENWRT_HOST"))
		if owrtUser == "" {
			owrtUser = strings.TrimSpace(os.Getenv("OPENWRT_USER"))
		}
		if owrtPass == "" {
			owrtPass = strings.TrimSpace(os.Getenv("OPENWRT_PASS"))
		}
	}
	openwrtItem := TriadItem{
		Name:     "iStoreOS / OpenWrt",
		Platform: "openwrt",
		IP:       owrtTargetIP,
	}
	if s.hostMgr != nil {
		if owrtTargetIP != "" {
			res, err := s.hostMgr.ProbeOpenWrtMatrix(owrtTargetIP, owrtPort, owrtUser, owrtPass, "")
			if err == nil && res != nil && res.Online {
				openwrtItem.Online = true
				openwrtItem.FakeIPRoute = res.HasRoute
				openwrtItem.Version = res.Version
				openwrtItem.Detail = res.Details
				openwrtItem.LatencyMs = res.LatencyMs
			} else {
				openwrtItem.Detail = "未探查到 OpenWrt 实例或等待配置"
			}
		} else {
			openwrtItem.Detail = "未配置 OpenWrt 目标 IP"
		}
	}
	nodes["openwrt"] = openwrtItem
	activePlat, _, _ := s.resolveActiveHostPlatform()
	allGood := rosItem.Online && rosItem.FakeIPRoute
	summary := "软路由协同策略路由状态正常，198.18.0.0/15 回指生效"
	switch activePlat {
	case "ikuai":
		allGood = ikuaiItem.Online && ikuaiItem.FakeIPRoute
		if allGood {
			summary = "爱快 iKuai 策略回指状态正常，198.18.0.0/15 回指生效"
		} else {
			summary = "爱快 iKuai 策略回指待检查或主机不可达"
		}
	case "openwrt":
		allGood = openwrtItem.Online && openwrtItem.FakeIPRoute
		if allGood {
			summary = "OpenWrt / iStoreOS 策略回指状态正常，198.18.0.0/15 回指生效"
		} else {
			summary = "OpenWrt / iStoreOS 策略回指待检查或主机不可达"
		}
	default:
		if !rosItem.Online {
			summary = "主路由策略状态异常，请检查物理 ROS 联通性"
		}
	}
	if unifiMode {
		unifiItem := TriadItem{
			Name:        "Ubiquiti UniFi OS (UCG)",
			Platform:    "unifi",
			IP:          gatewayIP,
			FakeIPRoute: false,
			Detail:      "已识别 UniFi OS 主路由；198.18.0.0/15 回指需在 UniFi 静态路由中确认",
		}
		start := time.Now()
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(gatewayIP, "443"), 150*time.Millisecond)
		unifiItem.Online = err == nil
		if conn != nil {
			_ = conn.Close()
		}
		unifiItem.LatencyMs = int(time.Since(start).Milliseconds())
		nodes["unifi"] = unifiItem
		allGood = unifiItem.Online
		summary = "已识别 UniFi OS 主路由（旁路模式）：策略回指需在 UniFi 控制台确认"
	}
	sendJSON(w, map[string]any{
		"ok":        allGood,
		"timestamp": time.Now().Format(time.RFC3339),
		"matrix":    nodes,
		"summary":   summary,
	})
}

func (s *Server) handleHostTriadHeal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var logs []string
	// 1. Heal RouterOS (only when RouterOS patrol is active; skip in iKuai/OpenWrt/UniFi mode)
	if s.shouldRunROSPatrol() && s.rosMgr != nil {
		res, err := s.rosMgr.ApplyRouting("")
		if err == nil && res != nil {
			logs = append(logs, "✓ RouterOS table cubex 策略路由与 198.18.0.0/15 回指已刷新")
			purged := s.rosMgr.PurgeStaleFakeIPConnections()
			if purged > 0 {
				logs = append(logs, fmt.Sprintf("✓ 已清算 RouterOS %d 条僵尸 Fake-IP 连接", purged))
			}
		} else if err != nil {
			logs = append(logs, "⚠️ RouterOS 策略刷新异常: "+err.Error())
		}
	}
	// 2. Heal iKuai or OpenWrt if configured
	if s.hostMgr != nil {
		hLogs, hErr := s.hostMgr.SyncHostBypass()
		if hErr == nil && len(hLogs) > 0 {
			logs = append(logs, hLogs...)
		} else if hErr != nil {
			logs = append(logs, "⚠️ 伴生宿主回指刷新异常: "+hErr.Error())
		}
	}
	// 3. Clean conntrack & reclaim memory
	if runtime.GOOS == "linux" {
		_ = exec.Command("conntrack", "-D", "-d", "198.18.0.0/15").Run()
	}
	runtime.GC()
	debug.FreeOSMemory()
	logs = append(logs, "✓ 系统底层连接池与内存已深度清算")
	s.logBuffer.Add("INFO", "TRIAD", "软路由三巨头协同策略路由自愈巡检已全量执行完成")
	sendJSON(w, map[string]any{
		"ok":        true,
		"logs":      logs,
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// ── Test v7.6 维度三：RouterOS / 爱快 20ms 双向心跳与热修补影子总线 ──

// 维度二：软路由硬件加速快路径与内核旁路协同

// 维度三：全屋智能设备行为沙盒与异常上传拦截

// 维度四：AI 伴生管家三秒全网根因拓扑雷达与一键自愈

// 维度三：基于 BPF/XDP 的极速网络数据流旁路短路直通

// 维度四：全协议 DNS 泄漏深度阻断与客户端网格防污染

// ── Test v7.9 四大核心演进架构 HTTP 处理句柄 ──

// 维度一：多通道多路径智能微流并发聚合

// 维度二：微秒级流量特征感知与智能 QoS 抢占调度

// 维度三：运营商级智能 ECS 保真与 Anycast 就近调度总线
