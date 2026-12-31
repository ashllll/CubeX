package host

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type linuxLinkAdapter struct{}

func (a *linuxLinkAdapter) Platform() string { return "linux" }

func (a *linuxLinkAdapter) Probe(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (map[string]any, *HostInfo, error) {
	_ = ctx
	cfg := req.Config
	info := req.Baseline
	if info == nil {
		info = &HostInfo{PlatformID: "linux", OSName: "Linux Host"}
	}
	client := req.SSHClient
	if client == nil {
		var err error
		client, err = deps.DialSSH(cfg)
		if err != nil {
			return nil, info, err
		}
		defer client.Close()
	}
	info.Connected = true
	// 0. RouterOS Probing & Telemetry
	if session, err := client.NewSession(); err == nil {
		var out bytes.Buffer
		session.Stdout = &out
		session.Stderr = &out
		_ = session.Run("/system/resource/print")
		session.Close()
		outStr := out.String()
		if strings.Contains(outStr, "platform: MikroTik") || strings.Contains(outStr, "architecture-name:") || strings.Contains(outStr, "version:") {
			info.OSName = "MikroTik RouterOS"
			info.PlatformID = "routeros"
			info.IPForward = true
			info.FirewallConfigured = true
			var totalMemNum, freeMemNum float64
			for _, line := range strings.Split(outStr, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "version:") {
					ver := strings.TrimSpace(strings.TrimPrefix(line, "version:"))
					info.KernelVersion = ver
					info.OSName = fmt.Sprintf("MikroTik RouterOS %s", ver)
				}
				if strings.HasPrefix(line, "architecture-name:") {
					info.Arch = strings.TrimSpace(strings.TrimPrefix(line, "architecture-name:"))
				}
				if strings.HasPrefix(line, "board-name:") {
					info.HostName = strings.TrimSpace(strings.TrimPrefix(line, "board-name:"))
				}
				if strings.HasPrefix(line, "cpu-count:") {
					cStr := strings.TrimSpace(strings.TrimPrefix(line, "cpu-count:"))
					info.CPUCores, _ = strconv.Atoi(cStr)
				}
				if strings.HasPrefix(line, "cpu-load:") {
					info.CPULoad = strings.TrimSpace(strings.TrimPrefix(line, "cpu-load:"))
				}
				if strings.HasPrefix(line, "total-memory:") {
					info.MemoryTotal = strings.TrimSpace(strings.TrimPrefix(line, "total-memory:"))
					if strings.HasSuffix(info.MemoryTotal, "MiB") {
						totalMemNum, _ = strconv.ParseFloat(strings.TrimSuffix(info.MemoryTotal, "MiB"), 64)
					}
				}
				if strings.HasPrefix(line, "free-memory:") {
					freeStr := strings.TrimSpace(strings.TrimPrefix(line, "free-memory:"))
					if strings.HasSuffix(freeStr, "MiB") {
						freeMemNum, _ = strconv.ParseFloat(strings.TrimSuffix(freeStr, "MiB"), 64)
					}
				}
				if strings.HasPrefix(line, "uptime:") {
					info.Uptime = strings.TrimSpace(strings.TrimPrefix(line, "uptime:"))
				}
			}
			if totalMemNum > 0 && freeMemNum > 0 {
				used := totalMemNum - freeMemNum
				info.MemoryUsed = fmt.Sprintf("%.0fMiB", used)
			}
			if info.CPUCores == 0 {
				info.CPUCores = 1
			}
			return nil, info, nil
		}
	}
	// 1. Check OS release
	if session, err := client.NewSession(); err == nil {
		var out bytes.Buffer
		session.Stdout = &out
		_ = session.Run("cat /etc/issue 2>/dev/null; cat /etc/os-release 2>/dev/null; uname -r")
		session.Close()
		info.OSName, info.PlatformID = parseOSRelease(out.String())
	}
	// 2. Check Kernel & Arch & Hostname
	if session, err := client.NewSession(); err == nil {
		var out bytes.Buffer
		session.Stdout = &out
		_ = session.Run("uname -r; uname -m; hostname")
		session.Close()
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) >= 1 {
			info.KernelVersion = strings.TrimSpace(lines[0])
		}
		if len(lines) >= 2 {
			info.Arch = strings.TrimSpace(lines[1])
		}
		if len(lines) >= 3 {
			info.HostName = strings.TrimSpace(lines[2])
		}
	}
	// 3. Check uptime
	if session, err := client.NewSession(); err == nil {
		var out bytes.Buffer
		session.Stdout = &out
		_ = session.Run("uptime -p 2>/dev/null || cat /proc/uptime")
		session.Close()
		info.Uptime = strings.TrimSpace(out.String())
	}
	// 4. Check IP Forward
	if session, err := client.NewSession(); err == nil {
		var out bytes.Buffer
		session.Stdout = &out
		_ = session.Run("cat /proc/sys/net/ipv4/ip_forward")
		session.Close()
		info.IPForward = strings.TrimSpace(out.String()) == "1"
	}
	// 6. Check Firewall iptables rule for active panel port TCP
	panelPort := activePanelPort()
	if session, err := client.NewSession(); err == nil {
		var out bytes.Buffer
		session.Stdout = &out
		_ = session.Run(wrapSudo(fmt.Sprintf("iptables -L INPUT -n 2>/dev/null | grep -E 'dpt:%d\\b'", panelPort), cfg.User, cfg.Password))
		session.Close()
		info.FirewallConfigured = strings.Contains(out.String(), fmt.Sprintf("dpt:%d", panelPort))
	}
	return nil, info, nil
}

func (a *linuxLinkAdapter) ProbeSSH(ctx context.Context, cfg HostConfig, client *ssh.Client, deps HostLinkDeps) (map[string]any, *HostInfo, error) {
	_ = ctx
	_ = deps
	// 1. Try RouterOS CLI first
	session, err := client.NewSession()
	if err == nil {
		var b bytes.Buffer
		session.Stdout = &b
		session.Stderr = &b
		rErr := session.Run("/system/resource/print")
		session.Close()
		outStr := b.String()
		if rErr == nil && (strings.Contains(outStr, "platform: MikroTik") || strings.Contains(outStr, "version:") || strings.Contains(outStr, "uptime:")) {
			ver, arch, cores, load, memUsed, memTotal := parseROSResourcePrint(outStr)
			res := map[string]any{
				"ok":                  true,
				"connected":           true,
				"os_pretty":           fmt.Sprintf("MikroTik RouterOS %s", ver),
				"os_name":             "MikroTik RouterOS",
				"arch":                arch,
				"platform_id":         "routeros",
				"ip_forward":          true,
				"kernel":              ver,
				"cpu_cores":           cores,
				"cpu_load":            load,
				"memory_used":         memUsed,
				"memory_total":        memTotal,
				"firewall_configured": true,
			}
			info := &HostInfo{
				Connected:          true,
				OSName:             fmt.Sprintf("MikroTik RouterOS %s", ver),
				PlatformID:         "routeros",
				KernelVersion:      ver,
				Arch:               arch,
				IPForward:          true,
				FirewallConfigured: true,
				CPUCores:           cores,
				CPULoad:            load,
				MemoryUsed:         memUsed,
				MemoryTotal:        memTotal,
				LinkedGateway:      fmt.Sprintf("MikroTik RouterOS %s", ver),
			}
			return res, info, nil
		}
	}
	// 2. Linux OS probing fallback
	session2, err := client.NewSession()
	if err != nil {
		return map[string]any{
			"ok":        true,
			"connected": true,
			"os_name":   "Linux Host",
			"arch":      "unknown",
		}, nil, nil
	}
	defer session2.Close()
	var b2 bytes.Buffer
	session2.Stdout = &b2
	_ = session2.Run("cat /etc/issue 2>/dev/null; cat /etc/os-release 2>/dev/null; uname -r; uname -m; echo IP_FWD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)")
	osName, platID := parseOSRelease(b2.String())
	arch := "amd64"
	ipForward := false
	for _, l := range strings.Split(b2.String(), "\n") {
		l = strings.TrimSpace(l)
		if l == "x86_64" || l == "aarch64" || l == "arm64" {
			arch = l
		} else if l == "IP_FWD=1" {
			ipForward = true
		}
	}
	return map[string]any{
		"ok":          true,
		"connected":   true,
		"os_pretty":   osName,
		"os_name":     osName,
		"platform_id": platID,
		"arch":        arch,
		"ip_forward":  ipForward,
	}, nil, nil
}

func activePanelPort() int {
	if raw := strings.TrimSpace(os.Getenv("CUBEX_PORT")); raw != "" {
		if p, err := strconv.Atoi(raw); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 2026
}

func (a *linuxLinkAdapter) Apply(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	_ = ctx
	cfg := req.Config
	panelPort := activePanelPort()
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "strict" {
		mode = "permissive"
	}
	res := &FirewallResult{Success: false, Logs: []string{}}
	var commands []struct {
		desc string
		cmd  string
	}
	if mode == "permissive" {
		commands = append(commands,
			struct {
				desc string
				cmd  string
			}{"开启并持久化 Linux 内核 IPv4 转发与反非对称参数 (兼容 Debian 13 sysctl.d)", "sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0 2>/dev/null || sysctl -w net.ipv4.ip_forward=1; mkdir -p /etc/sysctl.d && printf 'net.ipv4.ip_forward=1\\nnet.ipv4.conf.all.rp_filter=2\\nnet.ipv4.conf.default.rp_filter=2\\nnet.ipv4.conf.all.send_redirects=0\\nnet.ipv4.conf.default.send_redirects=0\\n' > /etc/sysctl.d/99-cubex.conf && ([ ! -f /etc/sysctl.conf ] || grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf)"},
			struct {
				desc string
				cmd  string
			}{"开启全网卡转发 (conf.all.forwarding)", "sysctl -w net.ipv4.conf.all.forwarding=1 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"放行 FORWARD 转发链默认策略 (ACCEPT)", "iptables -P FORWARD ACCEPT"},
			struct {
				desc string
				cmd  string
			}{"置顶放行 FORWARD 数据链", "iptables -C FORWARD -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -j ACCEPT"},
			struct {
				desc string
				cmd  string
			}{"前置 PREROUTING 内网直连白名单 (降低 Linux/飞牛单臂 CPU 消耗)", "iptables -t mangle -C PREROUTING -d 10.0.0.0/8 -j RETURN 2>/dev/null || iptables -t mangle -I PREROUTING 1 -d 10.0.0.0/8 -j RETURN 2>/dev/null || true; iptables -t mangle -C PREROUTING -d 172.16.0.0/12 -j RETURN 2>/dev/null || iptables -t mangle -I PREROUTING 2 -d 172.16.0.0/12 -j RETURN 2>/dev/null || true; iptables -t mangle -C PREROUTING -d 192.168.0.0/16 -j RETURN 2>/dev/null || iptables -t mangle -I PREROUTING 3 -d 192.168.0.0/16 -j RETURN 2>/dev/null || true; iptables -t mangle -C PREROUTING -d 127.0.0.0/8 -j RETURN 2>/dev/null || iptables -t mangle -I PREROUTING 4 -d 127.0.0.0/8 -j RETURN 2>/dev/null || true; iptables -t mangle -C PREROUTING -d 224.0.0.0/4 -j RETURN 2>/dev/null || iptables -t mangle -I PREROUTING 5 -d 224.0.0.0/4 -j RETURN 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{fmt.Sprintf("放行 CubeX Web 面板 TCP %d 端口", panelPort), fmt.Sprintf("iptables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport %d -j ACCEPT", panelPort, panelPort)},
			struct {
				desc string
				cmd  string
			}{"注入 TCP MSS Clamping (消除 IP 分片黑洞与丢包，降低首包延迟)", "iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"},
			struct {
				desc string
				cmd  string
			}{"开启 Linux 内核 TCP Fast Open (0 RTT 握手加速)", "sysctl -w net.ipv4.tcp_fastopen=3 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"启用 FQ 队列调度 (防抖动与排队延迟优化)", "sysctl -w net.core.default_qdisc=fq 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"千兆/2.5G 内核 Socket 缓冲区与并发连接队列调优", "sysctl -w net.core.rmem_max=67108864 2>/dev/null || true; sysctl -w net.core.wmem_max=67108864 2>/dev/null || true; sysctl -w net.core.rmem_default=262144 2>/dev/null || true; sysctl -w net.core.wmem_default=262144 2>/dev/null || true; sysctl -w net.core.netdev_max_backlog=100000 2>/dev/null || true; sysctl -w net.core.somaxconn=65535 2>/dev/null || true; sysctl -w net.ipv4.tcp_rmem=\"4096 87380 67108864\" 2>/dev/null || true; sysctl -w net.ipv4.tcp_wmem=\"4096 65536 67108864\" 2>/dev/null || true; sysctl -w net.ipv4.tcp_tw_reuse=1 2>/dev/null || true; sysctl -w net.ipv4.tcp_fin_timeout=15 2>/dev/null || true; sysctl -w net.ipv4.ip_local_port_range=\"1024 65535\" 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"动态激活网卡硬件分段卸载与接收合并 (GRO/GSO/TSO)", "IFACE=$(ip route show default 2>/dev/null | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && ethtool -K \"$IFACE\" gro on gso on tso on rx on tx on 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"IPv6 DNS 泄露与硬编码防逃逸 (仅拦截外发 53/853 端口，放行公网合法 IPv6 流量)", "ip6tables -D FORWARD -d 2000::/3 -j REJECT 2>/dev/null || true; ip6tables -C FORWARD -p udp --dport 53 -j REJECT 2>/dev/null || ip6tables -A FORWARD -p udp --dport 53 -j REJECT 2>/dev/null || true; ip6tables -C FORWARD -p tcp --dport 53 -j REJECT 2>/dev/null || ip6tables -A FORWARD -p tcp --dport 53 -j REJECT 2>/dev/null || true; ip6tables -C FORWARD -p tcp --dport 853 -j REJECT 2>/dev/null || ip6tables -A FORWARD -p tcp --dport 853 -j REJECT 2>/dev/null || true; ip6tables -C FORWARD -p udp --dport 853 -j REJECT 2>/dev/null || ip6tables -A FORWARD -p udp --dport 853 -j REJECT 2>/dev/null || true;"},
		)
		// Clean up any legacy rules from iptables
		commands = append(commands,
			struct {
				desc string
				cmd  string
			}{"清理历史遗留冗余端口与伪装规则", "iptables -D INPUT -p udp --dport 13231 -j ACCEPT 2>/dev/null || true; iptables -D INPUT -p udp --dport 51820 -j ACCEPT 2>/dev/null || true; iptables -t nat -D POSTROUTING -s 10.88.0.0/24 ! -o wg+ -j MASQUERADE 2>/dev/null || true; iptables -D FORWARD -s 10.88.0.0/24 -j ACCEPT 2>/dev/null || true; iptables -D FORWARD -d 10.88.0.0/24 -j ACCEPT 2>/dev/null || true; ip link delete wg0 2>/dev/null || true; ip link delete cubex-wg 2>/dev/null || true"},
		)
	} else {
		// Strict mode
		commands = append(commands,
			struct {
				desc string
				cmd  string
			}{"开启并持久化 Linux 内核 IPv4 转发与反非对称参数 (兼容 Debian 13 sysctl.d)", "sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0 2>/dev/null || sysctl -w net.ipv4.ip_forward=1; mkdir -p /etc/sysctl.d && printf 'net.ipv4.ip_forward=1\\nnet.ipv4.conf.all.rp_filter=2\\nnet.ipv4.conf.default.rp_filter=2\\nnet.ipv4.conf.all.send_redirects=0\\nnet.ipv4.conf.default.send_redirects=0\\n' > /etc/sysctl.d/99-cubex.conf && ([ ! -f /etc/sysctl.conf ] || grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf)"},
			struct {
				desc string
				cmd  string
			}{"设置 FORWARD 链默认策略为 DROP (最小特权)", "iptables -P FORWARD DROP"},
			struct {
				desc string
				cmd  string
			}{"放行 ESTABLISHED,RELATED 状态跟踪连接", "iptables -C FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -C FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -m state --state RELATED,ESTABLISHED -j ACCEPT"},
			struct {
				desc string
				cmd  string
			}{"放行 RFC1918 私网与 Fake-IP (198.18.0.0/15) 转发", "iptables -C FORWARD -s 192.168.0.0/16 -d 192.168.0.0/16 -j ACCEPT 2>/dev/null || iptables -I FORWARD 2 -s 192.168.0.0/16 -d 192.168.0.0/16 -j ACCEPT; iptables -C FORWARD -s 10.0.0.0/8 -d 10.0.0.0/8 -j ACCEPT 2>/dev/null || iptables -I FORWARD 3 -s 10.0.0.0/8 -d 10.0.0.0/8 -j ACCEPT; iptables -C FORWARD -s 172.16.0.0/12 -d 172.16.0.0/12 -j ACCEPT 2>/dev/null || iptables -I FORWARD 4 -s 172.16.0.0/12 -d 172.16.0.0/12 -j ACCEPT; iptables -C FORWARD -d 198.18.0.0/15 -j ACCEPT 2>/dev/null || iptables -I FORWARD 5 -d 198.18.0.0/15 -j ACCEPT; iptables -C FORWARD -s 198.18.0.0/15 -j ACCEPT 2>/dev/null || iptables -I FORWARD 6 -s 198.18.0.0/15 -j ACCEPT"},
			struct {
				desc string
				cmd  string
			}{fmt.Sprintf("放行 CubeX Web 面板 TCP %d 端口", panelPort), fmt.Sprintf("iptables -C INPUT -p tcp --dport %d -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport %d -j ACCEPT", panelPort, panelPort)},
			struct {
				desc string
				cmd  string
			}{"注入 TCP MSS Clamping (消除 IP 分片黑洞与丢包，降低首包延迟)", "iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"},
			struct {
				desc string
				cmd  string
			}{"开启 Linux 内核 TCP Fast Open (0 RTT 握手加速)", "sysctl -w net.ipv4.tcp_fastopen=3 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"启用 FQ 队列调度 (防抖动与排队延迟优化)", "sysctl -w net.core.default_qdisc=fq 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"千兆/2.5G 内核 Socket 缓冲区与并发连接队列调优", "sysctl -w net.core.rmem_max=67108864 2>/dev/null || true; sysctl -w net.core.wmem_max=67108864 2>/dev/null || true; sysctl -w net.core.rmem_default=262144 2>/dev/null || true; sysctl -w net.core.wmem_default=262144 2>/dev/null || true; sysctl -w net.core.netdev_max_backlog=100000 2>/dev/null || true; sysctl -w net.core.somaxconn=65535 2>/dev/null || true; sysctl -w net.ipv4.tcp_rmem=\"4096 87380 67108864\" 2>/dev/null || true; sysctl -w net.ipv4.tcp_wmem=\"4096 65536 67108864\" 2>/dev/null || true; sysctl -w net.ipv4.tcp_tw_reuse=1 2>/dev/null || true; sysctl -w net.ipv4.tcp_fin_timeout=15 2>/dev/null || true; sysctl -w net.ipv4.ip_local_port_range=\"1024 65535\" 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"动态激活网卡硬件分段卸载与接收合并 (GRO/GSO/TSO)", "IFACE=$(ip route show default 2>/dev/null | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && ethtool -K \"$IFACE\" gro on gso on tso on rx on tx on 2>/dev/null || true"},
			struct {
				desc string
				cmd  string
			}{"IPv6 DNS 泄露与硬编码防逃逸 (仅拦截外发 53/853 端口，放行公网合法 IPv6 流量)", "ip6tables -D FORWARD -d 2000::/3 -j REJECT 2>/dev/null || true; ip6tables -C FORWARD -p udp --dport 53 -j REJECT 2>/dev/null || ip6tables -A FORWARD -p udp --dport 53 -j REJECT 2>/dev/null || true; ip6tables -C FORWARD -p tcp --dport 53 -j REJECT 2>/dev/null || ip6tables -A FORWARD -p tcp --dport 53 -j REJECT 2>/dev/null || true; ip6tables -C FORWARD -p tcp --dport 853 -j REJECT 2>/dev/null || ip6tables -A FORWARD -p tcp --dport 853 -j REJECT 2>/dev/null || true; ip6tables -C FORWARD -p udp --dport 853 -j REJECT 2>/dev/null || ip6tables -A FORWARD -p udp --dport 853 -j REJECT 2>/dev/null || true;"},
		)
		// Clean up any legacy rules from iptables
		commands = append(commands,
			struct {
				desc string
				cmd  string
			}{"清理历史遗留冗余端口与伪装规则", "iptables -D INPUT -p udp --dport 13231 -j ACCEPT 2>/dev/null || true; iptables -D INPUT -p udp --dport 51820 -j ACCEPT 2>/dev/null || true; iptables -t nat -D POSTROUTING -s 10.88.0.0/24 ! -o wg+ -j MASQUERADE 2>/dev/null || true; iptables -D FORWARD -s 10.88.0.0/24 -j ACCEPT 2>/dev/null || true; iptables -D FORWARD -d 10.88.0.0/24 -j ACCEPT 2>/dev/null || true; ip link delete wg0 2>/dev/null || true; ip link delete cubex-wg 2>/dev/null || true"},
		)
	}
	var client *ssh.Client
	var err error
	failedCount := 0
	if cfg.Host != "" {
		client, err = deps.DialSSH(cfg)
		if err != nil {
			return nil, fmt.Errorf("无法连接 Linux / 飞牛宿主机 SSH (%s): %w", cfg.Host, err)
		}
	} else {
		if runtime.GOOS == "linux" {
			// Local execution fallback is ONLY allowed when no remote host is configured.
			for _, item := range commands {
				out, runErr := exec.Command("sh", "-c", item.cmd).CombinedOutput()
				if runErr != nil {
					failedCount++
					res.Logs = append(res.Logs, fmt.Sprintf("⚠️ %s: %s (%v)", item.desc, strings.TrimSpace(string(out)), runErr))
				} else {
					res.Logs = append(res.Logs, fmt.Sprintf("✅ (本地网络环境) %s 已生效", item.desc))
				}
			}
			res.Success = failedCount < len(commands)
			if !res.Success {
				res.Logs = append(res.Logs, "Linux / 飞牛宿主防火墙规则全部执行失败，请检查权限或内核模块。")
			} else if failedCount > 0 {
				res.Logs = append(res.Logs, fmt.Sprintf("Linux / 飞牛宿主防火墙校准完成（%d 项告警）。", failedCount))
			} else {
				res.Logs = append(res.Logs, "Linux / 飞牛宿主防火墙转发与放行规则已校准生效。")
			}
			return res, nil
		}
		return nil, fmt.Errorf("请先在【宿主共生凭据】中填入 Linux / 飞牛宿主的 SSH 地址与凭据")
	}
	defer client.Close()
	for _, item := range commands {
		session, err := client.NewSession()
		if err != nil {
			failedCount++
			res.Logs = append(res.Logs, fmt.Sprintf("❌ %s 失败: %v", item.desc, err))
			continue
		}
		var out bytes.Buffer
		session.Stdout = &out
		session.Stderr = &out
		cmdToRun := wrapSudo(item.cmd, cfg.User, cfg.Password)
		runErr := runSSHSessionWithTimeout(session, cmdToRun, 25*time.Second)
		session.Close()
		if runErr != nil {
			failedCount++
			if strings.Contains(out.String(), "syntax error") {
				return nil, fmt.Errorf("检测到目标设备为 RouterOS CLI 环境，不支持 Linux iptables 指令。请直接使用【一键巡检 ROS 配置及全量重新配置】！")
			}
			res.Logs = append(res.Logs, fmt.Sprintf("⚠️ %s: %s (%v)", item.desc, strings.TrimSpace(out.String()), runErr))
		} else {
			res.Logs = append(res.Logs, fmt.Sprintf("✅ %s 已就绪", item.desc))
		}
	}
	// Try persisting rules atomically with bounded timeout
	if session, err := client.NewSession(); err == nil {
		persistCmd := "if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save; elif command -v iptables-save >/dev/null 2>&1; then _tmp=$(mktemp /etc/iptables.rules.XXXXXX) && iptables-save > \"$_tmp\" && mv -f \"$_tmp\" /etc/iptables.rules || rm -f \"$_tmp\"; fi"
		_ = runSSHSessionWithTimeout(session, wrapSudo(persistCmd, cfg.User, cfg.Password), 15*time.Second)
		session.Close()
	}
	res.Success = failedCount < len(commands)
	if !res.Success {
		res.Logs = append(res.Logs, "Linux / 飞牛宿主防火墙规则全部执行失败，请检查 SSH 权限与 sudo 配置。")
	} else if failedCount > 0 {
		res.Logs = append(res.Logs, fmt.Sprintf("Linux / 飞牛宿主防火墙校准完成（%d 项告警）。", failedCount))
	} else {
		res.Logs = append(res.Logs, "Linux / 飞牛宿主防火墙转发与放行规则已校准生效。")
	}
	_ = panelPort
	return res, nil
}

func (a *linuxLinkAdapter) Sync(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	res, err := a.Apply(ctx, req, deps)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, nil
	}
	return res.Logs, nil
}

func (a *linuxLinkAdapter) Withdraw(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) ([]string, error) {
	_ = ctx
	_ = req
	_ = deps
	return []string{"Linux 宿主防火墙规则为宿主基线能力，无需撤回旁路路由"}, nil
}

func (a *linuxLinkAdapter) Rollback(ctx context.Context, req HostLinkRequest, deps HostLinkDeps) (*FirewallResult, error) {
	_ = ctx
	_ = req
	_ = deps
	return &FirewallResult{Success: true, Logs: []string{"Linux 宿主基线规则无独立回滚快照，保持当前已校准规则"}}, nil
}
