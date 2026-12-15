package host

import (
	"context"
	"strings"

	"github.com/zyeyefyass/CubeX/internal/ikuai"
	"github.com/zyeyefyass/CubeX/internal/openwrt"
)

// ProbeIKuaiDeployLink is the deployer-facing iKuai probe through the host-link adapter.
func ProbeIKuaiDeployLink(_ context.Context, cfg ikuai.Config, cubexIP string) (string, bool, bool, error) {
	cli := (&ikuaiLinkAdapter{}).newClient(HostConfig{Host: cfg.Host, Port: cfg.Port, User: cfg.User, Password: cfg.Password}, cfg.Port)
	if err := cli.Login(); err != nil {
		return "", false, false, err
	}
	ver := "iKuai"
	if stat, err := cli.GetSysStat(); err == nil && stat != nil {
		ver = stat.Version
		if ver == "" {
			ver = stat.SysName
		}
		if ver == "" {
			ver = "iKuai"
		}
	}
	if strings.TrimSpace(cubexIP) == "" {
		return ver, false, false, nil
	}
	hasRoute, hasDNS, _, _ := cli.InspectRouting(cubexIP)
	return ver, hasRoute, hasDNS, nil
}

// ApplyIKuaiDeployLink applies iKuai symbiosis through the host-link adapter.
func ApplyIKuaiDeployLink(_ context.Context, cfg ikuai.Config, cubexIP string) ([]string, error) {
	cli := (&ikuaiLinkAdapter{}).newClient(HostConfig{Host: cfg.Host, Port: cfg.Port, User: cfg.User, Password: cfg.Password}, cfg.Port)
	if err := cli.Login(); err != nil {
		return nil, err
	}
	var allLogs []string
	bypassLogs, err := cli.ApplyBypass(cubexIP)
	allLogs = append(allLogs, bypassLogs...)
	if err != nil {
		return allLogs, err
	}
	lanIf := cli.DetectLANInterface(cubexIP)
	if mwLogs, mwErr := cli.ApplyMultiWANExemption(cubexIP, lanIf); mwErr == nil {
		allLogs = append(allLogs, mwLogs...)
	}
	if optLogs, optErr := cli.ApplyDHCPOption6(cubexIP, lanIf); optErr == nil {
		allLogs = append(allLogs, optLogs...)
	}
	return allLogs, nil
}

// RemoveIKuaiDeployLink withdraws iKuai symbiosis through the host-link adapter.
func RemoveIKuaiDeployLink(_ context.Context, cfg ikuai.Config, cubexIP, fallbackDNS string) ([]string, error) {
	cli := (&ikuaiLinkAdapter{}).newClient(HostConfig{Host: cfg.Host, Port: cfg.Port, User: cfg.User, Password: cfg.Password}, cfg.Port)
	if err := cli.Login(); err != nil {
		return nil, err
	}
	return cli.RemoveBypass(cubexIP, fallbackDNS)
}

// ProbeOpenWrtDeployLink probes OpenWrt through the host-link adapter.
func ProbeOpenWrtDeployLink(_ context.Context, cfg openwrt.Config) (*openwrt.SystemInfo, error) {
	return (&openwrtLinkAdapter{}).newClient(HostConfig{Host: cfg.Host, Port: cfg.Port, User: cfg.User, Password: cfg.Password}, cfg.Port).Probe()
}

// ApplyOpenWrtDeployLink applies OpenWrt symbiosis through the host-link adapter.
func ApplyOpenWrtDeployLink(_ context.Context, cfg openwrt.Config, cubexIP string, enableIPv6 bool) ([]string, error) {
	cli := (&openwrtLinkAdapter{}).newClient(HostConfig{Host: cfg.Host, Port: cfg.Port, User: cfg.User, Password: cfg.Password}, cfg.Port)
	var all []string
	bypassLogs, err := cli.ApplyBypass(cubexIP)
	all = append(all, bypassLogs...)
	if err != nil {
		return all, err
	}
	if fwLogs, fwErr := cli.ApplyFirewall(); fwErr == nil {
		all = append(all, fwLogs...)
	}
	if enableIPv6 {
		if v6Logs, v6Err := cli.ApplyIPv6Hardening(); v6Err == nil {
			all = append(all, v6Logs...)
		}
	}
	return all, nil
}

// RemoveOpenWrtDeployLink withdraws OpenWrt symbiosis through the host-link adapter.
func RemoveOpenWrtDeployLink(_ context.Context, cfg openwrt.Config, fallbackDNS string) ([]string, error) {
	return (&openwrtLinkAdapter{}).newClient(HostConfig{Host: cfg.Host, Port: cfg.Port, User: cfg.User, Password: cfg.Password}, cfg.Port).RemoveBypass(fallbackDNS)
}
