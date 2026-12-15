package engine

import (
	"fmt"
	"strings"
	"testing"
	"testing/quick"
)

// 属性：任意数量/组合的 sing-box 正常 INFO 流量日志（含 TUN 连接）都不能污染 LastCoreError；
// 真正的 ERROR 行仍必须被记录，避免修复把错误识别一并过滤掉。
func TestPropertyRoutineEngineInfoNeverPollutesLastCoreError(t *testing.T) {
	templates := []func(uint64) string{
		func(u uint64) string {
			return fmt.Sprintf("+0800 2026-12-15 INFO [%d 0ms] inbound/tun[tun-in]: inbound connection to 198.19.%d.%d:%d", u, u%255, (u/7)%255, 1+u%65535)
		},
		func(u uint64) string {
			return fmt.Sprintf("+0800 INFO [%d 0ms] inbound/direct[dns-in]: inbound connection from 192.168.20.%d:%d", u, u%255, u%65535)
		},
		func(u uint64) string {
			return fmt.Sprintf("+0800 INFO [%d 0ms] outbound/anytls[node-%d]: outbound connection to host-%d.example.com:443", u, u%97, u%13)
		},
		func(u uint64) string {
			return fmt.Sprintf("%02d:%02d:%02d INFO [%d] clash-api: restful api listening at 0.0.0.0:%d", u%24, u%60, u%60, u, 1024+u%60000)
		},
		func(u uint64) string {
			return fmt.Sprintf("+0800 INFO [%d 0ms] dns: optimistic A api-%d.example.com. 1 IN A 198.19.0.%d", u, u%200, u%255)
		},
	}

	check := func(seed int64) bool {
		mgr := &Manager{}
		u := uint64(seed)
		n := 1 + int(u%5)
		for i := 0; i < n; i++ {
			line := templates[(u+uint64(i))%uint64(len(templates))](u*31 + uint64(i))
			mgr.captureCoreOutput("stderr", line)
			if got := mgr.GetEngineFaultStatus().LastCoreError; got != "" {
				return false
			}
		}
		errLine := fmt.Sprintf("+0800 ERROR [%d] connection upload handshake: dial tcp 203.0.113.%d:443: i/o timeout", u, u%255)
		mgr.captureCoreOutput("stderr", errLine)
		got := mgr.GetEngineFaultStatus().LastCoreError
		return strings.Contains(got, "ERROR") && strings.Contains(got, "timeout")
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}
