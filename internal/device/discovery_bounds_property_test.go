package device

import (
	"fmt"
	"math/rand"
	"testing"
)

// 随机主机拓扑规模下，GetDevices 始终受 maxDiscoveredHosts 封顶（含 /proc/net/arp 与活跃链路合入）。
func TestPropertyGetDevicesBoundedByMaxDiscoveredHosts(t *testing.T) {
	rng := rand.New(rand.NewSource(20261218))
	for iter := 0; iter < 8; iter++ {
		n := rng.Intn(700)
		mgr := NewManager(t.TempDir(), nil, "http://127.0.0.1:19090")
		mgr.SetHostClientFetcher(func() []HostRouterDevice {
			out := make([]HostRouterDevice, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, HostRouterDevice{
					IP:     fmt.Sprintf("10.%d.%d.%d", 100+i/60000, (i/250)%250, i%250+1),
					MAC:    fmt.Sprintf("AA:BB:CC:DD:%02X:%02X", (i/256)%256, i%256),
					Source: "OpenWrt 主路由",
					Online: true,
				})
			}
			return out
		})
		got := mgr.GetDevices()
		if len(got) > maxDiscoveredHosts {
			t.Fatalf("iter=%d fetcher=%d returned %d devices, exceeds cap %d", iter, n, len(got), maxDiscoveredHosts)
		}
		if n > 0 && len(got) == 0 {
			t.Fatalf("iter=%d fetcher=%d unexpectedly returned 0 devices", iter, n)
		}
	}
}
