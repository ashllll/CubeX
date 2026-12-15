package ros

import (
	"testing"
	"testing/quick"
	"time"
)

// 属性：未配置/未启用 RouterOS 时，任意次数的只读缓存调用都必须立即返回非空结果且不阻塞。
func TestPropertyUnconfiguredReadCachesNeverBlock(t *testing.T) {
	mgr := NewManager(t.TempDir())
	defer mgr.Close()
	if err := mgr.SaveConfig(map[string]string{"host": "", "port": "80", "user": "", "password": ""}); err != nil {
		t.Fatal(err)
	}

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 1 + int(u%6)
		for i := 0; i < n; i++ {
			start := time.Now()
			var nonNil bool
			if (u+uint64(i))%2 == 0 {
				nonNil = mgr.GetOverview() != nil
			} else {
				info, _ := mgr.GetRouterHardwareInfo()
				nonNil = info != nil
			}
			if !nonNil || time.Since(start) > 500*time.Millisecond {
				return false
			}
			if mgr.IsConnectedCached() {
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 20}); err != nil {
		t.Fatal(err)
	}
}

// 属性：路由器连接挂死时，任意次数/顺序的 GetOverview 与 GetRouterHardwareInfo 只读调用
// 都必须在有界时间内返回非空结果，不能串行吃满网络超时。
func TestPropertyReadCachesBoundedOnHungRouter(t *testing.T) {
	host, port, cleanup := newHungRouterListener(t)
	defer cleanup()

	mgr := NewManager(t.TempDir())
	defer mgr.Close()
	if err := mgr.SaveConfig(map[string]string{
		"host": host, "port": port, "user": "admin", "password": "x",
	}); err != nil {
		t.Fatal(err)
	}

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 1 + int(u%4)
		for i := 0; i < n; i++ {
			start := time.Now()
			var nonNil bool
			if (u+uint64(i))%2 == 0 {
				nonNil = mgr.GetOverview() != nil
			} else {
				info, _ := mgr.GetRouterHardwareInfo()
				nonNil = info != nil
			}
			if !nonNil || time.Since(start) > 500*time.Millisecond {
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 4}); err != nil {
		t.Fatal(err)
	}
}

// 属性：无论快速探测预算如何变化，挂死路由器的修正版探测都必须受预算约束；
// 防止回归为串行等待多个 3s/15s 网络超时。
func TestPropertyBoundedProbeRespectsBudget(t *testing.T) {
	host, port, cleanup := newHungRouterListener(t)
	defer cleanup()

	mgr := NewManager(t.TempDir())
	defer mgr.Close()
	if err := mgr.SaveConfig(map[string]string{
		"host": host, "port": port, "user": "admin", "password": "x",
	}); err != nil {
		t.Fatal(err)
	}

	check := func(seed uint16) bool {
		budget := time.Duration(10+int(seed%40)) * time.Millisecond
		start := time.Now()
		conn, ver := mgr.device.probeROSConnection(budget, false, budget)
		elapsed := time.Since(start)
		return !conn && ver == "" && elapsed <= budget+300*time.Millisecond
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 5}); err != nil {
		t.Fatal(err)
	}
}
