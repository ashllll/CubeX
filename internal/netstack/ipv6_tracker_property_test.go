package netstack

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"
)

// 属性：任意顺序的同前缀删除/重新加入抖动（RA 续租、地址刷新）都不能重复触发 PD-Shift 回调；
// 初始发现只触发一次，避免误自愈事件风暴。
func TestPropertySamePrefixChurnFiresAtMostOnce(t *testing.T) {
	check := func(seed int64) bool {
		var fired atomic.Int32
		tracker := newIPv6PrefixTracker(15*time.Millisecond, func(IPv6AddressEvent) {
			fired.Add(1)
		})
		defer tracker.Close()

		u := uint64(seed)
		ip := net.ParseIP(fmt.Sprintf("2409:8a70:2a9:%x::%x", 0x1640+u%3, 1+u%255))
		evt := IPv6AddressEvent{IP: ip, PrefixLen: 64, Interface: "wan0"}
		if !tracker.HandleEvent(evt) {
			return false
		}
		deadline := time.Now().Add(250 * time.Millisecond)
		for fired.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if fired.Load() != 1 {
			return false
		}

		steps := 2 + int((u>>3)%6)
		for i := 0; i < steps; i++ {
			cur := evt
			cur.IsDeleted = ((u >> uint(i%16)) & 1) == 1
			tracker.HandleEvent(cur)
			if i%3 == 0 {
				time.Sleep(2 * time.Millisecond)
			}
		}
		// Finish with an active same-prefix address so pending debounce is a NEW event.
		tracker.HandleEvent(evt)
		time.Sleep(35 * time.Millisecond)
		return fired.Load() == 1
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 8}); err != nil {
		t.Fatal(err)
	}
}
