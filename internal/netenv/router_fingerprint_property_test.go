package netenv

import (
	"net"
	"sync"
	"testing"
	"testing/quick"
	"time"
)

func startHungGatewayTarget(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func(c net.Conn) {
				buf := make([]byte, 512)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	cleanup := func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}
	return ln.Addr().String(), cleanup
}

// 属性：给定任意探测预算，挂死主路由的 HTTP 指纹探测都必须遵守预算及时返回失败，
// 不得被无界网络等待拖死。
func TestPropertyProbeGatewayHTTPRespectsBudget(t *testing.T) {
	addr, cleanup := startHungGatewayTarget(t)
	defer cleanup()

	check := func(seed uint16) bool {
		budget := time.Duration(10+int(seed%40)) * time.Millisecond
		start := time.Now()
		_, _, _, _, _, ok := probeGatewayHTTPWithBudget(addr, budget)
		elapsed := time.Since(start)
		if ok {
			return false
		}
		return elapsed <= budget+300*time.Millisecond
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 5}); err != nil {
		t.Fatal(err)
	}
}

// 属性：任意多次快速指纹读取遇到挂死网关都必须有界返回，结果携带请求网关 IP，不能阻塞。
func TestPropertyFastFingerprintBoundedOnHungGateway(t *testing.T) {
	addr, cleanup := startHungGatewayTarget(t)
	defer cleanup()

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 1 + int(u%2)
		for i := 0; i < n; i++ {
			start := time.Now()
			fp := DetectRouterFingerprintFast(addr)
			if fp.GatewayIP != addr || time.Since(start) > 500*time.Millisecond {
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 3}); err != nil {
		t.Fatal(err)
	}
}
