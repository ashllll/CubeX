package host

import (
	"net"
	"strconv"
	"sync"
	"testing"
	"testing/quick"
	"time"
)

// 属性：任意次数读取 GetHostInfoCached 都必须返回非空主机信息并在有界时间内完成，
// 配置变更/缓存失效后也不能退化为阻塞探测。
func TestPropertyCachedHostInfoAlwaysBoundedNonNil(t *testing.T) {
	m := NewManager(t.TempDir())

	check := func(seed int64) bool {
		u := uint64(seed)
		if err := m.SaveConfig(HostConfig{Host: "", Port: 22, User: "root"}); err != nil {
			return false
		}
		n := 1 + int(u%5)
		for i := 0; i < n; i++ {
			start := time.Now()
			info, _ := m.GetHostInfoCached()
			if info == nil || time.Since(start) > 500*time.Millisecond {
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 10}); err != nil {
		t.Fatal(err)
	}
}

// 属性：已配置的宿主路由器挂死时，任意次数 GetHostInfoCached 都必须有界返回非空信息，
// 保持后台单飞刷新，不因请求堆积而阻塞。
func TestPropertyCachedHostInfoBoundedOnHungRouter(t *testing.T) {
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
				buf := make([]byte, 256)
				for {
					if _, err := c.Read(buf); err != nil {
						_ = c.Close()
						return
					}
				}
			}(c)
		}
	}()
	defer func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	m := NewManager(t.TempDir())
	if err := m.SaveConfig(HostConfig{
		Enabled: true, Host: host, Port: port, User: "root", Password: "x", PlatformType: "linux",
	}); err != nil {
		t.Fatal(err)
	}

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 1 + int(u%3)
		for i := 0; i < n; i++ {
			start := time.Now()
			info, _ := m.GetHostInfoCached()
			if info == nil || time.Since(start) > 500*time.Millisecond {
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 3}); err != nil {
		t.Fatal(err)
	}
}

// 属性：当已配置的宿主 SSH 目标挂死时，GetCachedHostInfo 作为纯缓存读取，
// 任意次数调用都必须立即返回且绝不能同步发起 SSH 连接。
func TestPropertyCachedHostInfoNeverPerformsBlockingSSH(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				buf := make([]byte, 256)
				for {
					if _, err := c.Read(buf); err != nil {
						_ = c.Close()
						return
					}
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	m := NewManager(t.TempDir())
	if err := m.SaveConfig(HostConfig{
		Enabled: true, Host: host, Port: port, User: "root", Password: "x", PlatformType: "linux",
	}); err != nil {
		t.Fatal(err)
	}

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 1 + int(u%4)
		for i := 0; i < n; i++ {
			done := make(chan *HostInfo, 1)
			start := time.Now()
			go func() { done <- m.GetCachedHostInfo() }()
			select {
			case got := <-done:
				if got != nil || time.Since(start) > 200*time.Millisecond {
					return false
				}
			case <-time.After(300 * time.Millisecond):
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 5}); err != nil {
		t.Fatal(err)
	}
}
