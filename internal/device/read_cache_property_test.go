package device

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"testing/quick"
	"time"

	"github.com/zyeyefyass/CubeX/internal/ros"
)

// 属性：RouterOS 已配置但路由器挂死时，任意次数 GetDevices 都必须有界返回（跳过 3 次远程 15s 超时），
// 不能阻塞设备列表读接口。
func TestPropertyGetDevicesSkipsHungRouterRemoteQueries(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	rosMgr := ros.NewManager(t.TempDir())
	defer rosMgr.Close()
	if err := rosMgr.SaveConfig(map[string]string{
		"host": host, "port": strconv.Itoa(port), "user": "admin", "password": "x",
	}); err != nil {
		t.Fatal(err)
	}

	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"connections":[]}`))
	}))
	defer clashSrv.Close()
	mgr := NewManager(t.TempDir(), rosMgr, clashSrv.URL)

	check := func(seed int64) bool {
		u := uint64(seed)
		n := 1 + int(u%3)
		for i := 0; i < n; i++ {
			done := make(chan struct{}, 1)
			start := time.Now()
			go func() {
				_ = mgr.GetDevices()
				done <- struct{}{}
			}()
			select {
			case <-done:
				if time.Since(start) > 500*time.Millisecond {
					return false
				}
			case <-time.After(800 * time.Millisecond):
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 4}); err != nil {
		t.Fatal(err)
	}
}
