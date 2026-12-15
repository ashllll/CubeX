package host

import (
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestGetHostInfoCachedBoundedWhenRouterHung(t *testing.T) {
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

	start := time.Now()
	info, _ := m.GetHostInfoCached()
	first := time.Since(start)
	if info == nil {
		t.Fatal("GetHostInfoCached returned nil")
	}
	if first > 500*time.Millisecond {
		t.Fatalf("GetHostInfoCached blocked %v with hung router", first)
	}

	start = time.Now()
	for i := 0; i < 5; i++ {
		info, _ := m.GetHostInfoCached()
		if info == nil {
			t.Fatal("GetHostInfoCached returned nil on repeat")
		}
	}
	repeat := time.Since(start)
	if repeat > 300*time.Millisecond {
		t.Fatalf("repeated GetHostInfoCached took %v", repeat)
	}
	t.Logf("first=%v repeat5=%v", first, repeat)
}
