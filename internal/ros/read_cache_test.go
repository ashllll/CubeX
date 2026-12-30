package ros

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

type hungRouterListener struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func newHungRouterListener(t *testing.T) (string, string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &hungRouterListener{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.mu.Lock()
			h.conns = append(h.conns, c)
			h.mu.Unlock()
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
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	cleanup := func() {
		_ = ln.Close()
		h.mu.Lock()
		for _, c := range h.conns {
			_ = c.Close()
		}
		h.mu.Unlock()
	}
	return host, port, cleanup
}

func TestReadCachesStayBoundedWhenRouterHung(t *testing.T) {
	t.Setenv("PATH", "")
	host, port, cleanup := newHungRouterListener(t)
	defer cleanup()

	mgr := NewManager(t.TempDir())
	defer mgr.Close()
	if err := mgr.SaveConfig(map[string]string{
		"host": host, "port": port, "user": "admin", "password": "x",
	}); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	ov := mgr.GetOverview()
	ovDur := time.Since(start)
	if ov == nil {
		t.Fatal("GetOverview returned nil")
	}
	if ovDur > 1500*time.Millisecond {
		t.Fatalf("GetOverview blocked %v with hung router", ovDur)
	}

	start = time.Now()
	info, _ := mgr.GetRouterHardwareInfo()
	hwDur := time.Since(start)
	if info == nil {
		t.Fatal("GetRouterHardwareInfo returned nil")
	}
	if hwDur > 1500*time.Millisecond {
		t.Fatalf("GetRouterHardwareInfo blocked %v with hung router", hwDur)
	}

	start = time.Now()
	for i := 0; i < 5; i++ {
		_ = mgr.GetOverview()
		_, _ = mgr.GetRouterHardwareInfo()
	}
	if repeatDur := time.Since(start); repeatDur > 800*time.Millisecond {
		t.Fatalf("repeated cached reads took %v", repeatDur)
	}
	t.Logf("GetOverview=%v GetRouterHardwareInfo=%v repeats=%v", ovDur, hwDur, time.Since(start))
}

func TestReadCachesReflectMockRouter(t *testing.T) {
	t.Setenv("PATH", "")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/system/resource" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"7.25.2","board-name":"x86"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(t.TempDir())
	defer mgr.Close()
	if err := mgr.SaveConfig(map[string]string{
		"host": host, "port": port, "user": "tester", "password": "secret",
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		ov := mgr.GetOverview()
		if ov["ros_connected"] == true {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected cached overview to detect live mock router, got ros_connected=%v", ov["ros_connected"])
		}
		time.Sleep(20 * time.Millisecond)
	}
}
