package main

import (
	"net"
	"testing"
)

func TestPanelHandoff(t *testing.T) {
	original, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	for _, addr := range []string{"127.0.0.1:0", "0.0.0.0:" + portOf(t, original), original.Addr().String()} {
		f, err := original.(*net.TCPListener).File()
		if err != nil {
			t.Fatal(err)
		}
		ln, err := inheritedListener(f, addr)
		if addr != original.Addr().String() {
			if err == nil {
				ln.Close()
				t.Fatalf("unexpected handoff to %s", addr)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if err := original.Close(); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
}

func portOf(t *testing.T, ln net.Listener) string {
	t.Helper()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}
