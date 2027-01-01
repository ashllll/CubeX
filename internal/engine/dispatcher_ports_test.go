package engine

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/compiler"
)

// The external cores cannot inherit our listeners. Keep their ports out of
// the kernel's automatic allocations even during classic stop/start and rollback.
func dispatcherTestRange(t *testing.T) (int, int) {
	t.Helper()
	low, high := 49152, 65535 // IANA dynamic range
	if runtime.GOOS == "linux" {
		raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Sscan(string(raw), &low, &high); err != nil || low < 1 || high < low || high > 65535 {
			t.Fatalf("invalid ephemeral port range %q", raw)
		}
	}
	const first = 1024
	if 65535-high >= 1024 {
		return max(first, high+1), 65535
	}
	if low-first >= 3 {
		return first, low - 1
	}
	if 65535-high >= 3 {
		return high + 1, 65535
	}
	t.Fatalf("no three unprivileged ports outside ephemeral range %d..%d", low, high)
	return 0, 0
}

func isDispatcherSlotPort(port int) bool {
	for _, name := range []string{"a", "b"} {
		s := compiler.DefaultSlotOptions(name)
		if port == s.DNSPort || port == s.MixedPort || port == s.ClashAPIPort {
			return true
		}
	}
	return false
}

// The wildcard TCP and UDP probes must cover non-loopback listeners, too.
// Only retry selection on a busy candidate, never a core launch or assertion.
func holdTestPort(t *testing.T) (int, func()) {
	t.Helper()
	first, last := dispatcherTestRange(t)
	n := last - first + 1
	start := rand.IntN(n)
	for i := 0; i < min(n, 128); i++ {
		port := first + (start+i)%n
		if isDispatcherSlotPort(port) {
			continue
		}
		release, err := bindTestPort(t, port)
		if errors.Is(err, syscall.EADDRINUSE) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		return port, release
	}
	t.Fatalf("cannot reserve dispatcher port in %d..%d", first, last)
	return 0, nil
}

func bindTestPort(t *testing.T, port int) (func(), error) {
	// Claim the number before probing so a second test process cannot even
	// briefly take it while a real core restarts or rolls back.
	var claim *net.UnixConn
	var err error
	if runtime.GOOS == "linux" {
		claim, err = claimTestPort(port)
		if err != nil {
			return nil, err
		}
	}
	udp, tcp, err := listenDNSPair(&net.UDPAddr{Port: port}, net.Listen)
	if err != nil {
		if claim != nil {
			claim.Close()
		}
		return nil, err
	}
	if claim != nil {
		t.Cleanup(func() { claim.Close() })
	}
	// Darwin permits a specific TCP bind beside a wildcard listener.
	var loop net.Listener
	if runtime.GOOS == "darwin" {
		loop, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			tcp.Close()
			udp.Close()
			return nil, err
		}
	}
	release := func() {
		if loop != nil {
			loop.Close()
		}
		tcp.Close()
		udp.Close()
	}
	t.Cleanup(release)
	return release, nil
}

func claimTestPort(port int) (*net.UnixConn, error) {
	return net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: fmt.Sprintf("@cubex-test-port-%d", port)})
}

func holdDispatcherPorts(t *testing.T) (int, int, int, func()) {
	t.Helper()
	dns, releaseDNS := holdTestPort(t)
	mixed, releaseMixed := holdTestPort(t)
	clash, releaseClash := holdTestPort(t)
	return dns, mixed, clash, func() { releaseClash(); releaseMixed(); releaseDNS() }
}

func reserveDispatcherPorts(t *testing.T) (int, int, int) {
	t.Helper()
	dns, mixed, clash, release := holdDispatcherPorts(t)
	release()
	return dns, mixed, clash
}

func TestDispatcherPortHandoff(t *testing.T) {
	dns, mixed, clash, release := holdDispatcherPorts(t)
	for _, p := range []int{dns, mixed, clash} {
		if isDispatcherSlotPort(p) {
			t.Fatalf("reserved internal slot port %d", p)
		}
		addr := fmt.Sprintf("127.0.0.1:%d", p)
		if ln, err := net.Listen("tcp4", addr); err == nil {
			ln.Close()
			t.Fatalf("TCP %s was not reserved", addr)
		} else if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
		if ln, err := net.ListenPacket("udp4", addr); err == nil {
			ln.Close()
			t.Fatalf("UDP %s was not reserved", addr)
		} else if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	release()
	d := NewFrontDispatcher()
	defer d.Close()
	if err := d.StartWithAddrs(fmt.Sprintf("0.0.0.0:%d", dns), fmt.Sprintf("0.0.0.0:%d", mixed), fmt.Sprintf("127.0.0.1:%d", clash)); err != nil {
		t.Fatal(err)
	}
}
