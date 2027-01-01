package engine

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestDispatcherPortsStayOutsideLinuxEphemeralRange(t *testing.T) {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		t.Fatal(err)
	}
	var low, high int
	if _, err := fmt.Sscan(string(raw), &low, &high); err != nil {
		t.Fatal(err)
	}
	for range 32 {
		dns, mixed, clash := reserveDispatcherPorts(t)
		for _, port := range []int{dns, mixed, clash} {
			if low <= port && port <= high {
				t.Fatalf("dispatcher port %d can be auto-assigned during handover (%d..%d)", port, low, high)
			}
		}
	}
}

func TestDispatcherClaimSurvivesHandoff(t *testing.T) {
	var port int
	t.Run("owner", func(t *testing.T) {
		var release func()
		port, release = holdTestPort(t)
		release()
		other, err := bindTestPort(t, port)
		if err == nil {
			other()
			t.Fatal("concurrent test claimed port during handoff")
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	})
	claim, err := claimTestPort(port)
	if err != nil {
		t.Fatalf("leaked port claim: %v", err)
	}
	claim.Close()
}
