package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/dataplane"
)

func TestWANConnectivityRejectsUDPOnlyEndpoint(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if probeWANConnectivity(udp.LocalAddr().String(), 100*time.Millisecond) {
		t.Fatal("UDP socket setup must not imply WAN reachability")
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	if !probeWANConnectivity(tcp.Addr().String(), 100*time.Millisecond) {
		t.Fatal("completed TCP handshake rejected")
	}
}

func TestFailOpenRecoveryRequiresStableHealth(t *testing.T) {
	// A fake nft executable prevents any host firewall or route commands.
	commandDir := t.TempDir()
	t.Setenv("PATH", commandDir)
	mockNft := "#!/bin/sh\nif [ \"$1\" = -j ] && [ \"$3\" = tables ]; then echo '{\"nftables\":[]}'; else exit 1; fi\n"
	if err := os.WriteFile(filepath.Join(commandDir, "nft"), []byte(mockNft), 0700); err != nil {
		t.Fatal(err)
	}
	ctrl := dataplane.NewFailOpenController(nil)
	srv := &Server{failOpenCtrl: ctrl}
	if err := ctrl.TriggerFailOpen(context.Background(), "fault"); err == nil {
		t.Fatal("expected missing backend")
	}
	snap := &DataplaneHealthSnapshot{Healthy: true, CoreAlive: true, ClashAPI: true, TunReady: true, DNSSentinel: true, SuccessStreak: 2}
	srv.restoreFailOpenIfHealthy(context.Background(), snap)
	if ctrl.GetStatusReport().LastError == "" {
		t.Fatal("cleared failure before stable recovery")
	}
	snap.SuccessStreak = 3
	snap.DNSSentinel = false
	srv.restoreFailOpenIfHealthy(context.Background(), snap)
	if ctrl.GetStatusReport().LastError == "" {
		t.Fatal("cleared failure despite unavailable DNS")
	}
	snap.DNSSentinel = true
	srv.restoreFailOpenIfHealthy(context.Background(), snap)
	if ctrl.GetStatusReport().LastError != "" {
		t.Fatal("recovered health did not clear failure")
	}
}

func TestGatewayReachabilityDistinguishesUnknown(t *testing.T) {
	for _, tc := range []struct {
		err              error
		reachable, known bool
	}{
		{nil, true, true},
		{fmt.Errorf("dial: %w", syscall.ECONNREFUSED), true, true},
		{fmt.Errorf("dial: %w", syscall.ENETUNREACH), false, true},
		{fmt.Errorf("dial: %w", syscall.EHOSTUNREACH), false, true},
		{fmt.Errorf("dial: %w", syscall.ETIMEDOUT), false, false},
	} {
		reachable, known := gatewayReachability(tc.err)
		if reachable != tc.reachable || known != tc.known {
			t.Errorf("%v: got (%v,%v), want (%v,%v)", tc.err, reachable, known, tc.reachable, tc.known)
		}
	}
}
