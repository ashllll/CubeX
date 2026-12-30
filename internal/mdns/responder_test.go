package mdns

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
)

func buildTestQuery(hostname string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[4:6], 1) // QDCOUNT=1
	for _, part := range []string{"cubex", "local"} {
		pkt = append(pkt, byte(len(part)))
		pkt = append(pkt, part...)
	}
	pkt = append(pkt, 0x00)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dnsClassIN)
	return append(pkt, tail...)
}

func TestParseQuestionAndBuildAResponse(t *testing.T) {
	q := buildTestQuery("cubex.local", dnsTypeA)
	name, qtype, ok := ParseQuestion(q)
	if !ok || name != "cubex.local" || qtype != dnsTypeA {
		t.Fatalf("ParseQuestion mismatch: ok=%v name=%q qtype=%d", ok, name, qtype)
	}

	resp, err := BuildAResponse("cubex.local", net.ParseIP("192.168.50.2"), 120)
	if err != nil {
		t.Fatalf("BuildAResponse failed: %v", err)
	}
	if len(resp) < 30 {
		t.Fatalf("response packet too short: %d", len(resp))
	}
	// Last 4 bytes must be the IPv4 address 192.168.50.2
	gotIP := net.IP(resp[len(resp)-4:]).String()
	if gotIP != "192.168.50.2" {
		t.Fatalf("expected response IPv4 192.168.50.2, got %s", gotIP)
	}
	// Response must not parse as a query
	if _, _, isQuery := ParseQuestion(resp); isQuery {
		t.Fatalf("response packet must not be treated as query")
	}

	// Reject invalid/loopback/Fake-IP
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "198.18.0.1", "198.19.1.1"} {
		if _, err := BuildAResponse("cubex.local", net.ParseIP(bad), 120); err == nil {
			t.Fatalf("expected error for disallowed IP %s", bad)
		}
	}
}

func TestResponderStatusDefaultsToPort2026(t *testing.T) {
	r := NewResponder("", 2026, func() string { return "192.168.31.8" })
	st := r.Status()
	if st.Hostname != "cubex.local" || st.BoundIP != "192.168.31.8" || st.AccessURL != "http://cubex.local:2026" {
		t.Fatalf("unexpected mDNS status: %+v", st)
	}
}

func TestResponder_ServeLoopDoesNotClobberReplacedConn(t *testing.T) {
	oldConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	newConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = oldConn.Close()
		t.Fatal(err)
	}
	defer newConn.Close()

	r := NewResponder("cubex.local", 2026, func() string { return "192.0.2.10" })
	r.mu.Lock()
	r.conn = newConn
	r.running = true
	r.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.serveLoop(ctx, oldConn, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
	_ = oldConn.Close()

	r.mu.RLock()
	stillRunning := r.running
	r.mu.RUnlock()
	if !stillRunning {
		t.Fatal("exiting old serveLoop must not clear r.running when a newer conn is active")
	}
}
