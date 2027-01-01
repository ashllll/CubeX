package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func buildTestDNSQuery(txID uint16) []byte {
	pkt := make([]byte, 0, 32)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	pkt = append(pkt, hdr...)
	pkt = append(pkt, 9)
	pkt = append(pkt, []byte("localhost")...)
	pkt = append(pkt, 0, 0, 1, 0, 1)
	return pkt
}

func startDelayedMockUDPResponder(
	t *testing.T,
	delayFn func(txID uint16) time.Duration,
	onReceived func(txID uint16),
) (string, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("delayed mock udp listen: %v", err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			txID := binary.BigEndian.Uint16(pkt[0:2])
			if onReceived != nil {
				onReceived(txID)
			}
			delay := time.Duration(0)
			if delayFn != nil {
				delay = delayFn(txID)
			}
			wg.Add(1)
			go func(req []byte, dst *net.UDPAddr, d time.Duration) {
				defer wg.Done()
				if d > 0 {
					timer := time.NewTimer(d)
					defer timer.Stop()
					select {
					case <-stop:
						return
					case <-timer.C:
					}
				}
				resp := make([]byte, len(req))
				copy(resp, req)
				binary.BigEndian.PutUint16(resp[2:4], 0x8180)
				_, _ = conn.WriteToUDP(resp, dst)
			}(pkt, addr, delay)
		}
	}()
	return conn.LocalAddr().String(), func() {
		close(stop)
		_ = conn.Close()
		wg.Wait()
	}
}

func sendDNSQueryExpectID(addr string, txID uint16, timeout time.Duration) error {
	resp, err := exchangeUDPOnce(addr, buildTestDNSQuery(txID), timeout)
	if err != nil {
		return err
	}
	if len(resp) < 12 {
		return fmt.Errorf("short DNS response (%d bytes)", len(resp))
	}
	if gotID := binary.BigEndian.Uint16(resp[0:2]); gotID != txID {
		return fmt.Errorf("txID mismatch: got 0x%04x want 0x%04x", gotID, txID)
	}
	if binary.BigEndian.Uint16(resp[2:4])&0x8000 == 0 {
		return fmt.Errorf("DNS QR flag not set")
	}
	return nil
}

// REV-55: Missing DNS UDP or TCP socket must not match configured addrs and must be repaired on retry.
func TestFrontDispatcher_MissingDNSTCPOrUDPDetectedAndRepaired(t *testing.T) {
	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	clashAddr := fmt.Sprintf("127.0.0.1:%d", clashPort)

	disp := NewFrontDispatcher()
	if err := disp.StartWithAddrs(dnsAddr, mixedAddr, clashAddr); err != nil {
		t.Fatalf("StartWithAddrs failed: %v", err)
	}
	defer disp.Close()

	// Case 1: DNS TCP listener lost while DNS UDP, Mixed, and Clash remain alive.
	disp.mu.Lock()
	lostTCP := disp.dnsTCPList
	disp.dnsTCPList = nil
	disp.mu.Unlock()
	if lostTCP != nil {
		_ = lostTCP.Close()
	}

	if disp.MatchesConfiguredAddrs(dnsAddr, mixedAddr, clashAddr) {
		t.Fatal("expected MatchesConfiguredAddrs=false when DNS TCP listener is missing")
	}
	if dLocal, mLocal, cLocal := disp.LocalAddrs(); dLocal != "" || mLocal == "" || cLocal == "" {
		t.Fatalf("expected empty DNS LocalAddr when DNS TCP is missing, got dns=%q mixed=%q clash=%q", dLocal, mLocal, cLocal)
	}
	if dCfg, mCfg, cCfg := disp.ConfiguredAddrs(); dCfg != "" || mCfg != mixedAddr || cCfg != clashAddr {
		t.Fatalf("expected empty DNS ConfiguredAddr when DNS TCP is missing, got dns=%q mixed=%q clash=%q", dCfg, mCfg, cCfg)
	}

	// Retry with the exact same configuration must rebind DNS instead of skipping it.
	if err := disp.RebindListeners(dnsAddr, mixedAddr, clashAddr); err != nil {
		t.Fatalf("RebindListeners repair failed: %v", err)
	}
	if !disp.MatchesConfiguredAddrs(dnsAddr, mixedAddr, clashAddr) {
		t.Fatal("expected MatchesConfiguredAddrs=true after repairing missing DNS TCP listener")
	}

	c, err := net.DialTimeout("tcp", dnsAddr, time.Second)
	if err != nil {
		t.Fatalf("repaired DNS TCP listener not accepting connections: %v", err)
	}
	_ = c.Close()

	// Case 2: DNS UDP socket lost while DNS TCP, Mixed, and Clash remain alive.
	disp.mu.Lock()
	lostSess := disp.dnsUDPSess
	disp.dnsUDPConn = nil
	disp.dnsUDPSess = nil
	disp.mu.Unlock()
	if lostSess != nil {
		lostSess.beginRetire()
		lostSess.drainAndClose(nil)
	}

	if disp.MatchesConfiguredAddrs(dnsAddr, mixedAddr, clashAddr) {
		t.Fatal("expected MatchesConfiguredAddrs=false when DNS UDP listener is missing")
	}
	if err := disp.RebindListeners(dnsAddr, mixedAddr, clashAddr); err != nil {
		t.Fatalf("RebindListeners UDP repair failed: %v", err)
	}
	if !disp.MatchesConfiguredAddrs(dnsAddr, mixedAddr, clashAddr) {
		t.Fatal("expected MatchesConfiguredAddrs=true after repairing missing DNS UDP listener")
	}
}

// REV-55: When same-port DNS rebind and DNS rollback both fail while Mixed and Clash stay alive,
// the concrete rollback error must propagate, surviving listeners must stay up, MatchesConfiguredAddrs
// must report false (degraded), and retrying the same config must rebind DNS instead of skipping it.
func TestFrontDispatcher_SamePortDNSRollbackFailurePropagatesErrorAndKeepsOtherListeners(t *testing.T) {
	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	dnsLoopback := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	dnsWildcard := fmt.Sprintf("0.0.0.0:%d", dnsPort)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	clashAddr := fmt.Sprintf("127.0.0.1:%d", clashPort)

	dnsUpstream, closeDNSUp := startMockUDPResponder(t, 'D')
	defer closeDNSUp()
	mixedUpstream, closeMixedUp := startMockTCPServer(t, 'M')
	defer closeMixedUp()
	clashUpstream, closeClashUp := startMockTCPServer(t, 'C')
	defer closeClashUp()

	disp := NewFrontDispatcher()
	if err := disp.StartWithAddrs(dnsLoopback, mixedAddr, clashAddr); err != nil {
		t.Fatalf("StartWithAddrs failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams(dnsUpstream, mixedUpstream, clashUpstream)

	var failDNSBind atomic.Bool
	failDNSBind.Store(true)
	disp.mu.Lock()
	disp.listenUDPFunc = func(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
		if failDNSBind.Load() && laddr != nil && laddr.Port == dnsPort {
			if laddr.IP != nil && laddr.IP.Equal(net.IPv4zero) {
				return nil, errors.New("injected wildcard dns bind failure")
			}
			return nil, errors.New("injected loopback dns rollback failure")
		}
		return net.ListenUDP(network, laddr)
	}
	disp.mu.Unlock()

	err := disp.RebindListeners(dnsWildcard, mixedAddr, clashAddr)
	if err == nil {
		t.Fatal("expected same-port DNS rebind error")
	}
	if !strings.Contains(err.Error(), "injected wildcard dns bind failure") ||
		!strings.Contains(err.Error(), "dns rollback failed: injected loopback dns rollback failure") {
		t.Fatalf("expected both primary and rollback errors, got: %v", err)
	}

	if !disp.IsStarted() {
		t.Fatal("expected dispatcher to remain started while Mixed and Clash listeners survive")
	}
	if disp.MatchesConfiguredAddrs(dnsLoopback, mixedAddr, clashAddr) {
		t.Fatal("expected MatchesConfiguredAddrs=false after DNS listener loss")
	}
	if dLocal, mLocal, cLocal := disp.LocalAddrs(); dLocal != "" || mLocal == "" || cLocal == "" {
		t.Fatalf("expected degraded LocalAddrs with empty DNS, got dns=%q mixed=%q clash=%q", dLocal, mLocal, cLocal)
	}

	// Verify Mixed and Clash listeners remain fully operational.
	for name, addr := range map[string]struct {
		addr   string
		prefix string
	}{
		"mixed": {mixedAddr, "M"},
		"clash": {clashAddr, "C"},
	} {
		c, dErr := net.DialTimeout("tcp", addr.addr, time.Second)
		if dErr != nil {
			t.Fatalf("surviving %s listener failed dial: %v", name, dErr)
		}
		_, _ = c.Write([]byte("ok"))
		buf := make([]byte, 16)
		n, rErr := c.Read(buf)
		_ = c.Close()
		if rErr != nil || string(buf[:n]) != addr.prefix+"ok" {
			t.Fatalf("surviving %s listener echo failed: got %q err=%v", name, string(buf[:n]), rErr)
		}
	}

	// Retry with original config while DNS bind still fails must NOT skip DNS.
	retryErr := disp.RebindListeners(dnsLoopback, mixedAddr, clashAddr)
	if retryErr == nil || !strings.Contains(retryErr.Error(), "injected loopback dns rollback failure") {
		t.Fatalf("expected concrete DNS recovery error on same-config retry, got: %v", retryErr)
	}
	if disp.MatchesConfiguredAddrs(dnsLoopback, mixedAddr, clashAddr) {
		t.Fatal("expected MatchesConfiguredAddrs=false while DNS remains unbound")
	}

	// Once DNS bind succeeds again, retrying the same config must fully recover DNS UDP & TCP.
	failDNSBind.Store(false)
	if err := disp.RebindListeners(dnsLoopback, mixedAddr, clashAddr); err != nil {
		t.Fatalf("expected DNS recovery once bind succeeds, got: %v", err)
	}
	if !disp.MatchesConfiguredAddrs(dnsLoopback, mixedAddr, clashAddr) {
		t.Fatal("expected MatchesConfiguredAddrs=true after DNS recovery")
	}
	if err := sendDNSQueryExpectID(dnsLoopback, 0x2201, time.Second); err != nil {
		t.Fatalf("recovered DNS UDP query failed: %v", err)
	}
	tcpConn, err := net.DialTimeout("tcp", dnsLoopback, time.Second)
	if err != nil {
		t.Fatalf("recovered DNS TCP dial failed: %v", err)
	}
	_ = tcpConn.Close()
}

// REV-55: When a subsequent same-port listener (Mixed) fails after DNS same-port succeeded,
// and DNS rollback fails while Mixed rolls back and Clash survives, the DNS rollback error
// must be propagated (not swallowed) and the dispatcher must report degraded (not matching).
func TestFrontDispatcher_SecondarySamePortFailurePropagatesDNSRollbackError(t *testing.T) {
	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	dnsLoopback := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	dnsWildcard := fmt.Sprintf("0.0.0.0:%d", dnsPort)
	mixedLoopback := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	mixedWildcard := fmt.Sprintf("0.0.0.0:%d", mixedPort)
	clashLoopback := fmt.Sprintf("127.0.0.1:%d", clashPort)

	disp := NewFrontDispatcher()
	if err := disp.StartWithAddrs(dnsLoopback, mixedLoopback, clashLoopback); err != nil {
		t.Fatalf("StartWithAddrs failed: %v", err)
	}
	defer disp.Close()

	var blockDNSRollback atomic.Bool
	blockDNSRollback.Store(true)
	disp.mu.Lock()
	disp.listenUDPFunc = func(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
		if blockDNSRollback.Load() && laddr != nil && laddr.Port == dnsPort && laddr.IP != nil && laddr.IP.IsLoopback() {
			return nil, errors.New("injected secondary dns rollback failure")
		}
		return net.ListenUDP(network, laddr)
	}
	disp.listenTCPFunc = func(network, address string) (net.Listener, error) {
		if address == mixedWildcard {
			return nil, errors.New("injected wildcard mixed bind failure")
		}
		return net.Listen(network, address)
	}
	disp.mu.Unlock()

	err := disp.RebindListeners(dnsWildcard, mixedWildcard, clashLoopback)
	if err == nil {
		t.Fatal("expected RebindListeners error when Mixed same-port fails")
	}
	if !strings.Contains(err.Error(), "injected wildcard mixed bind failure") ||
		!strings.Contains(err.Error(), "dns rollback failed: injected secondary dns rollback failure") {
		t.Fatalf("expected propagated Mixed bind error and DNS rollback error, got: %v", err)
	}
	if !disp.IsStarted() {
		t.Fatal("expected Mixed and Clash to keep dispatcher started")
	}
	if disp.MatchesConfiguredAddrs(dnsLoopback, mixedLoopback, clashLoopback) {
		t.Fatal("expected MatchesConfiguredAddrs=false when DNS rollback failed")
	}
	if dLocal, mLocal, cLocal := disp.LocalAddrs(); dLocal != "" || mLocal == "" || cLocal == "" {
		t.Fatalf("expected empty DNS LocalAddr with live Mixed and Clash, got dns=%q mixed=%q clash=%q", dLocal, mLocal, cLocal)
	}

	// Clearing the failure allows same-config retry to recover DNS.
	blockDNSRollback.Store(false)
	if err := disp.RebindListeners(dnsLoopback, mixedLoopback, clashLoopback); err != nil {
		t.Fatalf("expected recovery after clearing DNS rollback blocker: %v", err)
	}
	if !disp.MatchesConfiguredAddrs(dnsLoopback, mixedLoopback, clashLoopback) {
		t.Fatal("expected MatchesConfiguredAddrs=true after recovery")
	}
}

// REV-55: When DNS listener is lost while Mixed and Clash survive, Manager must detect mismatch
// and propagate recovery failure instead of falsely declaring healthy rollback.
func TestFrontDispatcher_PartialDNSLossDetectedByManager(t *testing.T) {
	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	ir := schema.NewDefaultIR()
	ir.Network.AllowLAN = false
	ir.Network.DNSPort = dnsPort
	ir.Network.MixedPort = mixedPort
	ir.Network.ClashAPIPort = clashPort
	ir.Proxies = []schema.ProxyNode{
		{Name: "doc-node", Type: "ss", Server: "198.51.100.10", Port: 8388, Cipher: "aes-128-gcm", Password: "test-password"},
	}

	mgr := NewManager(t.TempDir(), ir.Clone())
	defer mgr.Stop()

	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatalf("initial ensureFrontDispatcherForOS failed: ok=%v err=%v", ok, err)
	}
	disp := mgr.currentFrontDispatcher()
	if disp == nil {
		t.Fatal("expected live front dispatcher")
	}

	// Simulate DNS rollback failure leaving DNS sockets nil while Mixed and Clash remain alive.
	disp.mu.Lock()
	oldSess := disp.dnsUDPSess
	oldTCP := disp.dnsTCPList
	disp.dnsUDPConn = nil
	disp.dnsUDPSess = nil
	disp.dnsTCPList = nil
	disp.mu.Unlock()
	if oldSess != nil {
		oldSess.beginRetire()
		oldSess.drainAndClose(nil)
	}
	if oldTCP != nil {
		_ = oldTCP.Close()
	}

	// Hold DNS port externally so recovery fails while Mixed and Clash stay healthy.
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", dnsPort))
	if err != nil {
		t.Fatalf("occupy dns tcp port: %v", err)
	}
	defer blocker.Close()

	if mgr.frontDispatcherMatchesIR(ir) {
		t.Fatal("Manager must not report frontDispatcherMatchesIR=true when DNS listener is missing")
	}
	ok, rebindErr := mgr.ensureFrontDispatcherForOS(ir, "linux")
	if ok || rebindErr == nil {
		t.Fatalf("expected degraded recovery error while DNS port is occupied, got ok=%v err=%v", ok, rebindErr)
	}
	if !disp.IsStarted() {
		t.Fatal("expected surviving Mixed and Clash listeners to keep dispatcher started in degraded state")
	}
	if mgr.frontDispatcherMatchesIR(ir) {
		t.Fatal("Manager must continue reporting mismatch until DNS is actually rebound")
	}

	// Release blocker and retry with the same IR: DNS must recover cleanly.
	_ = blocker.Close()
	if ok, err := mgr.ensureFrontDispatcherForOS(ir, "linux"); !ok || err != nil {
		t.Fatalf("expected DNS recovery after port release, got ok=%v err=%v", ok, err)
	}
	if !mgr.frontDispatcherMatchesIR(ir) {
		t.Fatal("expected Manager to report healthy match after DNS recovery")
	}
}

// REV-56: Different-port DNS rebind must stop accepting new queries on the old port while draining
// slow (>350ms) in-flight upstream responses AND already-queued packets in jobCh before closing oldUDP.
func TestFrontDispatcher_DifferentPortDNSRebindDrainsSlowResponseAndQueueBacklog(t *testing.T) {
	dnsPort1, mixedPort, clashPort := reserveDispatcherPorts(t)
	dnsPort2, _, _ := reserveDispatcherPorts(t)
	dnsAddr1 := fmt.Sprintf("127.0.0.1:%d", dnsPort1)
	dnsAddr2 := fmt.Sprintf("127.0.0.1:%d", dnsPort2)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	clashAddr := fmt.Sprintf("127.0.0.1:%d", clashPort)

	const totalQueries = 6
	// First 2 queries saturate the 2 workers for 550ms (> old 350ms cap, < 1500ms upstream timeout),
	// forcing the remaining 4 queries into jobCh backlog before rebind triggers.
	inFlightStarted := make(chan struct{}, 2)
	upstreamAddr, closeUpstream := startDelayedMockUDPResponder(t, func(txID uint16) time.Duration {
		if txID <= 2 {
			return 550 * time.Millisecond
		}
		return 120 * time.Millisecond
	}, func(txID uint16) {
		if txID <= 2 {
			select {
			case inFlightStarted <- struct{}{}:
			default:
			}
		}
	})
	defer closeUpstream()

	disp := NewFrontDispatcher()
	disp.maxUDPWorkers = 2
	disp.udpQueueSize = 16
	if err := disp.StartWithAddrs(dnsAddr1, mixedAddr, clashAddr); err != nil {
		t.Fatalf("StartWithAddrs failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams(upstreamAddr, "", "")

	errs := make(chan error, totalQueries)
	var wg sync.WaitGroup
	// Launch 2 slow in-flight queries first so both workers are busy.
	for i := 1; i <= 2; i++ {
		txID := uint16(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sendDNSQueryExpectID(dnsAddr1, txID, 2500*time.Millisecond); err != nil {
				errs <- fmt.Errorf("slow in-flight query %d dropped: %w", txID, err)
			}
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-inFlightStarted:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for slow queries to reach upstream")
		}
	}

	// Enqueue 4 additional queries into jobCh while both workers are occupied.
	for i := 3; i <= totalQueries; i++ {
		txID := uint16(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sendDNSQueryExpectID(dnsAddr1, txID, 2500*time.Millisecond); err != nil {
				errs <- fmt.Errorf("queued backlog query %d dropped: %w", txID, err)
			}
		}()
	}
	// Give serveDNSUDP a brief moment to read the queued packets into jobCh.
	time.Sleep(40 * time.Millisecond)

	// Rebind DNS to a different port while slow queries are in flight and backlog is queued.
	if err := disp.RebindListeners(dnsAddr2, mixedAddr, clashAddr); err != nil {
		t.Fatalf("RebindListeners to new DNS port failed: %v", err)
	}

	// New DNS port must serve fresh queries immediately without waiting for old port drain.
	if err := sendDNSQueryExpectID(dnsAddr2, 0x0099, time.Second); err != nil {
		t.Fatalf("fresh query on new DNS port failed: %v", err)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	// Once drained, oldUDP must be closed and its port released (no FD leak).
	deadline := time.Now().Add(time.Second)
	for {
		probeUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: dnsPort1})
		if err == nil {
			_ = probeUDP.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected old DNS UDP port %d to close after drain completed: %v", dnsPort1, err)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// REV-56: Rebinding back to a port that is still asynchronously draining old responses must defer
// rather than failing abruptly or killing in-flight replies, and succeed once drain finishes.
func TestFrontDispatcher_RebindBackToDrainingDNSPortDefersSafely(t *testing.T) {
	dnsPort1, mixedPort, clashPort := reserveDispatcherPorts(t)
	dnsPort2, _, _ := reserveDispatcherPorts(t)
	dnsAddr1 := fmt.Sprintf("127.0.0.1:%d", dnsPort1)
	dnsAddr2 := fmt.Sprintf("127.0.0.1:%d", dnsPort2)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	clashAddr := fmt.Sprintf("127.0.0.1:%d", clashPort)

	reachedUpstream := make(chan struct{}, 1)
	upstreamAddr, closeUpstream := startDelayedMockUDPResponder(t, func(txID uint16) time.Duration {
		if txID == 0x3301 {
			return 450 * time.Millisecond
		}
		return 10 * time.Millisecond
	}, func(txID uint16) {
		if txID == 0x3301 {
			select {
			case reachedUpstream <- struct{}{}:
			default:
			}
		}
	})
	defer closeUpstream()

	disp := NewFrontDispatcher()
	disp.samePortDNSDrainTimeout = 100 * time.Millisecond
	if err := disp.StartWithAddrs(dnsAddr1, mixedAddr, clashAddr); err != nil {
		t.Fatalf("StartWithAddrs failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams(upstreamAddr, "", "")

	slowErrCh := make(chan error, 1)
	go func() {
		slowErrCh <- sendDNSQueryExpectID(dnsAddr1, 0x3301, 2*time.Second)
	}()
	select {
	case <-reachedUpstream:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for slow query to reach upstream")
	}

	if err := disp.RebindListeners(dnsAddr2, mixedAddr, clashAddr); err != nil {
		t.Fatalf("RebindListeners P1->P2 failed: %v", err)
	}

	// Attempting to rebind back to P1 while P1 is still draining must defer cleanly.
	err := disp.RebindListeners(dnsAddr1, mixedAddr, clashAddr)
	if !errors.Is(err, ErrDNSRebindDeferred) {
		t.Fatalf("expected ErrDNSRebindDeferred when rebinding back to draining port, got: %v", err)
	}
	// P2 must remain healthy while deferred.
	if !disp.MatchesConfiguredAddrs(dnsAddr2, mixedAddr, clashAddr) {
		t.Fatal("expected P2 listener to remain active after deferred rebind back to P1")
	}
	// Slow query on P1 must complete intact.
	if qErr := <-slowErrCh; qErr != nil {
		t.Fatalf("slow query on draining P1 failed: %v", qErr)
	}

	// Once P1 finishes draining, rebinding back to P1 must succeed.
	deadline := time.Now().Add(time.Second)
	for {
		if rbErr := disp.RebindListeners(dnsAddr1, mixedAddr, clashAddr); rbErr == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("expected rebind back to P1 to succeed after drain: %v", rbErr)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := sendDNSQueryExpectID(dnsAddr1, 0x3302, time.Second); err != nil {
		t.Fatalf("query on restored P1 failed: %v", err)
	}
}

// REV-56: Same-port DNS rebind (e.g. 127.0.0.1:P -> 0.0.0.0:P) must defer when pending UDP
// responses cannot safely drain within budget, preserving the in-flight response and old listener,
// and then succeed once drained.
func TestFrontDispatcher_SamePortDNSRebindDefersWhenSlowQueryInFlightAndSucceedsAfterDrain(t *testing.T) {
	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	dnsLoopback := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	dnsWildcard := fmt.Sprintf("0.0.0.0:%d", dnsPort)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	clashAddr := fmt.Sprintf("127.0.0.1:%d", clashPort)

	reachedUpstream := make(chan struct{}, 1)
	upstreamAddr, closeUpstream := startDelayedMockUDPResponder(t, func(txID uint16) time.Duration {
		if txID == 0x0101 {
			return 500 * time.Millisecond
		}
		return 10 * time.Millisecond
	}, func(txID uint16) {
		if txID == 0x0101 {
			select {
			case reachedUpstream <- struct{}{}:
			default:
			}
		}
	})
	defer closeUpstream()

	disp := NewFrontDispatcher()
	if err := disp.StartWithAddrs(dnsLoopback, mixedAddr, clashAddr); err != nil {
		t.Fatalf("StartWithAddrs failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams(upstreamAddr, "", "")

	slowErrCh := make(chan error, 1)
	go func() {
		slowErrCh <- sendDNSQueryExpectID(dnsLoopback, 0x0101, 2*time.Second)
	}()

	select {
	case <-reachedUpstream:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for slow query to reach upstream")
	}

	// Trigger same-port rebind while the 500ms query is still in flight.
	// It must NOT forcibly close the old UDP socket and drop the 500ms response; it must defer.
	rebindErr := disp.RebindListeners(dnsWildcard, mixedAddr, clashAddr)
	if !errors.Is(rebindErr, ErrDNSRebindDeferred) {
		t.Fatalf("expected ErrDNSRebindDeferred while 500ms query is in flight, got: %v", rebindErr)
	}

	// Slow in-flight query must still receive its response intact.
	if err := <-slowErrCh; err != nil {
		t.Fatalf("slow in-flight query was dropped during deferred same-port rebind: %v", err)
	}

	// Old listener on dnsLoopback must remain live and serving after deferral.
	if !disp.MatchesConfiguredAddrs(dnsLoopback, mixedAddr, clashAddr) {
		t.Fatal("expected original loopback DNS listener to remain active after deferred rebind")
	}
	if err := sendDNSQueryExpectID(dnsLoopback, 0x0102, time.Second); err != nil {
		t.Fatalf("old DNS listener failed to serve after deferred same-port rebind: %v", err)
	}

	// Once idle, same-port rebind to wildcard must succeed cleanly.
	if err := disp.RebindListeners(dnsWildcard, mixedAddr, clashAddr); err != nil {
		t.Fatalf("expected same-port DNS rebind to succeed once drained: %v", err)
	}
	if !disp.MatchesConfiguredAddrs(dnsWildcard, mixedAddr, clashAddr) {
		t.Fatal("expected wildcard DNS address matched after rebind")
	}
	if err := sendDNSQueryExpectID(dnsLoopback, 0x0103, time.Second); err != nil {
		t.Fatalf("DNS query failed after completing same-port rebind: %v", err)
	}
}

// REV-56: Same-port DNS rebind with a fast queued backlog that finishes within drain budget
// must drain all queued responses cleanly before closing oldUDP and succeed without deferring.
func TestFrontDispatcher_SamePortDNSRebindDrainsFastQueueBacklog(t *testing.T) {
	dnsPort, mixedPort, clashPort := reserveDispatcherPorts(t)
	dnsLoopback := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	dnsWildcard := fmt.Sprintf("0.0.0.0:%d", dnsPort)
	mixedAddr := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	clashAddr := fmt.Sprintf("127.0.0.1:%d", clashPort)

	const totalQueries = 4
	inFlightStarted := make(chan struct{}, 2)
	upstreamAddr, closeUpstream := startDelayedMockUDPResponder(t, func(txID uint16) time.Duration {
		return 35 * time.Millisecond
	}, func(txID uint16) {
		if txID <= 2 {
			select {
			case inFlightStarted <- struct{}{}:
			default:
			}
		}
	})
	defer closeUpstream()

	disp := NewFrontDispatcher()
	disp.maxUDPWorkers = 2
	disp.udpQueueSize = 16
	disp.samePortDNSDrainTimeout = 500 * time.Millisecond
	if err := disp.StartWithAddrs(dnsLoopback, mixedAddr, clashAddr); err != nil {
		t.Fatalf("StartWithAddrs failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams(upstreamAddr, "", "")

	errs := make(chan error, totalQueries)
	var wg sync.WaitGroup
	for i := 1; i <= 2; i++ {
		txID := uint16(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sendDNSQueryExpectID(dnsLoopback, txID, time.Second); err != nil {
				errs <- fmt.Errorf("in-flight query %d dropped: %w", txID, err)
			}
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-inFlightStarted:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for initial queries")
		}
	}
	for i := 3; i <= totalQueries; i++ {
		txID := uint16(i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sendDNSQueryExpectID(dnsLoopback, txID, time.Second); err != nil {
				errs <- fmt.Errorf("queued query %d dropped: %w", txID, err)
			}
		}()
	}
	time.Sleep(10 * time.Millisecond)

	if err := disp.RebindListeners(dnsWildcard, mixedAddr, clashAddr); err != nil {
		t.Fatalf("expected same-port rebind to drain fast backlog and succeed, got: %v", err)
	}
	if !disp.MatchesConfiguredAddrs(dnsWildcard, mixedAddr, clashAddr) {
		t.Fatal("expected wildcard DNS address after same-port rebind")
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestPausedAdmissionDoesNotWaitOnBlockedDNSJob(t *testing.T) {
	dns, mixed, clash := reserveDispatcherPorts(t)
	d := NewFrontDispatcher()
	d.samePortDNSDrainTimeout = 3 * time.Second
	addr := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	if err := d.StartWithAddrs(addr(dns), addr(mixed), addr(clash)); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetDataAdmissionPaused(true)
	d.mu.Lock()
	old := d.dnsUDPSess
	old.incJob()
	d.mu.Unlock()
	start := time.Now()
	err := d.RebindListeners(fmt.Sprintf("0.0.0.0:%d", dns), addr(mixed), addr(clash))
	elapsed := time.Since(start)
	d.SetDataAdmissionPaused(false)
	old.decJob()
	if !errors.Is(err, ErrDNSRebindDeferred) || elapsed > time.Second {
		t.Fatalf("rebind waited on its own admission barrier: %v %v", err, elapsed)
	}
	if err = d.RebindListeners(fmt.Sprintf("0.0.0.0:%d", dns), addr(mixed), addr(clash)); err != nil {
		t.Fatalf("retry after drain: %v", err)
	}
}
