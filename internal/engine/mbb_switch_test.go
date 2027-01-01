package engine

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestDecideMBBStrategy_MemoryTiers(t *testing.T) {
	t.Setenv("CUBEX_MBB_DRAIN_SEC", "")

	sHigh := decideMBBStrategy(1024, 600)
	if !sHigh.Parallel || sHigh.DrainDuration != 25*time.Second {
		t.Fatalf("expected 1024MB -> parallel 25s drain, got %+v", sHigh)
	}

	sMidOK := decideMBBStrategy(384, 150)
	if !sMidOK.Parallel || sMidOK.DrainDuration != 8*time.Second {
		t.Fatalf("expected 384MB/150MB avail -> parallel 8s drain, got %+v", sMidOK)
	}

	sMidLow := decideMBBStrategy(384, 90)
	if sMidLow.Parallel {
		t.Fatalf("expected 384MB/90MB avail -> fallback non-parallel, got %+v", sMidLow)
	}

	s256 := decideMBBStrategy(256, 180)
	if s256.Parallel {
		t.Fatalf("expected <=256MB -> fallback non-parallel for 0 OOM, got %+v", s256)
	}
}

func startMockUDPResponder(t *testing.T, replyTag byte) (string, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("mock udp listen: %v", err)
	}
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				select {
				case <-stop:
					return
				default:
					return
				}
			}
			if n < 12 {
				continue
			}
			resp := make([]byte, n+1)
			copy(resp, buf[:n])
			// Set QR response bit
			binary.BigEndian.PutUint16(resp[2:4], 0x8180)
			resp[n] = replyTag
			_, _ = conn.WriteToUDP(resp, addr)
		}
	}()
	return conn.LocalAddr().String(), func() {
		close(stop)
		_ = conn.Close()
	}
}

func startMockTCPServer(t *testing.T, prefix byte) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock tcp listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					out := append([]byte{prefix}, buf[:n]...)
					_, _ = conn.Write(out)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestDNSPairEphemeralPortCollision(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	calls := 0
	udp, tcp, err := listenDNSPair(addr, func(network, address string) (net.Listener, error) {
		calls++
		if calls == 1 {
			return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRINUSE}
		}
		return net.Listen(network, address)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	defer tcp.Close()
	if calls < 2 || udp.LocalAddr().String() != tcp.Addr().String() {
		t.Fatal("expected TCP and UDP on the same available port after collision")
	}
}

func TestDNSPairRetryLimits(t *testing.T) {
	for cause, want := range map[error]int{syscall.EADDRINUSE: 16, syscall.EACCES: 1} {
		calls := 0
		_, _, err := listenDNSPair(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, func(string, string) (net.Listener, error) {
			calls++
			return nil, cause
		})
		if !errors.Is(err, cause) || calls != want {
			t.Fatalf("cause=%v calls=%d want=%d err=%v", cause, calls, want, err)
		}
	}
}

func TestDNSPairRejectsFixedPortConflict(t *testing.T) {
	dns, _, _ := reserveDispatcherPorts(t)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: dns}
	calls := 0
	_, _, err := listenDNSPair(addr, func(string, string) (net.Listener, error) {
		calls++
		return nil, syscall.EADDRINUSE
	})
	if !errors.Is(err, syscall.EADDRINUSE) || calls != 1 {
		t.Fatalf("fixed port: calls=%d err=%v", calls, err)
	}
	rebound, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("failed bind leaked UDP socket: %v", err)
	}
	rebound.Close()
}

func TestFrontDispatcher_AtomicDNSSwitchAndLongLivedTCPDrain(t *testing.T) {
	dnsA, closeDNSA := startMockUDPResponder(t, 'A')
	defer closeDNSA()
	dnsB, closeDNSB := startMockUDPResponder(t, 'B')
	defer closeDNSB()

	tcpA, closeTCPA := startMockTCPServer(t, 'A')
	defer closeTCPA()
	tcpB, closeTCPB := startMockTCPServer(t, 'B')
	defer closeTCPB()

	disp := NewFrontDispatcher()
	if err := disp.StartWithAddrs("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatalf("FrontDispatcher start failed: %v", err)
	}
	defer disp.Close()

	disp.SetUpstreams(dnsA, tcpA, tcpA)
	frontDNS, frontMixed, _ := disp.LocalAddrs()

	// 1. Open a long-lived TCP stream on MixedPort while pointing to slot A
	longConn, err := net.DialTimeout("tcp", frontMixed, time.Second)
	if err != nil {
		t.Fatalf("dial frontMixed: %v", err)
	}
	defer longConn.Close()
	_, _ = longConn.Write([]byte("hi"))
	buf := make([]byte, 16)
	n, err := longConn.Read(buf)
	if err != nil || string(buf[:n]) != "Ahi" {
		t.Fatalf("expected slot A echo 'Ahi', got %q err=%v", string(buf[:n]), err)
	}

	// 2. Verify DNS goes to A, then atomically flip upstream to B!
	if !probeInternalDNS(frontDNS, time.Second) {
		t.Fatalf("DNS probe through FrontDispatcher to slot A failed")
	}
	disp.SetUpstreams(dnsB, tcpB, tcpB)

	// 3. Long-lived TCP connection MUST remain alive on draining slot A (ZERO disconnect!)
	_, _ = longConn.Write([]byte("2"))
	n, err = longConn.Read(buf)
	if err != nil || string(buf[:n]) != "A2" {
		t.Fatalf("existing TCP connection broke or corrupted after atomic flip: got %q err=%v", string(buf[:n]), err)
	}

	// 4. New TCP connection MUST route immediately to slot B!
	newConn, err := net.DialTimeout("tcp", frontMixed, time.Second)
	if err != nil {
		t.Fatalf("dial new frontMixed: %v", err)
	}
	defer newConn.Close()
	_, _ = newConn.Write([]byte("new"))
	n, err = newConn.Read(buf)
	if err != nil || string(buf[:n]) != "Bnew" {
		t.Fatalf("new TCP connection should hit slot B ('Bnew'), got %q err=%v", string(buf[:n]), err)
	}

	// 5. Micro-buffer retry test (<=300ms): point DNS to dead port, enable fallback buffering, then restore within 120ms
	disp.SetFallbackBuffering(true)
	disp.SetUpstreams("127.0.0.1:1", tcpB, tcpB)
	var restored atomic.Bool
	go func() {
		time.Sleep(110 * time.Millisecond)
		disp.SetUpstreams(dnsB, tcpB, tcpB)
		restored.Store(true)
	}()
	if !probeInternalDNS(frontDNS, time.Second) {
		t.Fatalf("DNS micro-buffer retry failed during brief fallback cutover (restored=%v)", restored.Load())
	}
	disp.SetFallbackBuffering(false)
	_ = io.EOF
}

func TestFrontDispatcher_LoopbackBindAndConcurrentLifecycle(t *testing.T) {
	dnsAddr, closeDNS := startMockUDPResponder(t, 'L')
	defer closeDNS()
	tcpAddr, closeTCP := startMockTCPServer(t, 'L')
	defer closeTCP()

	disp := NewFrontDispatcher()
	disp.maxUDPWorkers = 4
	disp.udpQueueSize = 16
	if err := disp.StartWithAddrs("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	dA, mA, cA := disp.LocalAddrs()
	for name, addr := range map[string]string{"dns": dA, "mixed": mA, "clash": cA} {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("%s SplitHostPort(%q): %v", name, addr, err)
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			t.Fatalf("%s expected loopback bind, got %q", name, addr)
		}
	}
	disp.SetUpstreams(dnsAddr, tcpAddr, tcpAddr)

	// Hammer UDP and concurrent Close() under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = probeInternalDNS(dA, 150*time.Millisecond)
			}
		}()
	}
	time.Sleep(15 * time.Millisecond)
	var closeWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			disp.Close()
		}()
	}
	closeWG.Wait()
	wg.Wait()
	if disp.IsStarted() {
		t.Fatalf("expected dispatcher to report stopped after Close()")
	}

	// Verify clean restart after Close()
	if err := disp.StartWithAddrs("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatalf("restart failed: %v", err)
	}
	defer disp.Close()
	if !disp.IsStarted() {
		t.Fatalf("expected dispatcher to report started after restart")
	}
}

func TestFrontDispatcher_TCPConnCap(t *testing.T) {
	tcpAddr, closeTCP := startMockTCPServer(t, 'C')
	defer closeTCP()

	disp := NewFrontDispatcher()
	disp.maxTCPConns = 2
	if err := disp.StartWithAddrs("", "127.0.0.1:0", ""); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams("", tcpAddr, "")
	_, mixedAddr, _ := disp.LocalAddrs()

	c1, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	// Ensure both connections are accepted and active before opening c3.
	buf := make([]byte, 8)
	_, _ = c1.Write([]byte("1"))
	if n, err := c1.Read(buf); err != nil || string(buf[:n]) != "C1" {
		t.Fatalf("c1 echo failed: %q %v", string(buf[:n]), err)
	}
	_, _ = c2.Write([]byte("2"))
	if n, err := c2.Read(buf); err != nil || string(buf[:n]) != "C2" {
		t.Fatalf("c2 echo failed: %q %v", string(buf[:n]), err)
	}

	c3, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err == nil {
		defer c3.Close()
		_ = c3.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = c3.Write([]byte("3"))
		n, rerr := c3.Read(buf)
		if rerr == nil && n > 0 {
			t.Fatalf("expected 3rd connection to be rejected by maxTCPConns=2, got %q", string(buf[:n]))
		}
	}

	// Releasing c1 must allow a new connection.
	_ = c1.Close()
	time.Sleep(50 * time.Millisecond)
	c4, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial c4 after release: %v", err)
	}
	defer c4.Close()
	_ = c4.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = c4.Write([]byte("4"))
	if n, err := c4.Read(buf); err != nil || string(buf[:n]) != "C4" {
		t.Fatalf("c4 echo failed after slot release: %q %v", string(buf[:n]), err)
	}
}

func TestFrontDispatcher_IdleAndHalfCloseDeadlines(t *testing.T) {
	// 1. Idle connection must close after idleTimeout, while active traffic stays open.
	tcpAddr, closeTCP := startMockTCPServer(t, 'I')
	defer closeTCP()

	disp := NewFrontDispatcher()
	disp.idleTimeout = 100 * time.Millisecond
	disp.halfCloseTimeout = 80 * time.Millisecond
	if err := disp.StartWithAddrs("", "127.0.0.1:0", ""); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams("", tcpAddr, "")
	_, mixedAddr, _ := disp.LocalAddrs()

	idleConn, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial idleConn: %v", err)
	}
	defer idleConn.Close()
	start := time.Now()
	_ = idleConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 8)
	if _, err := idleConn.Read(buf); err == nil {
		t.Fatalf("expected idle connection to close after idleTimeout")
	}
	if elapsed := time.Since(start); elapsed > 700*time.Millisecond {
		t.Fatalf("idle connection took too long to close: %v", elapsed)
	}

	// Active connection sending every 30ms survives past idleTimeout.
	activeConn, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial activeConn: %v", err)
	}
	defer activeConn.Close()
	for i := 0; i < 6; i++ {
		time.Sleep(30 * time.Millisecond)
		_ = activeConn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := activeConn.Write([]byte("a")); err != nil {
			t.Fatalf("active write %d failed: %v", i, err)
		}
		if n, err := activeConn.Read(buf); err != nil || string(buf[:n]) != "Ia" {
			t.Fatalf("active read %d failed: %q %v", i, string(buf[:n]), err)
		}
	}

	// 2. Half-open upstream (ignores client FIN) must be closed within halfCloseTimeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stall server: %v", err)
	}
	defer ln.Close()
	holdCh := make(chan struct{})
	defer close(holdCh)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
		<-holdCh // intentionally ignore EOF and never close write side
	}()
	disp.SetUpstreams("", ln.Addr().String(), "")
	hoConn, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial half-open conn: %v", err)
	}
	defer hoConn.Close()
	if tc, ok := hoConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	startHO := time.Now()
	_ = hoConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := hoConn.Read(buf); err == nil {
		t.Fatalf("expected half-open connection to be closed by halfCloseTimeout")
	}
	if elapsed := time.Since(startHO); elapsed > 700*time.Millisecond {
		t.Fatalf("half-open connection took too long to close: %v", elapsed)
	}

	// 3. Handshake deadline must not be overwritten by idleTimeout before the first client byte is read.
	dispHS := NewFrontDispatcher()
	dispHS.handshakeTimeout = 80 * time.Millisecond
	dispHS.idleTimeout = 2 * time.Second
	if err := dispHS.StartWithAddrs("", "127.0.0.1:0", ""); err != nil {
		t.Fatalf("start dispHS failed: %v", err)
	}
	defer dispHS.Close()
	dispHS.SetUpstreams("", tcpAddr, "")
	_, hsMixedAddr, _ := dispHS.LocalAddrs()
	silentConn, err := net.DialTimeout("tcp", hsMixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial silentConn: %v", err)
	}
	defer silentConn.Close()
	startHS := time.Now()
	_ = silentConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := silentConn.Read(buf); err == nil {
		t.Fatalf("expected silent client to time out at handshakeTimeout")
	}
	if elapsed := time.Since(startHS); elapsed > 600*time.Millisecond {
		t.Fatalf("silent client was not closed at handshakeTimeout (elapsed=%v)", elapsed)
	}

	// 4. Legitimate half-closed download (client sends request + FIN while upstream streams past halfCloseTimeout)
	// MUST NOT be truncated mid-stream as long as bytes continue flowing.
	streamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stream server: %v", err)
	}
	defer streamLn.Close()
	go func() {
		c, err := streamLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // waits for client FIN!
		for i := 0; i < 6; i++ {
			time.Sleep(30 * time.Millisecond)
			if _, wErr := c.Write([]byte("S")); wErr != nil {
				return
			}
		}
	}()
	disp.SetUpstreams("", streamLn.Addr().String(), "")
	hcStreamConn, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial hcStreamConn: %v", err)
	}
	defer hcStreamConn.Close()
	_, _ = hcStreamConn.Write([]byte("GET\n"))
	if tc, ok := hcStreamConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = hcStreamConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotStream, err := io.ReadAll(hcStreamConn)
	if err != nil || string(gotStream) != "SSSSSS" {
		t.Fatalf("active half-closed stream was truncated at halfCloseTimeout (80ms over 180ms transfer): got %q err=%v", string(gotStream), err)
	}
}

func TestFrontDispatcher_HalfClosePreservesSlowResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen slow reply server: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
		// Pause silently longer than halfCloseTimeout (80ms) before replying (within idleTimeout 500ms).
		time.Sleep(150 * time.Millisecond)
		_, _ = c.Write([]byte("OK_AFTER_PAUSE"))
	}()

	disp := NewFrontDispatcher()
	disp.idleTimeout = 500 * time.Millisecond
	disp.halfCloseTimeout = 80 * time.Millisecond
	if err := disp.StartWithAddrs("", "127.0.0.1:0", ""); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams("", ln.Addr().String(), "")
	_, mixedAddr, _ := disp.LocalAddrs()

	conn, err := net.DialTimeout("tcp", mixedAddr, time.Second)
	if err != nil {
		t.Fatalf("dial slow reply: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("REQUEST\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "OK_AFTER_PAUSE" {
		t.Fatalf("slow response after client CloseWrite was truncated: got %q err=%v", string(got), err)
	}
}

type transientErrListener struct {
	mu      sync.Mutex
	calls   int
	stopCh  chan struct{}
	addr    net.Addr
	closed  bool
	onClose func()
}

func (l *transientErrListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.calls++
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	return nil, errors.New("too many open files")
}

func (l *transientErrListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return nil
}

func (l *transientErrListener) Addr() net.Addr { return l.addr }

func TestFrontDispatcher_AcceptErrorBackoff(t *testing.T) {
	if got := nextErrorBackoff(0); got != 5*time.Millisecond {
		t.Fatalf("initial backoff = %v, want 5ms", got)
	}
	if got := nextErrorBackoff(5 * time.Millisecond); got != 10*time.Millisecond {
		t.Fatalf("doubled backoff = %v, want 10ms", got)
	}
	if got := nextErrorBackoff(700 * time.Millisecond); got != time.Second {
		t.Fatalf("capped backoff = %v, want 1s", got)
	}

	stop := newDispatcherStop()
	ln := &transientErrListener{stopCh: stop.ch, addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}}
	disp := NewFrontDispatcher()
	var up atomic.Pointer[string]
	done := make(chan struct{})
	go func() {
		defer close(done)
		disp.serveTCPForward(ln, stop.ch, stop.ch, &up, "test", 4)
	}()
	time.Sleep(40 * time.Millisecond)
	stop.close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("serveTCPForward did not exit promptly when stopCh closed")
	}
	ln.mu.Lock()
	calls := ln.calls
	ln.mu.Unlock()
	// With 5ms -> 10ms -> 20ms -> 40ms backoff over 40ms, calls must be very small (not a busy loop).
	if calls == 0 || calls > 10 {
		t.Fatalf("expected backed-off Accept calls in [1,10], got %d", calls)
	}
}

func TestFrontDispatcher_BoundedUDPWorkers(t *testing.T) {
	dnsAddr, closeDNS := startMockUDPResponder(t, 'U')
	defer closeDNS()

	baseGoroutines := runtime.NumGoroutine()
	disp := NewFrontDispatcher()
	disp.maxUDPWorkers = 4
	disp.udpQueueSize = 8
	if err := disp.StartWithAddrs("127.0.0.1:0", "", ""); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer disp.Close()
	disp.SetUpstreams(dnsAddr, "", "")
	frontDNS, _, _ := disp.LocalAddrs()

	c, err := net.DialTimeout("udp", frontDNS, time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer c.Close()
	pkt := make([]byte, 16)
	binary.BigEndian.PutUint16(pkt[0:2], 0x4358)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for i := 0; i < 64; i++ {
		_, _ = c.Write(pkt)
	}
	time.Sleep(20 * time.Millisecond)
	peak := runtime.NumGoroutine()
	if peak-baseGoroutines > 20 {
		t.Fatalf("expected bounded UDP worker pool, goroutine growth=%d (base=%d peak=%d)", peak-baseGoroutines, baseGoroutines, peak)
	}
}
