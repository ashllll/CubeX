package engine

import (
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zyeyefyass/CubeX/internal/netutil"
)

const (
	defaultMaxTCPConnsPerListener = 2048
	defaultMaxUDPWorkers          = 128
	defaultUDPQueueSize           = 1024
	defaultTCPHandshakeTimeout    = 5 * time.Second
	defaultTCPIdleTimeout         = 5 * time.Minute
	defaultTCPHalfCloseTimeout    = 10 * time.Second
	defaultTCPKeepAlivePeriod     = 30 * time.Second
	acceptBackoffInitial          = 5 * time.Millisecond
	acceptBackoffMax              = 1 * time.Second
)

type dispatcherStop struct {
	ch   chan struct{}
	once sync.Once
}

func newDispatcherStop() *dispatcherStop {
	return &dispatcherStop{ch: make(chan struct{})}
}

func (s *dispatcherStop) close() {
	if s != nil {
		s.once.Do(func() { close(s.ch) })
	}
}

type udpPacketJob struct {
	pkt        []byte
	clientAddr *net.UDPAddr
}

// idleDeadlineConn refreshes read/write deadlines independently while active (throttled to avoid per-packet syscalls).
// Once one direction half-closes, only the closed direction is capped to halfCloseTimeout while the surviving
// direction retains idleTimeout (guarded by deadlineMu so in-flight refreshes cannot clobber the closed direction),
// ensuring legitimate slow responses/uploads after client SHUT_WR are never truncated at 10s.
// When waitForFirstRead is true, the caller's initial handshake deadline is preserved until the
// first non-empty Read completes so silent clients cannot extend themselves to idleTimeout.
type idleDeadlineConn struct {
	net.Conn
	idleTimeout      time.Duration
	halfCloseTimeout time.Duration
	readClosed       atomic.Bool
	writeClosed      atomic.Bool
	deadlineMu       *sync.Mutex
	waitForFirstRead bool
	firstReadDone    atomic.Bool
	lastReadRefresh  atomic.Int64
	lastWriteRefresh atomic.Int64
}

func newIdleDeadlineConn(c net.Conn, idleTimeout, halfCloseTimeout time.Duration, deadlineMu *sync.Mutex, waitForFirstRead bool) *idleDeadlineConn {
	ic := &idleDeadlineConn{
		Conn:             c,
		idleTimeout:      idleTimeout,
		halfCloseTimeout: halfCloseTimeout,
		deadlineMu:       deadlineMu,
		waitForFirstRead: waitForFirstRead,
	}
	if !waitForFirstRead {
		ic.firstReadDone.Store(true)
		ic.refreshReadDeadline(true)
		ic.refreshWriteDeadline(true)
	}
	return ic
}

func (c *idleDeadlineConn) refreshReadDeadline(force bool) {
	timeout := c.idleTimeout
	if timeout <= 0 || c.readClosed.Load() {
		return
	}
	if c.waitForFirstRead && !c.firstReadDone.Load() {
		return
	}
	nowNano := time.Now().UnixNano()
	interval := timeout / 4
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if !force && nowNano-c.lastReadRefresh.Load() < int64(interval) {
		return
	}
	c.deadlineMu.Lock()
	if !c.readClosed.Load() {
		now := time.Now()
		c.lastReadRefresh.Store(now.UnixNano())
		_ = c.Conn.SetReadDeadline(now.Add(timeout))
	}
	c.deadlineMu.Unlock()
}

func (c *idleDeadlineConn) refreshWriteDeadline(force bool) {
	timeout := c.idleTimeout
	if timeout <= 0 || c.writeClosed.Load() {
		return
	}
	if c.waitForFirstRead && !c.firstReadDone.Load() {
		return
	}
	nowNano := time.Now().UnixNano()
	interval := timeout / 4
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if !force && nowNano-c.lastWriteRefresh.Load() < int64(interval) {
		return
	}
	c.deadlineMu.Lock()
	if !c.writeClosed.Load() {
		now := time.Now()
		c.lastWriteRefresh.Store(now.UnixNano())
		_ = c.Conn.SetWriteDeadline(now.Add(timeout))
	}
	c.deadlineMu.Unlock()
}

func (c *idleDeadlineConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		force := c.waitForFirstRead && c.firstReadDone.CompareAndSwap(false, true)
		c.refreshReadDeadline(force)
		if force {
			c.refreshWriteDeadline(true)
		}
	}
	return n, err
}

func (c *idleDeadlineConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.refreshWriteDeadline(false)
	}
	return n, err
}

// FrontDispatcher 由 cubexd 常驻托管宿主机外部 :53 (UDP+TCP)、:7890 (Mixed TCP) 与 :9090 (Clash API TCP) 监听套接字，
// 通过原子上游指针实现 Make-Before-Break 零断流热切：存量长连接继续在旧槽排空，新连接毫秒级切换至新槽，彻底消除 address already in use。
type FrontDispatcher struct {
	mu            sync.Mutex
	started       bool
	closed        bool
	cfgDNSAddr    string
	cfgMixedAddr  string
	cfgClashAddr  string
	dnsUDPConn    *net.UDPConn
	dnsTCPList    net.Listener
	mixedList     net.Listener
	clashList     net.Listener
	dnsUpstream   atomic.Pointer[string]
	mixedUpstream atomic.Pointer[string]
	clashUpstream atomic.Pointer[string]
	// 低内存退避切核期间开启微缓冲重试（<=300ms），保证 :53 DNS 零超时
	fallbackBuffering atomic.Bool
	stop              *dispatcherStop

	connsMu     sync.Mutex
	connsClosed bool
	activeConns map[net.Conn]struct{}

	// Configurable bounds (zero falls back to package defaults; overridden in unit tests).
	maxTCPConns      int
	maxUDPWorkers    int
	udpQueueSize     int
	handshakeTimeout time.Duration
	idleTimeout      time.Duration
	halfCloseTimeout time.Duration
}

// NewFrontDispatcher 创建一个尚未绑定的前置分派器实例
func NewFrontDispatcher() *FrontDispatcher {
	return &FrontDispatcher{
		stop:        newDispatcherStop(),
		activeConns: make(map[net.Conn]struct{}),
	}
}

func (d *FrontDispatcher) limits() (maxTCP, maxUDP, udpQueue int, handshake, idle, halfClose time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	maxTCP = d.maxTCPConns
	if maxTCP <= 0 {
		maxTCP = defaultMaxTCPConnsPerListener
	}
	maxUDP = d.maxUDPWorkers
	if maxUDP <= 0 {
		maxUDP = defaultMaxUDPWorkers
	}
	udpQueue = d.udpQueueSize
	if udpQueue <= 0 {
		udpQueue = defaultUDPQueueSize
	}
	handshake = d.handshakeTimeout
	if handshake <= 0 {
		handshake = defaultTCPHandshakeTimeout
	}
	idle = d.idleTimeout
	if idle <= 0 {
		idle = defaultTCPIdleTimeout
	}
	halfClose = d.halfCloseTimeout
	if halfClose <= 0 {
		halfClose = defaultTCPHalfCloseTimeout
	}
	return
}

func listenDNSPair(addr *net.UDPAddr, listenTCP func(string, string) (net.Listener, error)) (*net.UDPConn, net.Listener, error) {
	// UDP port zero does not reserve the same port in the TCP namespace.
	const maxAttempts = 16
	for attempt := 1; ; attempt++ {
		udp, err := net.ListenUDP("udp", addr)
		if err != nil {
			return nil, nil, err
		}
		tcp, err := listenTCP("tcp", udp.LocalAddr().String())
		if err == nil {
			return udp, tcp, nil
		}
		_ = udp.Close()
		if addr.Port != 0 || !errors.Is(err, syscall.EADDRINUSE) || attempt >= maxAttempts {
			return nil, nil, err
		}
	}
}

// StartWithAddrs 绑定指定的外部监听地址（生产为 :53 / :7890 / :9090，单测可使用 127.0.0.1:0）
func (d *FrontDispatcher) StartWithAddrs(dnsAddr, mixedAddr, clashAddr string) error {
	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return nil
	}
	if d.closed || d.stop == nil {
		d.stop = newDispatcherStop()
		d.closed = false
	}
	var udpConn *net.UDPConn
	var dnsTCP, mixedLn, clashLn net.Listener
	cleanup := func() {
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if dnsTCP != nil {
			_ = dnsTCP.Close()
		}
		if mixedLn != nil {
			_ = mixedLn.Close()
		}
		if clashLn != nil {
			_ = clashLn.Close()
		}
	}
	if dnsAddr != "" {
		uAddr, err := net.ResolveUDPAddr("udp", dnsAddr)
		if err != nil {
			d.mu.Unlock()
			return err
		}
		udpConn, dnsTCP, err = listenDNSPair(uAddr, net.Listen)
		if err != nil {
			d.mu.Unlock()
			return err
		}
	}
	if mixedAddr != "" {
		var err error
		mixedLn, err = net.Listen("tcp", mixedAddr)
		if err != nil {
			cleanup()
			d.mu.Unlock()
			return err
		}
	}
	if clashAddr != "" {
		var err error
		clashLn, err = net.Listen("tcp", clashAddr)
		if err != nil {
			cleanup()
			d.mu.Unlock()
			return err
		}
	}
	d.cfgDNSAddr = dnsAddr
	d.cfgMixedAddr = mixedAddr
	d.cfgClashAddr = clashAddr
	d.dnsUDPConn = udpConn
	d.dnsTCPList = dnsTCP
	d.mixedList = mixedLn
	d.clashList = clashLn
	d.connsMu.Lock()
	if d.activeConns == nil {
		d.activeConns = make(map[net.Conn]struct{})
	}
	d.connsClosed = false
	d.connsMu.Unlock()
	stopCh := d.stop.ch
	d.started = true
	d.mu.Unlock()

	maxTCP, maxUDP, udpQueue, _, _, _ := d.limits()
	if udpConn != nil {
		jobCh := make(chan udpPacketJob, udpQueue)
		for i := 0; i < maxUDP; i++ {
			netutil.SafeGo("FrontDNSUDPWorker", func() { d.runDNSUDPWorker(udpConn, stopCh, jobCh) })
		}
		netutil.SafeGo("FrontDNSUDP", func() { d.serveDNSUDP(udpConn, stopCh, jobCh) })
	}
	if dnsTCP != nil {
		netutil.SafeGo("FrontDNSTCP", func() { d.serveTCPForward(dnsTCP, stopCh, &d.dnsUpstream, "dns-tcp", maxTCP) })
	}
	if mixedLn != nil {
		netutil.SafeGo("FrontMixedTCP", func() { d.serveTCPForward(mixedLn, stopCh, &d.mixedUpstream, "mixed", maxTCP) })
	}
	if clashLn != nil {
		netutil.SafeGo("FrontClashTCP", func() { d.serveTCPForward(clashLn, stopCh, &d.clashUpstream, "clash-api", maxTCP) })
	}
	return nil
}

// IsStarted 返回前置分派器是否已成功绑定并运行
func (d *FrontDispatcher) IsStarted() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.started && !d.closed
}

// MatchesConfiguredAddrs reports whether the running dispatcher was started with the exact target listen addresses.
func (d *FrontDispatcher) MatchesConfiguredAddrs(dnsAddr, mixedAddr, clashAddr string) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.started && !d.closed &&
		normalizeBindAddr(d.cfgDNSAddr) == normalizeBindAddr(dnsAddr) &&
		normalizeBindAddr(d.cfgMixedAddr) == normalizeBindAddr(mixedAddr) &&
		normalizeBindAddr(d.cfgClashAddr) == normalizeBindAddr(clashAddr)
}

// ConfiguredAddrs returns the configured listen addresses recorded when StartWithAddrs succeeded.
func (d *FrontDispatcher) ConfiguredAddrs() (dnsAddr, mixedAddr, clashAddr string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.started || d.closed {
		return
	}
	return d.cfgDNSAddr, d.cfgMixedAddr, d.cfgClashAddr
}

func normalizeBindAddr(addr string) string {
	trimmed := strings.TrimSpace(addr)
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return trimmed
	}
	if host == "" || host == "::" {
		return net.JoinHostPort("::", port)
	}
	return net.JoinHostPort(host, port)
}

// CurrentUpstreams returns the currently configured atomic upstream slot addresses.
func (d *FrontDispatcher) CurrentUpstreams() (dnsAddr, mixedAddr, clashAddr string) {
	if d == nil {
		return
	}
	if p := d.dnsUpstream.Load(); p != nil {
		dnsAddr = *p
	}
	if p := d.mixedUpstream.Load(); p != nil {
		mixedAddr = *p
	}
	if p := d.clashUpstream.Load(); p != nil {
		clashAddr = *p
	}
	return
}

// SetUpstreams 原子切换 DNS / Mixed / ClashAPI 内部槽位上游目标（纳秒级无锁生效）
func (d *FrontDispatcher) SetUpstreams(dnsAddr, mixedAddr, clashAddr string) {
	if d == nil {
		return
	}
	if dnsAddr != "" {
		s := dnsAddr
		d.dnsUpstream.Store(&s)
	}
	if mixedAddr != "" {
		s := mixedAddr
		d.mixedUpstream.Store(&s)
	}
	if clashAddr != "" {
		s := clashAddr
		d.clashUpstream.Store(&s)
	}
}

// SetFallbackBuffering 在低内存退避停旧启新瞬间开启/关闭 <=300ms 微缓冲重试
func (d *FrontDispatcher) SetFallbackBuffering(active bool) {
	if d == nil {
		return
	}
	d.fallbackBuffering.Store(active)
}

// LocalAddrs 返回实际监听地址（供单测与日志观测）
func (d *FrontDispatcher) LocalAddrs() (dnsAddr, mixedAddr, clashAddr string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dnsUDPConn != nil {
		dnsAddr = d.dnsUDPConn.LocalAddr().String()
	}
	if d.mixedList != nil {
		mixedAddr = d.mixedList.Addr().String()
	}
	if d.clashList != nil {
		clashAddr = d.clashList.Addr().String()
	}
	return
}

// Close 优雅关闭所有前置监听套接字与活跃转发连接
func (d *FrontDispatcher) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	d.started = false
	stop := d.stop
	udpConn := d.dnsUDPConn
	d.dnsUDPConn = nil
	dnsTCP := d.dnsTCPList
	d.dnsTCPList = nil
	mixedLn := d.mixedList
	d.mixedList = nil
	clashLn := d.clashList
	d.clashList = nil
	d.mu.Unlock()

	stop.close()
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if dnsTCP != nil {
		_ = dnsTCP.Close()
	}
	if mixedLn != nil {
		_ = mixedLn.Close()
	}
	if clashLn != nil {
		_ = clashLn.Close()
	}

	d.connsMu.Lock()
	d.connsClosed = true
	conns := make([]net.Conn, 0, len(d.activeConns))
	for c := range d.activeConns {
		conns = append(conns, c)
	}
	clear(d.activeConns)
	d.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (d *FrontDispatcher) trackConn(c net.Conn, stopCh <-chan struct{}) bool {
	d.connsMu.Lock()
	defer d.connsMu.Unlock()
	if d.connsClosed {
		return false
	}
	select {
	case <-stopCh:
		return false
	default:
	}
	if d.activeConns == nil {
		d.activeConns = make(map[net.Conn]struct{})
	}
	d.activeConns[c] = struct{}{}
	return true
}

func (d *FrontDispatcher) untrackConn(c net.Conn) {
	d.connsMu.Lock()
	delete(d.activeConns, c)
	d.connsMu.Unlock()
}

func isClosedNetErr(err error) bool {
	return errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "use of closed network connection")
}

func nextErrorBackoff(current time.Duration) time.Duration {
	if current < acceptBackoffInitial {
		return acceptBackoffInitial
	}
	next := current * 2
	if next > acceptBackoffMax {
		return acceptBackoffMax
	}
	return next
}

func waitErrorBackoff(stopCh <-chan struct{}, current time.Duration) (next time.Duration, stopped bool) {
	wait := nextErrorBackoff(current)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-stopCh:
		return wait, true
	case <-timer.C:
		return wait, false
	}
}

func (d *FrontDispatcher) serveDNSUDP(udpConn *net.UDPConn, stopCh <-chan struct{}, jobCh chan<- udpPacketJob) {
	buf := make([]byte, 4096)
	// Dedicated fast lane for local loopback DNS queries (e.g. health.cubex.local sentinel)
	// so LAN DNS saturation can never starve local dataplane health probes.
	loopbackSem := make(chan struct{}, 8)
	var backoff time.Duration
	for {
		n, clientAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if isClosedNetErr(err) {
					return
				}
				var stopped bool
				backoff, stopped = waitErrorBackoff(stopCh, backoff)
				if stopped {
					return
				}
				continue
			}
		}
		backoff = 0
		if n < 12 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case jobCh <- udpPacketJob{pkt: pkt, clientAddr: clientAddr}:
		case <-stopCh:
			return
		default:
			if clientAddr != nil && clientAddr.IP.IsLoopback() {
				select {
				case loopbackSem <- struct{}{}:
					ca := clientAddr
					netutil.SafeGo("FrontDNSUDPLoopback", func() {
						defer func() { <-loopbackSem }()
						d.forwardDNSUDPPacket(udpConn, stopCh, pkt, ca)
					})
				default:
				}
			}
			// Drop non-loopback packet when UDP worker queue is saturated to prevent unbounded goroutine/memory growth.
		}
	}
}

func (d *FrontDispatcher) runDNSUDPWorker(udpConn *net.UDPConn, stopCh <-chan struct{}, jobCh <-chan udpPacketJob) {
	for {
		select {
		case <-stopCh:
			return
		case job := <-jobCh:
			d.forwardDNSUDPPacket(udpConn, stopCh, job.pkt, job.clientAddr)
		}
	}
}

func (d *FrontDispatcher) forwardDNSUDPPacket(udpConn *net.UDPConn, stopCh <-chan struct{}, pkt []byte, clientAddr *net.UDPAddr) {
	const maxMicroBufferWait = 300 * time.Millisecond
	deadline := time.Now().Add(maxMicroBufferWait)
	for {
		ptr := d.dnsUpstream.Load()
		upstream := ""
		if ptr != nil {
			upstream = *ptr
		}
		if upstream != "" {
			readTimeout := 1500 * time.Millisecond
			if d.fallbackBuffering.Load() {
				readTimeout = 80 * time.Millisecond
			}
			resp, err := exchangeUDPOnce(upstream, pkt, readTimeout)
			if err == nil && len(resp) >= 12 {
				_, _ = udpConn.WriteToUDP(resp, clientAddr)
				return
			}
		}
		// 若处于低内存微缓冲期或上游瞬态拒绝，在 300ms 预算内重试最新原子上游
		if time.Now().After(deadline) {
			return
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func exchangeUDPOnce(upstream string, req []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("udp", upstream, 250*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	return resp[:n], nil
}

func (d *FrontDispatcher) serveTCPForward(ln net.Listener, stopCh <-chan struct{}, upstreamPtr *atomic.Pointer[string], label string, maxConns int) {
	sem := make(chan struct{}, maxConns)
	var backoff time.Duration
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if isClosedNetErr(err) {
					return
				}
				var stopped bool
				backoff, stopped = waitErrorBackoff(stopCh, backoff)
				if stopped {
					return
				}
				continue
			}
		}
		backoff = 0
		select {
		case sem <- struct{}{}:
		default:
			_ = clientConn.Close()
			continue
		}
		netutil.SafeGo("serveTCPForwardConn", func() {
			defer func() { <-sem }()
			d.proxyTCPConn(clientConn, stopCh, upstreamPtr, label)
		})
	}
}

func configureTCPKeepAlive(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(defaultTCPKeepAlivePeriod)
	}
}

func (d *FrontDispatcher) proxyTCPConn(clientConn net.Conn, stopCh <-chan struct{}, upstreamPtr *atomic.Pointer[string], label string) {
	defer clientConn.Close()
	if !d.trackConn(clientConn, stopCh) {
		return
	}
	defer d.untrackConn(clientConn)

	_, _, _, handshakeTimeout, idleTimeout, halfCloseTimeout := d.limits()
	configureTCPKeepAlive(clientConn)
	_ = clientConn.SetDeadline(time.Now().Add(handshakeTimeout))

	var upstreamConn net.Conn
	var dialErr error
	deadline := time.Now().Add(300 * time.Millisecond)
	for {
		ptr := upstreamPtr.Load()
		target := ""
		if ptr != nil {
			target = *ptr
		}
		if target != "" {
			upstreamConn, dialErr = net.DialTimeout("tcp", target, 250*time.Millisecond)
			if dialErr == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			return
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	defer upstreamConn.Close()
	if !d.trackConn(upstreamConn, stopCh) {
		return
	}
	defer d.untrackConn(upstreamConn)

	configureTCPKeepAlive(upstreamConn)
	var deadlineMu sync.Mutex
	wrappedClient := newIdleDeadlineConn(clientConn, idleTimeout, halfCloseTimeout, &deadlineMu, true)
	wrappedUpstream := newIdleDeadlineConn(upstreamConn, idleTimeout, halfCloseTimeout, &deadlineMu, false)

	// Directional half-close: cap only the closed side with halfCloseTimeout so a surviving
	// slow response or upload after SHUT_WR retains idleTimeout instead of dying at 10s.
	markHalfClosed := func(dstWrap, srcWrap *idleDeadlineConn) {
		if tc, ok := dstWrap.Conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		deadlineMu.Lock()
		now := time.Now()
		cut := now.Add(halfCloseTimeout)
		dstWrap.writeClosed.Store(true)
		srcWrap.readClosed.Store(true)
		// Mark firstReadDone on 0-byte CloseWrite so surviving writes keep refreshing idleTimeout.
		srcWrap.firstReadDone.Store(true)
		_ = dstWrap.Conn.SetWriteDeadline(cut)
		_ = srcWrap.Conn.SetReadDeadline(cut)
		if idleTimeout > 0 {
			if !dstWrap.readClosed.Load() {
				dstWrap.lastReadRefresh.Store(now.UnixNano())
				_ = dstWrap.Conn.SetReadDeadline(now.Add(idleTimeout))
			}
			if !srcWrap.writeClosed.Load() {
				srcWrap.lastWriteRefresh.Store(now.UnixNano())
				_ = srcWrap.Conn.SetWriteDeadline(now.Add(idleTimeout))
			}
		}
		deadlineMu.Unlock()
	}

	done := make(chan struct{}, 2)
	netutil.SafeGo("FrontTCPCopyUp", func() {
		_, _ = io.Copy(wrappedUpstream, wrappedClient)
		markHalfClosed(wrappedUpstream, wrappedClient)
		done <- struct{}{}
	})
	netutil.SafeGo("FrontTCPCopyDown", func() {
		_, _ = io.Copy(wrappedClient, wrappedUpstream)
		markHalfClosed(wrappedClient, wrappedUpstream)
		done <- struct{}{}
	})
	<-done
	<-done
	_ = label
}

// probeInternalDNS 向内部槽位 DNS 端口发送标准最小 DNS 查询（localhost. A），校验内核 DNS 引擎已就绪可答复
func probeInternalDNS(addr string, timeout time.Duration) bool {
	if strings.TrimSpace(addr) == "" {
		return false
	}
	// 构造最小 RFC1035 查询: ID=0x4358, RD=1, QDCOUNT=1, QNAME="localhost.", QTYPE=A(1), QCLASS=IN(1)
	pkt := make([]byte, 0, 32)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x4358)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	pkt = append(pkt, hdr...)
	pkt = append(pkt, 9)
	pkt = append(pkt, []byte("localhost")...)
	pkt = append(pkt, 0, 0, 1, 0, 1)
	resp, err := exchangeUDPOnce(addr, pkt, timeout)
	if err != nil || len(resp) < 12 {
		return false
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x4358 {
		return false
	}
	// QR bit (0x8000) must be set
	if binary.BigEndian.Uint16(resp[2:4])&0x8000 == 0 {
		return false
	}
	return true
}

// logFrontDispatcherReady 输出前置分派器就绪摘要
func logFrontDispatcherReady(dnsAddr, mixedAddr, clashAddr string) {
	log.Printf("⚡ [MBB FrontDispatcher] 常驻前置零断流分派器就绪: DNS=%s, Mixed=%s, ClashAPI=%s", dnsAddr, mixedAddr, clashAddr)
}
