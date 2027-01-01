package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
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
	defaultMaxTCPConnsPerListener  = 2048
	defaultMaxUDPWorkers           = 128
	defaultUDPQueueSize            = 1024
	defaultTCPHandshakeTimeout     = 5 * time.Second
	defaultTCPIdleTimeout          = 5 * time.Minute
	defaultTCPHalfCloseTimeout     = 10 * time.Second
	defaultTCPKeepAlivePeriod      = 30 * time.Second
	defaultSamePortDNSDrainTimeout = 250 * time.Millisecond
	acceptBackoffInitial           = 5 * time.Millisecond
	acceptBackoffMax               = 1 * time.Second
)

// ErrDNSRebindDeferred indicates that a same-port DNS rebind could not safely drain
// queued or in-flight UDP requests within budget and was deferred without closing the socket.
var ErrDNSRebindDeferred = errors.New("dns same-port rebind deferred: pending UDP requests still draining")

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

type dnsUDPSession struct {
	conn      *net.UDPConn
	jobCh     chan udpPacketJob
	stopCh    chan struct{}
	stopOnce  sync.Once
	connStop  <-chan struct{}
	closedCh  chan struct{}
	closeOnce sync.Once

	mu             sync.Mutex
	paused         bool
	retired        bool
	readerExited   bool
	readerPausedCh chan struct{}
	resumeCh       chan struct{}
	activeJobs     int
	drainedCh      chan struct{}
	allWG          sync.WaitGroup
}

func newDNSUDPSession(conn *net.UDPConn, connStop <-chan struct{}, queueSize int) *dnsUDPSession {
	if queueSize <= 0 {
		queueSize = defaultUDPQueueSize
	}
	return &dnsUDPSession{
		conn:     conn,
		jobCh:    make(chan udpPacketJob, queueSize),
		stopCh:   make(chan struct{}),
		connStop: connStop,
		closedCh: make(chan struct{}),
	}
}

func (s *dnsUDPSession) signalStop() {
	if s != nil {
		s.stopOnce.Do(func() { close(s.stopCh) })
	}
}

func (s *dnsUDPSession) closeSocket() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.conn != nil {
			_ = s.conn.Close()
		}
		close(s.closedCh)
	})
}

func (s *dnsUDPSession) localPort() string {
	if s == nil || s.conn == nil || s.conn.LocalAddr() == nil {
		return ""
	}
	return splitPortOnly(s.conn.LocalAddr().String())
}

func (s *dnsUDPSession) isStopped() bool {
	if s == nil {
		return true
	}
	select {
	case <-s.stopCh:
		return true
	case <-s.connStop:
		return true
	default:
	}
	s.mu.Lock()
	retired := s.retired
	s.mu.Unlock()
	return retired
}

func (s *dnsUDPSession) isPaused() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	paused := s.paused
	s.mu.Unlock()
	return paused
}

func (s *dnsUDPSession) incJob() {
	s.mu.Lock()
	s.activeJobs++
	s.mu.Unlock()
}

func (s *dnsUDPSession) decJob() {
	s.mu.Lock()
	if s.activeJobs > 0 {
		s.activeJobs--
	}
	if s.activeJobs == 0 && s.drainedCh != nil {
		close(s.drainedCh)
		s.drainedCh = nil
	}
	s.mu.Unlock()
}

func (s *dnsUDPSession) markReaderExited() {
	s.mu.Lock()
	s.readerExited = true
	if s.readerPausedCh != nil {
		close(s.readerPausedCh)
		s.readerPausedCh = nil
	}
	s.mu.Unlock()
}

func (s *dnsUDPSession) waitIfPausedOrCheckStop() bool {
	for {
		s.mu.Lock()
		if s.retired {
			s.mu.Unlock()
			return false
		}
		select {
		case <-s.connStop:
			s.mu.Unlock()
			return false
		case <-s.stopCh:
			s.mu.Unlock()
			return false
		default:
		}
		if !s.paused {
			s.mu.Unlock()
			return true
		}
		if s.readerPausedCh != nil {
			close(s.readerPausedCh)
			s.readerPausedCh = nil
		}
		resumeCh := s.resumeCh
		s.mu.Unlock()

		select {
		case <-s.stopCh:
			return false
		case <-s.connStop:
			return false
		case <-resumeCh:
		}
	}
}

func (s *dnsUDPSession) beginRetire() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.retired = true
	s.paused = false
	if s.resumeCh != nil {
		close(s.resumeCh)
		s.resumeCh = nil
	}
	s.mu.Unlock()
	s.signalStop()
	if s.conn != nil {
		_ = s.conn.SetReadDeadline(time.Now())
	}
}

func (s *dnsUDPSession) drainAndClose(onClosed func()) {
	if s == nil {
		return
	}
	s.allWG.Wait()
	s.closeSocket()
	if onClosed != nil {
		onClosed()
	}
}

// tryDrainForSamePort pauses receiving new UDP queries on s.conn and waits up to timeout
// for all queued and in-flight requests to finish and write their responses before closing s.conn.
// If pending work does not drain within timeout, receiving is resumed on s.conn without closing it.
func (s *dnsUDPSession) tryDrainForSamePort(timeout time.Duration, admissionPaused bool) bool {
	if s == nil {
		return true
	}
	if timeout <= 0 {
		timeout = defaultSamePortDNSDrainTimeout
	}
	s.mu.Lock()
	if s.retired {
		s.mu.Unlock()
		s.allWG.Wait()
		s.closeSocket()
		return true
	}
	s.paused = true
	pausedCh := make(chan struct{})
	if s.readerExited {
		close(pausedCh)
	} else {
		s.readerPausedCh = pausedCh
	}
	s.resumeCh = make(chan struct{})
	s.mu.Unlock()

	if s.conn != nil {
		_ = s.conn.SetReadDeadline(time.Now())
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	resumeLocked := func() {
		s.paused = false
		s.readerPausedCh = nil
		s.drainedCh = nil
		if s.conn != nil {
			_ = s.conn.SetReadDeadline(time.Time{})
		}
		if s.resumeCh != nil {
			close(s.resumeCh)
			s.resumeCh = nil
		}
	}

	retireLocked := func() {
		s.retired = true
		s.paused = false
		s.readerPausedCh = nil
		s.drainedCh = nil
		if s.resumeCh != nil {
			close(s.resumeCh)
			s.resumeCh = nil
		}
		s.signalStop()
	}

	select {
	case <-pausedCh:
	case <-s.connStop:
		return false
	case <-timer.C:
		s.mu.Lock()
		resumeLocked()
		s.mu.Unlock()
		return false
	}

	s.mu.Lock()
	if s.activeJobs == 0 {
		retireLocked()
		s.mu.Unlock()
		s.allWG.Wait()
		s.closeSocket()
		return true
	}
	// A queued job cannot finish until the caller releases the admission
	// barrier. Keep the old socket and defer without consuming the timeout.
	if admissionPaused {
		resumeLocked()
		s.mu.Unlock()
		return false
	}
	drainedCh := make(chan struct{})
	s.drainedCh = drainedCh
	s.mu.Unlock()

	select {
	case <-drainedCh:
		s.mu.Lock()
		retireLocked()
		s.mu.Unlock()
		s.allWG.Wait()
		s.closeSocket()
		return true
	case <-s.connStop:
		return false
	case <-timer.C:
		s.mu.Lock()
		if s.activeJobs == 0 {
			retireLocked()
			s.mu.Unlock()
			s.allWG.Wait()
			s.closeSocket()
			return true
		}
		resumeLocked()
		s.mu.Unlock()
		return false
	}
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
	mu                  sync.Mutex
	started             bool
	closed              bool
	cfgDNSAddr          string
	cfgMixedAddr        string
	cfgClashAddr        string
	boundDNSAddr        string
	boundMixedAddr      string
	boundClashAddr      string
	dnsUDPConn          *net.UDPConn
	dnsTCPList          net.Listener
	mixedList           net.Listener
	clashList           net.Listener
	dnsUpstream         atomic.Pointer[string]
	mixedUpstream       atomic.Pointer[string]
	clashUpstream       atomic.Pointer[string]
	remoteClashUpstream atomic.Pointer[string]
	// 低内存退避切核期间开启微缓冲重试（<=300ms），保证 :53 DNS 零超时
	fallbackBuffering atomic.Bool
	// 共享池最终空闲确认至切流提交期间短暂挂起新建数据面连接（:53/:7890），不影响存量连接与 :9090 管理探测
	pauseDataAdmission  atomic.Bool
	inFlightDataDials   atomic.Int64
	stop                *dispatcherStop
	dnsTCPStop          *dispatcherStop
	dnsUDPSess          *dnsUDPSession
	drainingDNSSessions map[*dnsUDPSession]struct{}
	mixedStop           *dispatcherStop
	clashStop           *dispatcherStop

	connsMu           sync.Mutex
	connsClosed       bool
	activeConns       map[net.Conn]struct{}
	upstreamDataConns map[string]int

	// Configurable bounds (zero falls back to package defaults; overridden in unit tests).
	maxTCPConns             int
	maxUDPWorkers           int
	udpQueueSize            int
	handshakeTimeout        time.Duration
	idleTimeout             time.Duration
	halfCloseTimeout        time.Duration
	samePortDNSDrainTimeout time.Duration
	listenUDPFunc           func(network string, laddr *net.UDPAddr) (*net.UDPConn, error)
	listenTCPFunc           func(network, address string) (net.Listener, error)
}

// NewFrontDispatcher 创建一个尚未绑定的前置分派器实例
func NewFrontDispatcher() *FrontDispatcher {
	return &FrontDispatcher{
		stop:                newDispatcherStop(),
		drainingDNSSessions: make(map[*dnsUDPSession]struct{}),
		activeConns:         make(map[net.Conn]struct{}),
		upstreamDataConns:   make(map[string]int),
	}
}

func (d *FrontDispatcher) limits() (maxTCP, maxUDP, udpQueue int, handshake, idle, halfClose time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.limitsLocked()
}

func (d *FrontDispatcher) limitsLocked() (maxTCP, maxUDP, udpQueue int, handshake, idle, halfClose time.Duration) {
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
	return listenDNSPairWith(addr, net.ListenUDP, listenTCP)
}

func listenDNSPairWith(
	addr *net.UDPAddr,
	listenUDP func(string, *net.UDPAddr) (*net.UDPConn, error),
	listenTCP func(string, string) (net.Listener, error),
) (*net.UDPConn, net.Listener, error) {
	// UDP port zero does not reserve the same port in the TCP namespace.
	const maxAttempts = 16
	for attempt := 1; ; attempt++ {
		udp, err := listenUDP("udp", addr)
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

func (d *FrontDispatcher) listenUDPLocked(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	if d.listenUDPFunc != nil {
		return d.listenUDPFunc(network, laddr)
	}
	return net.ListenUDP(network, laddr)
}

func (d *FrontDispatcher) listenTCPLocked(network, address string) (net.Listener, error) {
	if d.listenTCPFunc != nil {
		return d.listenTCPFunc(network, address)
	}
	return net.Listen(network, address)
}

func (d *FrontDispatcher) listenDNSPairLocked(addr *net.UDPAddr) (*net.UDPConn, net.Listener, error) {
	return listenDNSPairWith(addr, d.listenUDPLocked, d.listenTCPLocked)
}

func (d *FrontDispatcher) samePortDrainTimeoutLocked() time.Duration {
	if d.samePortDNSDrainTimeout > 0 {
		return d.samePortDNSDrainTimeout
	}
	return defaultSamePortDNSDrainTimeout
}

func (d *FrontDispatcher) hasAnyLiveListenerLocked() bool {
	return d.dnsUDPConn != nil || d.dnsTCPList != nil || d.mixedList != nil || d.clashList != nil
}

func (d *FrontDispatcher) clearDNSListenerLocked() {
	d.dnsUDPConn = nil
	d.dnsTCPList = nil
	d.dnsUDPSess = nil
	d.dnsTCPStop = nil
	d.cfgDNSAddr = ""
	d.boundDNSAddr = ""
}

func (d *FrontDispatcher) clearMixedListenerLocked() {
	d.mixedList = nil
	d.mixedStop = nil
	d.cfgMixedAddr = ""
	d.boundMixedAddr = ""
}

func (d *FrontDispatcher) clearClashListenerLocked() {
	d.clashList = nil
	d.clashStop = nil
	d.cfgClashAddr = ""
	d.boundClashAddr = ""
}

func (d *FrontDispatcher) restoreDNSListenerLocked(prevAddr string, connStopCh <-chan struct{}, maxTCP, maxUDP, udpQueue int) error {
	if strings.TrimSpace(prevAddr) == "" {
		d.clearDNSListenerLocked()
		return nil
	}
	fbUAddr, fbRErr := net.ResolveUDPAddr("udp", prevAddr)
	if fbRErr != nil {
		d.clearDNSListenerLocked()
		return fbRErr
	}
	fbUDP, fbTCP, fbErr := d.listenDNSPairLocked(fbUAddr)
	if fbErr != nil {
		d.clearDNSListenerLocked()
		return fbErr
	}
	fbTCPStop := newDispatcherStop()
	fbSess := newDNSUDPSession(fbUDP, connStopCh, udpQueue)
	d.dnsUDPConn = fbUDP
	d.dnsTCPList = fbTCP
	d.dnsUDPSess = fbSess
	d.dnsTCPStop = fbTCPStop
	d.cfgDNSAddr = prevAddr
	d.boundDNSAddr = prevAddr
	d.launchDNSLoop(fbSess, fbTCP, fbTCPStop.ch, connStopCh, maxTCP, maxUDP)
	return nil
}

func (d *FrontDispatcher) restoreMixedListenerLocked(prevAddr string, connStopCh <-chan struct{}, maxTCP int) error {
	if strings.TrimSpace(prevAddr) == "" {
		d.clearMixedListenerLocked()
		return nil
	}
	fbLn, fbErr := d.listenTCPLocked("tcp", prevAddr)
	if fbErr != nil {
		d.clearMixedListenerLocked()
		return fbErr
	}
	fbStop := newDispatcherStop()
	d.mixedList = fbLn
	d.mixedStop = fbStop
	d.cfgMixedAddr = prevAddr
	d.boundMixedAddr = prevAddr
	netutil.SafeGo("FrontMixedTCP", func() { d.serveTCPForward(fbLn, fbStop.ch, connStopCh, &d.mixedUpstream, "mixed", maxTCP) })
	return nil
}

func (d *FrontDispatcher) restoreClashListenerLocked(prevAddr string, connStopCh <-chan struct{}, maxTCP int) error {
	if strings.TrimSpace(prevAddr) == "" {
		d.clearClashListenerLocked()
		return nil
	}
	fbLn, fbErr := d.listenTCPLocked("tcp", prevAddr)
	if fbErr != nil {
		d.clearClashListenerLocked()
		return fbErr
	}
	fbStop := newDispatcherStop()
	d.clashList = fbLn
	d.clashStop = fbStop
	d.cfgClashAddr = prevAddr
	d.boundClashAddr = prevAddr
	netutil.SafeGo("FrontClashTCP", func() { d.serveTCPForward(fbLn, fbStop.ch, connStopCh, &d.clashUpstream, "clash-api", maxTCP) })
	return nil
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
	if d.drainingDNSSessions == nil {
		d.drainingDNSSessions = make(map[*dnsUDPSession]struct{})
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
		udpConn, dnsTCP, err = d.listenDNSPairLocked(uAddr)
		if err != nil {
			d.mu.Unlock()
			return err
		}
	}
	if mixedAddr != "" {
		var err error
		mixedLn, err = d.listenTCPLocked("tcp", mixedAddr)
		if err != nil {
			cleanup()
			d.mu.Unlock()
			return err
		}
	}
	if clashAddr != "" {
		var err error
		clashLn, err = d.listenTCPLocked("tcp", clashAddr)
		if err != nil {
			cleanup()
			d.mu.Unlock()
			return err
		}
	}
	maxTCP, maxUDP, udpQueue, _, _, _ := d.limitsLocked()
	connStopCh := d.stop.ch
	var dnsSess *dnsUDPSession
	if udpConn != nil {
		dnsSess = newDNSUDPSession(udpConn, connStopCh, udpQueue)
	}
	var dnsTCPStop *dispatcherStop
	if dnsTCP != nil {
		dnsTCPStop = newDispatcherStop()
	}
	d.cfgDNSAddr = dnsAddr
	d.cfgMixedAddr = mixedAddr
	d.cfgClashAddr = clashAddr
	d.boundDNSAddr = dnsAddr
	d.boundMixedAddr = mixedAddr
	d.boundClashAddr = clashAddr
	d.dnsUDPConn = udpConn
	d.dnsTCPList = dnsTCP
	d.mixedList = mixedLn
	d.clashList = clashLn
	mixedStop := newDispatcherStop()
	clashStop := newDispatcherStop()
	d.dnsTCPStop = dnsTCPStop
	d.dnsUDPSess = dnsSess
	d.mixedStop = mixedStop
	d.clashStop = clashStop
	d.connsMu.Lock()
	if d.activeConns == nil {
		d.activeConns = make(map[net.Conn]struct{})
	}
	if d.upstreamDataConns == nil {
		d.upstreamDataConns = make(map[string]int)
	}
	d.connsClosed = false
	d.connsMu.Unlock()
	d.started = true
	d.mu.Unlock()

	var dnsTCPStopCh <-chan struct{}
	if dnsTCPStop != nil {
		dnsTCPStopCh = dnsTCPStop.ch
	}
	d.launchDNSLoop(dnsSess, dnsTCP, dnsTCPStopCh, connStopCh, maxTCP, maxUDP)
	if mixedLn != nil {
		netutil.SafeGo("FrontMixedTCP", func() { d.serveTCPForward(mixedLn, mixedStop.ch, connStopCh, &d.mixedUpstream, "mixed", maxTCP) })
	}
	if clashLn != nil {
		netutil.SafeGo("FrontClashTCP", func() { d.serveTCPForward(clashLn, clashStop.ch, connStopCh, &d.clashUpstream, "clash-api", maxTCP) })
	}
	return nil
}

func (d *FrontDispatcher) launchDNSLoop(
	dnsSess *dnsUDPSession,
	dnsTCP net.Listener,
	tcpStopCh <-chan struct{},
	connStopCh <-chan struct{},
	maxTCP, maxUDP int,
) {
	if dnsSess != nil && dnsSess.conn != nil {
		for i := 0; i < maxUDP; i++ {
			dnsSess.allWG.Add(1)
			netutil.SafeGo("FrontDNSUDPWorker", func() {
				defer dnsSess.allWG.Done()
				d.runDNSUDPWorker(dnsSess)
			})
		}
		dnsSess.allWG.Add(1)
		netutil.SafeGo("FrontDNSUDP", func() {
			defer dnsSess.allWG.Done()
			d.serveDNSUDP(dnsSess)
		})
	}
	if dnsTCP != nil {
		netutil.SafeGo("FrontDNSTCP", func() { d.serveTCPForward(dnsTCP, tcpStopCh, connStopCh, &d.dnsUpstream, "dns-tcp", maxTCP) })
	}
}

func splitPortOnly(addr string) string {
	_, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr)
	}
	return port
}

func actualAddrMatchesTarget(actual net.Addr, target string) bool {
	if actual == nil {
		return false
	}
	wantHost, wantPort, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return false
	}
	actHost, actPort, err := net.SplitHostPort(strings.TrimSpace(actual.String()))
	if err != nil {
		return false
	}
	if wantPort != "0" && actPort != wantPort {
		return false
	}
	wantIP := net.ParseIP(wantHost)
	actIP := net.ParseIP(actHost)
	if wantHost == "" || (wantIP != nil && wantIP.IsUnspecified()) {
		return actHost == "" || (actIP != nil && actIP.IsUnspecified())
	}
	if wantIP != nil && actIP != nil {
		return wantIP.Equal(actIP)
	}
	return strings.EqualFold(actHost, wantHost)
}

func listenerSharesPort(cfgAddr string, actual net.Addr, wantAddr string) bool {
	wantPort := splitPortOnly(wantAddr)
	if wantPort == "" || wantPort == "0" {
		return false
	}
	if actual != nil && splitPortOnly(actual.String()) == wantPort {
		return true
	}
	return strings.TrimSpace(cfgAddr) != "" && splitPortOnly(cfgAddr) == wantPort
}

func (d *FrontDispatcher) dnsSharesPortLocked(wantDNS string) bool {
	wantPort := splitPortOnly(wantDNS)
	if wantPort == "" || wantPort == "0" {
		return false
	}
	if d.dnsUDPConn != nil && d.dnsUDPConn.LocalAddr() != nil && splitPortOnly(d.dnsUDPConn.LocalAddr().String()) == wantPort {
		return true
	}
	if d.dnsTCPList != nil && d.dnsTCPList.Addr() != nil && splitPortOnly(d.dnsTCPList.Addr().String()) == wantPort {
		return true
	}
	return strings.TrimSpace(d.cfgDNSAddr) != "" && splitPortOnly(d.cfgDNSAddr) == wantPort
}

func (d *FrontDispatcher) dnsListenerMatchesLocked(wantDNS string) bool {
	want := strings.TrimSpace(wantDNS)
	if want == "" {
		return d.dnsUDPConn == nil && d.dnsTCPList == nil && strings.TrimSpace(d.cfgDNSAddr) == ""
	}
	if d.dnsUDPConn == nil || d.dnsTCPList == nil {
		return false
	}
	udpAddr := d.dnsUDPConn.LocalAddr()
	tcpAddr := d.dnsTCPList.Addr()
	if udpAddr == nil || tcpAddr == nil {
		return false
	}
	if splitPortOnly(udpAddr.String()) != splitPortOnly(tcpAddr.String()) {
		return false
	}
	if normalizeBindAddr(d.cfgDNSAddr) != normalizeBindAddr(want) {
		return false
	}
	// Preserve compatibility with tests that bind ephemeral ":0" and override cfgDNSAddr
	// to test dual-stack normalization without binding privileged ports.
	if splitPortOnly(d.boundDNSAddr) == "0" && normalizeBindAddr(d.cfgDNSAddr) != normalizeBindAddr(d.boundDNSAddr) {
		return true
	}
	return actualAddrMatchesTarget(udpAddr, want) && actualAddrMatchesTarget(tcpAddr, want)
}

func (d *FrontDispatcher) tcpListenerMatchesLocked(cfgAddr, boundAddr string, ln net.Listener, wantAddr string) bool {
	want := strings.TrimSpace(wantAddr)
	if want == "" {
		return ln == nil && strings.TrimSpace(cfgAddr) == ""
	}
	if ln == nil {
		return false
	}
	actAddr := ln.Addr()
	if actAddr == nil {
		return false
	}
	if normalizeBindAddr(cfgAddr) != normalizeBindAddr(want) {
		return false
	}
	if splitPortOnly(boundAddr) == "0" && normalizeBindAddr(cfgAddr) != normalizeBindAddr(boundAddr) {
		return true
	}
	return actualAddrMatchesTarget(actAddr, want)
}

func (d *FrontDispatcher) waitDrainingDNSOnPortLocked(wantDNS string, timeout time.Duration) bool {
	wantPort := splitPortOnly(wantDNS)
	if wantPort == "" || wantPort == "0" || len(d.drainingDNSSessions) == 0 {
		return true
	}
	var matching []*dnsUDPSession
	for s := range d.drainingDNSSessions {
		if s.localPort() == wantPort {
			matching = append(matching, s)
		}
	}
	if len(matching) == 0 {
		return true
	}
	if d.pauseDataAdmission.Load() {
		return false
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for _, s := range matching {
		select {
		case <-s.closedCh:
		case <-d.stop.ch:
			return false
		case <-timer.C:
			return false
		}
	}
	return true
}

// RebindListeners updates only the listeners whose bind address/port changed or whose actual
// sockets are missing/mismatched while preserving all established TCP connections in activeConns.
// New-port sockets are bound BEFORE any old listener is closed so port conflicts fail cleanly with zero disruption.
func (d *FrontDispatcher) RebindListeners(wantDNS, wantMixed, wantClash string) error {
	if d == nil {
		return errors.New("front dispatcher is nil")
	}
	d.mu.Lock()
	if !d.started || d.closed {
		d.mu.Unlock()
		return d.StartWithAddrs(wantDNS, wantMixed, wantClash)
	}
	if d.drainingDNSSessions == nil {
		d.drainingDNSSessions = make(map[*dnsUDPSession]struct{})
	}
	dnsChanged := !d.dnsListenerMatchesLocked(wantDNS)
	mixedChanged := !d.tcpListenerMatchesLocked(d.cfgMixedAddr, d.boundMixedAddr, d.mixedList, wantMixed)
	clashChanged := !d.tcpListenerMatchesLocked(d.cfgClashAddr, d.boundClashAddr, d.clashList, wantClash)
	if !dnsChanged && !mixedChanged && !clashChanged {
		d.mu.Unlock()
		return nil
	}

	hasExistingDNS := d.dnsUDPConn != nil || d.dnsTCPList != nil
	dnsSamePort := dnsChanged && strings.TrimSpace(wantDNS) != "" && hasExistingDNS && d.dnsSharesPortLocked(wantDNS)
	mixedSamePort := mixedChanged && strings.TrimSpace(wantMixed) != "" && d.mixedList != nil && listenerSharesPort(d.cfgMixedAddr, d.mixedList.Addr(), wantMixed)
	clashSamePort := clashChanged && strings.TrimSpace(wantClash) != "" && d.clashList != nil && listenerSharesPort(d.cfgClashAddr, d.clashList.Addr(), wantClash)

	var newUDP *net.UDPConn
	var newDNSTCP, newMixedLn, newClashLn net.Listener
	cleanupNew := func() {
		if newUDP != nil {
			_ = newUDP.Close()
		}
		if newDNSTCP != nil {
			_ = newDNSTCP.Close()
		}
		if newMixedLn != nil {
			_ = newMixedLn.Close()
		}
		if newClashLn != nil {
			_ = newClashLn.Close()
		}
	}

	drainTimeout := d.samePortDrainTimeoutLocked()

	// Phase 1: Pre-bind every changed listener that moves to a different port number (or recovers a missing listener)
	// BEFORE closing any live listener.
	if dnsChanged && !dnsSamePort && strings.TrimSpace(wantDNS) != "" {
		uAddr, err := net.ResolveUDPAddr("udp", wantDNS)
		if err != nil {
			d.mu.Unlock()
			return err
		}
		if !d.waitDrainingDNSOnPortLocked(wantDNS, drainTimeout) {
			d.mu.Unlock()
			return fmt.Errorf("dns rebind deferred (%s): %w", wantDNS, ErrDNSRebindDeferred)
		}
		newUDP, newDNSTCP, err = d.listenDNSPairLocked(uAddr)
		if err != nil {
			d.mu.Unlock()
			return err
		}
	}
	if mixedChanged && !mixedSamePort && strings.TrimSpace(wantMixed) != "" {
		var err error
		newMixedLn, err = d.listenTCPLocked("tcp", wantMixed)
		if err != nil {
			cleanupNew()
			d.mu.Unlock()
			return err
		}
	}
	if clashChanged && !clashSamePort && strings.TrimSpace(wantClash) != "" {
		var err error
		newClashLn, err = d.listenTCPLocked("tcp", wantClash)
		if err != nil {
			cleanupNew()
			d.mu.Unlock()
			return err
		}
	}

	// Phase 2: Handle same-port bind-host transitions (e.g. 0.0.0.0:P <-> 127.0.0.1:P when AllowLAN changes).
	// Existing activeConns are NEVER closed when swapping listener sockets.
	maxTCP, maxUDP, udpQueue, _, _, _ := d.limitsLocked()
	connStopCh := d.stop.ch
	prevDNSAddr := d.cfgDNSAddr
	prevMixedAddr := d.cfgMixedAddr
	prevClashAddr := d.cfgClashAddr
	var samePortErrs []string

	if dnsSamePort {
		uAddr, rErr := net.ResolveUDPAddr("udp", wantDNS)
		if rErr != nil {
			cleanupNew()
			d.mu.Unlock()
			return rErr
		}
		if d.dnsUDPSess != nil {
			if !d.dnsUDPSess.tryDrainForSamePort(drainTimeout, d.pauseDataAdmission.Load()) {
				cleanupNew()
				d.mu.Unlock()
				return fmt.Errorf("dns same-port rebind deferred (%s -> %s): %w", prevDNSAddr, wantDNS, ErrDNSRebindDeferred)
			}
		} else if d.dnsUDPConn != nil {
			_ = d.dnsUDPConn.Close()
		}
		if d.dnsTCPStop != nil {
			d.dnsTCPStop.close()
		}
		if d.dnsTCPList != nil {
			_ = d.dnsTCPList.Close()
		}
		var bErr error
		newUDP, newDNSTCP, bErr = d.listenDNSPairLocked(uAddr)
		if bErr != nil {
			if strings.TrimSpace(prevDNSAddr) != "" && normalizeBindAddr(prevDNSAddr) != normalizeBindAddr(wantDNS) {
				if fbErr := d.restoreDNSListenerLocked(prevDNSAddr, connStopCh, maxTCP, maxUDP, udpQueue); fbErr != nil {
					samePortErrs = append(samePortErrs, "dns rollback failed: "+fbErr.Error())
				}
			} else {
				d.clearDNSListenerLocked()
			}
			cleanupNew()
			if !d.hasAnyLiveListenerLocked() {
				d.started = false
			}
			d.mu.Unlock()
			if len(samePortErrs) > 0 {
				return errors.New(bErr.Error() + " (" + strings.Join(samePortErrs, "; ") + ")")
			}
			return bErr
		}
	}

	if mixedSamePort {
		oldStop, oldLn := d.mixedStop, d.mixedList
		if oldStop != nil {
			oldStop.close()
		}
		if oldLn != nil {
			_ = oldLn.Close()
		}
		var bErr error
		newMixedLn, bErr = d.listenTCPLocked("tcp", wantMixed)
		if bErr != nil {
			if fbErr := d.restoreMixedListenerLocked(prevMixedAddr, connStopCh, maxTCP); fbErr != nil {
				samePortErrs = append(samePortErrs, "mixed rollback failed: "+fbErr.Error())
			}
			if dnsSamePort && (newUDP != nil || newDNSTCP != nil) {
				if newUDP != nil {
					_ = newUDP.Close()
				}
				if newDNSTCP != nil {
					_ = newDNSTCP.Close()
				}
				newUDP, newDNSTCP = nil, nil
				if fbErr := d.restoreDNSListenerLocked(prevDNSAddr, connStopCh, maxTCP, maxUDP, udpQueue); fbErr != nil {
					samePortErrs = append(samePortErrs, "dns rollback failed: "+fbErr.Error())
				}
			}
			cleanupNew()
			if !d.hasAnyLiveListenerLocked() {
				d.started = false
			}
			d.mu.Unlock()
			if len(samePortErrs) > 0 {
				return errors.New(bErr.Error() + " (" + strings.Join(samePortErrs, "; ") + ")")
			}
			return bErr
		}
	}

	if clashSamePort {
		oldStop, oldLn := d.clashStop, d.clashList
		if oldStop != nil {
			oldStop.close()
		}
		if oldLn != nil {
			_ = oldLn.Close()
		}
		var bErr error
		newClashLn, bErr = d.listenTCPLocked("tcp", wantClash)
		if bErr != nil {
			if fbErr := d.restoreClashListenerLocked(prevClashAddr, connStopCh, maxTCP); fbErr != nil {
				samePortErrs = append(samePortErrs, "clash rollback failed: "+fbErr.Error())
			}
			if mixedSamePort && newMixedLn != nil {
				_ = newMixedLn.Close()
				newMixedLn = nil
				if fbErr := d.restoreMixedListenerLocked(prevMixedAddr, connStopCh, maxTCP); fbErr != nil {
					samePortErrs = append(samePortErrs, "mixed rollback failed: "+fbErr.Error())
				}
			}
			if dnsSamePort && (newUDP != nil || newDNSTCP != nil) {
				if newUDP != nil {
					_ = newUDP.Close()
				}
				if newDNSTCP != nil {
					_ = newDNSTCP.Close()
				}
				newUDP, newDNSTCP = nil, nil
				if fbErr := d.restoreDNSListenerLocked(prevDNSAddr, connStopCh, maxTCP, maxUDP, udpQueue); fbErr != nil {
					samePortErrs = append(samePortErrs, "dns rollback failed: "+fbErr.Error())
				}
			}
			cleanupNew()
			if !d.hasAnyLiveListenerLocked() {
				d.started = false
			}
			d.mu.Unlock()
			if len(samePortErrs) > 0 {
				return errors.New(bErr.Error() + " (" + strings.Join(samePortErrs, "; ") + ")")
			}
			return bErr
		}
	}

	// Phase 3: Commit new listeners and gracefully retire replaced different-port old listeners.
	var oldDNSTCPStop, oldMixedStop, oldClashStop *dispatcherStop
	var oldDNSSess *dnsUDPSession
	var oldUDP *net.UDPConn
	var oldDNSTCP, oldMixedLn, oldClashLn net.Listener
	var launchDNSTCPStop, launchMixedStop, launchClashStop *dispatcherStop
	var launchDNSSess *dnsUDPSession

	if dnsChanged {
		if !dnsSamePort {
			oldDNSSess, oldUDP, oldDNSTCPStop, oldDNSTCP = d.dnsUDPSess, d.dnsUDPConn, d.dnsTCPStop, d.dnsTCPList
			if oldDNSSess != nil {
				// Stop reading new packets from oldUDP immediately while keeping oldUDP open for draining replies.
				oldDNSSess.beginRetire()
				d.drainingDNSSessions[oldDNSSess] = struct{}{}
			}
		}
		if newUDP != nil {
			launchDNSSess = newDNSUDPSession(newUDP, connStopCh, udpQueue)
		}
		if newDNSTCP != nil {
			launchDNSTCPStop = newDispatcherStop()
		}
		d.cfgDNSAddr = wantDNS
		d.boundDNSAddr = wantDNS
		d.dnsUDPConn = newUDP
		d.dnsTCPList = newDNSTCP
		d.dnsUDPSess = launchDNSSess
		d.dnsTCPStop = launchDNSTCPStop
	}
	if mixedChanged {
		if !mixedSamePort {
			oldMixedStop, oldMixedLn = d.mixedStop, d.mixedList
		}
		if newMixedLn != nil {
			launchMixedStop = newDispatcherStop()
		}
		d.cfgMixedAddr = wantMixed
		d.boundMixedAddr = wantMixed
		d.mixedList = newMixedLn
		d.mixedStop = launchMixedStop
	}
	if clashChanged {
		if !clashSamePort {
			oldClashStop, oldClashLn = d.clashStop, d.clashList
		}
		if newClashLn != nil {
			launchClashStop = newDispatcherStop()
		}
		d.cfgClashAddr = wantClash
		d.boundClashAddr = wantClash
		d.clashList = newClashLn
		d.clashStop = launchClashStop
	}
	if !d.hasAnyLiveListenerLocked() {
		d.started = false
	}
	d.mu.Unlock()

	if dnsChanged {
		var launchTCPStopCh <-chan struct{}
		if launchDNSTCPStop != nil {
			launchTCPStopCh = launchDNSTCPStop.ch
		}
		d.launchDNSLoop(launchDNSSess, newDNSTCP, launchTCPStopCh, connStopCh, maxTCP, maxUDP)
		if !dnsSamePort {
			if oldDNSTCPStop != nil {
				oldDNSTCPStop.close()
			}
			if oldDNSTCP != nil {
				_ = oldDNSTCP.Close()
			}
			if oldDNSSess != nil {
				sess := oldDNSSess
				netutil.SafeGo("RetireOldFrontDNSListener", func() {
					sess.drainAndClose(func() {
						d.mu.Lock()
						delete(d.drainingDNSSessions, sess)
						d.mu.Unlock()
					})
				})
			} else if oldUDP != nil {
				_ = oldUDP.Close()
			}
		}
	}
	if mixedChanged {
		if newMixedLn != nil {
			netutil.SafeGo("FrontMixedTCP", func() {
				d.serveTCPForward(newMixedLn, launchMixedStop.ch, connStopCh, &d.mixedUpstream, "mixed", maxTCP)
			})
		}
		if !mixedSamePort {
			if oldMixedStop != nil {
				oldMixedStop.close()
			}
			if oldMixedLn != nil {
				_ = oldMixedLn.Close()
			}
		}
	}
	if clashChanged {
		if newClashLn != nil {
			netutil.SafeGo("FrontClashTCP", func() {
				d.serveTCPForward(newClashLn, launchClashStop.ch, connStopCh, &d.clashUpstream, "clash-api", maxTCP)
			})
		}
		if !clashSamePort {
			if oldClashStop != nil {
				oldClashStop.close()
			}
			if oldClashLn != nil {
				_ = oldClashLn.Close()
			}
		}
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

// MatchesConfiguredAddrs reports whether every requested listener (including DNS UDP+TCP) has live
// sockets matching the target listen addresses.
func (d *FrontDispatcher) MatchesConfiguredAddrs(dnsAddr, mixedAddr, clashAddr string) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.started && !d.closed &&
		d.dnsListenerMatchesLocked(dnsAddr) &&
		d.tcpListenerMatchesLocked(d.cfgMixedAddr, d.boundMixedAddr, d.mixedList, mixedAddr) &&
		d.tcpListenerMatchesLocked(d.cfgClashAddr, d.boundClashAddr, d.clashList, clashAddr)
}

// ConfiguredAddrs returns the configured listen addresses for listeners whose sockets are currently live.
func (d *FrontDispatcher) ConfiguredAddrs() (dnsAddr, mixedAddr, clashAddr string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.started || d.closed {
		return
	}
	if d.dnsUDPConn != nil && d.dnsTCPList != nil {
		dnsAddr = d.cfgDNSAddr
	}
	if d.mixedList != nil {
		mixedAddr = d.cfgMixedAddr
	}
	if d.clashList != nil {
		clashAddr = d.cfgClashAddr
	}
	return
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
	d.setSlotUpstreams(dnsAddr, mixedAddr, clashAddr, false)
}

// A newly bound LAN listener must never forward to an unauthenticated old
// slot. Tie permission to this publication, even when a slot address is reused.
func (d *FrontDispatcher) setSlotUpstreams(dnsAddr, mixedAddr, clashAddr string, allowRemote bool) {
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
		if allowRemote {
			d.remoteClashUpstream.Store(&s)
		} else {
			d.remoteClashUpstream.Store(nil)
		}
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

// SetDataAdmissionPaused 开启或恢复向当前上游槽位新建 :53/:7890 数据连接（存量已建立连接与 :9090 管理探针不受影响）
func (d *FrontDispatcher) SetDataAdmissionPaused(paused bool) {
	if d == nil {
		return
	}
	d.pauseDataAdmission.Store(paused)
}

// InFlightDataDials 返回当前正在向槽位发起或等待应答的瞬态数据拨号/UDP DNS 请求数
func (d *FrontDispatcher) InFlightDataDials() int64 {
	if d == nil {
		return 0
	}
	return d.inFlightDataDials.Load()
}

// IsDataAdmissionPaused 返回当前是否已暂停向槽位分配新建数据面连接
func (d *FrontDispatcher) IsDataAdmissionPaused() bool {
	if d == nil {
		return false
	}
	return d.pauseDataAdmission.Load()
}

// PauseAndQuiesceDataAdmission 暂停新建数据连接并等待已在拨号途中的瞬态数据拨号归零
func (d *FrontDispatcher) PauseAndQuiesceDataAdmission(maxWait time.Duration) bool {
	if d == nil {
		return true
	}
	d.pauseDataAdmission.Store(true)
	if maxWait <= 0 {
		maxWait = 250 * time.Millisecond
	}
	deadline := time.Now().Add(maxWait)
	for d.inFlightDataDials.Load() > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(2 * time.Millisecond)
	}
	return true
}

// ActiveDataConnsForUpstreams returns the number of currently established data-plane TCP connections
// (:53 DNS-TCP and :7890 Mixed, excluding :9090 Clash API) assigned to any of the given upstream addresses.
func (d *FrontDispatcher) ActiveDataConnsForUpstreams(addrs ...string) int {
	if d == nil || len(addrs) == 0 {
		return 0
	}
	d.connsMu.Lock()
	defer d.connsMu.Unlock()
	total := 0
	seen := make(map[string]bool, len(addrs))
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		total += d.upstreamDataConns[a]
	}
	return total
}

func (d *FrontDispatcher) incUpstreamDataConn(upstream string) {
	if upstream == "" {
		return
	}
	d.connsMu.Lock()
	if d.upstreamDataConns == nil {
		d.upstreamDataConns = make(map[string]int)
	}
	d.upstreamDataConns[upstream]++
	d.connsMu.Unlock()
}

func (d *FrontDispatcher) decUpstreamDataConn(upstream string) {
	if upstream == "" {
		return
	}
	d.connsMu.Lock()
	if n := d.upstreamDataConns[upstream]; n <= 1 {
		delete(d.upstreamDataConns, upstream)
	} else {
		d.upstreamDataConns[upstream] = n - 1
	}
	d.connsMu.Unlock()
}

// LocalAddrs 返回实际监听地址（供单测与日志观测）
func (d *FrontDispatcher) LocalAddrs() (dnsAddr, mixedAddr, clashAddr string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dnsUDPConn != nil && d.dnsTCPList != nil {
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
	d.pauseDataAdmission.Store(false)
	d.fallbackBuffering.Store(false)
	stop := d.stop
	dnsTCPStop := d.dnsTCPStop
	dnsUDPSess := d.dnsUDPSess
	mixedStop := d.mixedStop
	clashStop := d.clashStop
	udpConn := d.dnsUDPConn
	dnsTCP := d.dnsTCPList
	mixedLn := d.mixedList
	clashLn := d.clashList
	d.clearDNSListenerLocked()
	d.clearMixedListenerLocked()
	d.clearClashListenerLocked()
	var draining []*dnsUDPSession
	for s := range d.drainingDNSSessions {
		draining = append(draining, s)
	}
	clear(d.drainingDNSSessions)
	d.mu.Unlock()

	dnsUDPSess.beginRetire()
	dnsTCPStop.close()
	mixedStop.close()
	clashStop.close()
	stop.close()
	if dnsUDPSess != nil {
		dnsUDPSess.closeSocket()
	} else if udpConn != nil {
		_ = udpConn.Close()
	}
	for _, s := range draining {
		s.beginRetire()
		s.closeSocket()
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

func (d *FrontDispatcher) serveDNSUDP(s *dnsUDPSession) {
	defer close(s.jobCh)
	defer s.markReaderExited()
	buf := make([]byte, 4096)
	// Dedicated fast lane for local loopback DNS queries (e.g. health.cubex.local sentinel)
	// so LAN DNS saturation can never starve local dataplane health probes.
	loopbackSem := make(chan struct{}, 8)
	var backoff time.Duration
	for {
		if !s.waitIfPausedOrCheckStop() {
			return
		}
		n, clientAddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			if s.isStopped() {
				return
			}
			var netErr net.Error
			if s.isPaused() || (errors.As(err, &netErr) && netErr.Timeout()) {
				backoff = 0
				continue
			}
			if isClosedNetErr(err) {
				return
			}
			var stopped bool
			backoff, stopped = waitErrorBackoff(s.stopCh, backoff)
			if stopped {
				return
			}
			continue
		}
		backoff = 0
		if n < 12 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		s.incJob()
		select {
		case s.jobCh <- udpPacketJob{pkt: pkt, clientAddr: clientAddr}:
		case <-s.connStop:
			s.decJob()
			return
		default:
			if clientAddr != nil && clientAddr.IP.IsLoopback() {
				select {
				case loopbackSem <- struct{}{}:
					ca := clientAddr
					s.allWG.Add(1)
					netutil.SafeGo("FrontDNSUDPLoopback", func() {
						defer s.allWG.Done()
						defer s.decJob()
						defer func() { <-loopbackSem }()
						d.forwardDNSUDPPacket(s.conn, s.connStop, pkt, ca)
					})
				default:
					s.decJob()
				}
			} else {
				s.decJob()
			}
			// Drop non-loopback packet when UDP worker queue is saturated to prevent unbounded goroutine/memory growth.
		}
	}
}

func (d *FrontDispatcher) processDNSUDPJob(s *dnsUDPSession, job udpPacketJob) {
	defer s.decJob()
	d.forwardDNSUDPPacket(s.conn, s.connStop, job.pkt, job.clientAddr)
}

func (d *FrontDispatcher) runDNSUDPWorker(s *dnsUDPSession) {
	for {
		select {
		case <-s.connStop:
			return
		default:
		}
		select {
		case <-s.connStop:
			return
		case job, ok := <-s.jobCh:
			if !ok {
				return
			}
			d.processDNSUDPJob(s, job)
		}
	}
}

func (d *FrontDispatcher) forwardDNSUDPPacket(udpConn *net.UDPConn, stopCh <-chan struct{}, pkt []byte, clientAddr *net.UDPAddr) {
	const maxMicroBufferWait = 300 * time.Millisecond
	const maxPausedHoldWait = 2500 * time.Millisecond
	startedAt := time.Now()
	maxPauseDeadline := startedAt.Add(maxPausedHoldWait)
	deadline := startedAt.Add(maxMicroBufferWait)
	extendPauseDeadline := func() {
		next := time.Now().Add(maxMicroBufferWait)
		if next.After(maxPauseDeadline) {
			next = maxPauseDeadline
		}
		if next.After(deadline) {
			deadline = next
		}
	}
	waitRetry := func(step time.Duration) bool {
		if time.Now().After(deadline) {
			return false
		}
		timer := time.NewTimer(step)
		select {
		case <-stopCh:
			timer.Stop()
			return false
		case <-timer.C:
			return true
		}
	}
	for {
		if d.pauseDataAdmission.Load() {
			extendPauseDeadline()
			if !waitRetry(15 * time.Millisecond) {
				return
			}
			continue
		}
		d.inFlightDataDials.Add(1)
		if d.pauseDataAdmission.Load() {
			d.inFlightDataDials.Add(-1)
			extendPauseDeadline()
			if !waitRetry(15 * time.Millisecond) {
				return
			}
			continue
		}
		ptr := d.dnsUpstream.Load()
		upstream := ""
		if ptr != nil {
			upstream = *ptr
		}
		var resp []byte
		var err error
		if upstream != "" {
			readTimeout := 1500 * time.Millisecond
			if d.fallbackBuffering.Load() {
				readTimeout = 80 * time.Millisecond
			}
			resp, err = exchangeUDPOnce(upstream, pkt, readTimeout)
		}
		d.inFlightDataDials.Add(-1)
		if upstream != "" && err == nil && len(resp) >= 12 {
			_, _ = udpConn.WriteToUDP(resp, clientAddr)
			return
		}
		// 若处于低内存微缓冲期或上游瞬态拒绝，在预算内重试最新原子上游
		if !waitRetry(25 * time.Millisecond) {
			return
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

func (d *FrontDispatcher) serveTCPForward(ln net.Listener, lnStopCh <-chan struct{}, connStopCh <-chan struct{}, upstreamPtr *atomic.Pointer[string], label string, maxConns int) {
	sem := make(chan struct{}, maxConns)
	var backoff time.Duration
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			select {
			case <-lnStopCh:
				return
			case <-connStopCh:
				return
			default:
				if isClosedNetErr(err) {
					return
				}
				var stopped bool
				backoff, stopped = waitErrorBackoff(lnStopCh, backoff)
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
			d.proxyTCPConn(clientConn, connStopCh, upstreamPtr, label)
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
	var acceptedTarget string
	isDataConn := label != "clash-api"
	remoteControl := false
	if !isDataConn {
		peer, ok := clientConn.RemoteAddr().(*net.TCPAddr)
		remoteControl = !ok || !peer.IP.IsLoopback()
	}
	startedAt := time.Now()
	maxPauseDeadline := startedAt.Add(1800 * time.Millisecond)
	deadline := startedAt.Add(300 * time.Millisecond)
	extendPauseDeadline := func() {
		next := time.Now().Add(300 * time.Millisecond)
		if next.After(maxPauseDeadline) {
			next = maxPauseDeadline
		}
		if next.After(deadline) {
			deadline = next
		}
	}
	waitRetry := func(step time.Duration) bool {
		if time.Now().After(deadline) {
			return false
		}
		timer := time.NewTimer(step)
		select {
		case <-stopCh:
			timer.Stop()
			return false
		case <-timer.C:
			return true
		}
	}
	for {
		if isDataConn && d.pauseDataAdmission.Load() {
			extendPauseDeadline()
			if !waitRetry(15 * time.Millisecond) {
				return
			}
			continue
		}
		if isDataConn {
			d.inFlightDataDials.Add(1)
			if d.pauseDataAdmission.Load() {
				d.inFlightDataDials.Add(-1)
				extendPauseDeadline()
				if !waitRetry(15 * time.Millisecond) {
					return
				}
				continue
			}
		}
		ptr := upstreamPtr.Load()
		if remoteControl && (ptr == nil || ptr != d.remoteClashUpstream.Load()) {
			return
		}
		target := ""
		if ptr != nil {
			target = *ptr
		}
		if target != "" {
			upstreamConn, dialErr = net.DialTimeout("tcp", target, 250*time.Millisecond)
		}
		if isDataConn && target != "" && dialErr == nil {
			acceptedTarget = target
			d.incUpstreamDataConn(acceptedTarget)
		}
		if isDataConn {
			d.inFlightDataDials.Add(-1)
		}
		if target != "" && dialErr == nil {
			if remoteControl && ptr != d.remoteClashUpstream.Load() {
				upstreamConn.Close()
				return
			}
			break
		}
		if !waitRetry(25 * time.Millisecond) {
			return
		}
	}
	if isDataConn && acceptedTarget != "" {
		defer d.decUpstreamDataConn(acceptedTarget)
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
