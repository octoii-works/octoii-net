// Package relay implements the RFC 0002 blind WebSocket relay profile
// (`octoii-relay.draft1`) with mutual TLS Ed25519 client leaf pinning.
package relay

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	// Subprotocol is the RFC 0002 §4 experimental WebSocket subprotocol identifier.
	Subprotocol = "octoii-relay.draft1"

	// MaxFrameBytes is the maximum binary WebSocket message size including the 1-byte type header.
	MaxFrameBytes = 65536
	// PeerKeyBytes is the 32-byte raw Ed25519 peer verification key length.
	PeerKeyBytes = 32
	// MinSendFrameBytes is 1 (type) + 32 (destination key) + 1 (min payload byte).
	MinSendFrameBytes = 1 + PeerKeyBytes + 1
	// MaxPayloadBytes is the maximum opaque UDP payload length carried in 0x02/0x03 frames.
	MaxPayloadBytes = MaxFrameBytes - 1 - PeerKeyBytes // 65503

	// Wire frame types (RFC 0002 §4).
	FrameRegistered  byte = 0x01 // Relay -> Client: empty body
	FrameSend        byte = 0x02 // Client -> Relay: dest(32) || payload(1..65503)
	FrameDeliver     byte = 0x03 // Relay -> Client: sender(32) || payload(1..65503)
	FrameUnavailable byte = 0x04 // Relay -> Client: dest(32)
)

// Config defines local admission policy and finite operational bounds for a relay instance.
type Config struct {
	// AllowedPeers lists the 32-byte Ed25519 peer keys permitted to register in this domain.
	AllowedPeers [][32]byte
	// AllowRoute optionally restricts forwarding between admitted peers.
	// When nil, any two admitted peers in the domain may forward to each other.
	AllowRoute func(src, dst [32]byte) bool

	// Limits (zero values fall back to finite defaults).
	MaxPendingUpgrades         int
	MaxLivePeers               int
	MaxQueuedBytesPerPeer      int
	MaxQueuedBytesTotal        int
	MaxQueueAge                time.Duration
	MaxMessagesPerSecPerPeer   float64
	MaxMessageBurstPerPeer     float64
	MaxEgressBytesPerSec       float64
	MaxEgressBurstBytes        float64
	UnavailablePerSecPerPeer   float64
	UnavailableBurstPerPeer    float64
	MaxConsecutiveDropsPerPeer int

	// Deadlines (zero values fall back to finite defaults).
	RegistrationTimeout time.Duration
	PingInterval        time.Duration
	PongTimeout         time.Duration
	WriteTimeout        time.Duration

	// Now optionally overrides the wall/monotonic clock for deterministic tests.
	Now func() time.Time
}

func (c Config) withDefaults() Config {
	if c.MaxPendingUpgrades <= 0 {
		c.MaxPendingUpgrades = 64
	}
	if c.MaxLivePeers <= 0 {
		c.MaxLivePeers = 1024
	}
	if c.MaxQueuedBytesPerPeer <= 0 {
		c.MaxQueuedBytesPerPeer = 256 * 1024
	}
	if c.MaxQueuedBytesTotal <= 0 {
		c.MaxQueuedBytesTotal = 16 * 1024 * 1024
	}
	if c.MaxQueuedBytesPerPeer > c.MaxQueuedBytesTotal {
		c.MaxQueuedBytesPerPeer = c.MaxQueuedBytesTotal
	}
	if c.MaxQueueAge <= 0 {
		c.MaxQueueAge = 5 * time.Second
	}
	if c.MaxMessagesPerSecPerPeer <= 0 {
		c.MaxMessagesPerSecPerPeer = 2000
	}
	if c.MaxMessageBurstPerPeer <= 0 {
		c.MaxMessageBurstPerPeer = c.MaxMessagesPerSecPerPeer
	}
	if c.MaxEgressBytesPerSec <= 0 {
		c.MaxEgressBytesPerSec = 64 * 1024 * 1024
	}
	if c.MaxEgressBurstBytes <= 0 {
		c.MaxEgressBurstBytes = 2 * 1024 * 1024
	}
	if c.UnavailablePerSecPerPeer <= 0 {
		c.UnavailablePerSecPerPeer = 5
	}
	if c.UnavailableBurstPerPeer <= 0 {
		c.UnavailableBurstPerPeer = 5
	}
	if c.MaxConsecutiveDropsPerPeer <= 0 {
		c.MaxConsecutiveDropsPerPeer = 64
	}
	if c.RegistrationTimeout <= 0 {
		c.RegistrationTimeout = 5 * time.Second
	}
	if c.PingInterval <= 0 {
		c.PingInterval = 15 * time.Second
	}
	if c.PongTimeout <= 0 {
		c.PongTimeout = 5 * time.Second
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 5 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// New constructs an RFC 0002 blind relay http.Handler for the given allowlist of
// 32-byte Ed25519 client public keys. Callers may mount the returned handler on
// any URL path behind a TLS 1.3 server configured with tls.RequireAnyClientCert.
func New(allowed [][32]byte) (http.Handler, error) {
	return NewWithConfig(Config{AllowedPeers: allowed})
}

// Server is an embeddable, standalone RFC 0002 relay handler with explicit lifecycle control.
type Server struct {
	cfg     Config
	allowed map[[32]byte]struct{}

	upgradeSem chan struct{}

	mu         sync.RWMutex
	closed     bool
	nextLease  uint64
	peers      map[[32]byte]*peerSession
	sessionWG  sync.WaitGroup
	rootCtx    context.Context
	rootCancel context.CancelFunc

	totalQueuedBytes atomic.Int64
	egressLimiter    *tokenBucket
}

// NewWithConfig creates a configured RFC 0002 relay Server.
func NewWithConfig(cfg Config) (*Server, error) {
	cfg = cfg.withDefaults()
	allowed := make(map[[32]byte]struct{}, len(cfg.AllowedPeers))
	for _, k := range cfg.AllowedPeers {
		allowed[k] = struct{}{}
	}
	rootCtx, rootCancel := context.WithCancel(context.Background())
	return &Server{
		cfg:           cfg,
		allowed:       allowed,
		upgradeSem:    make(chan struct{}, cfg.MaxPendingUpgrades),
		peers:         make(map[[32]byte]*peerSession),
		rootCtx:       rootCtx,
		rootCancel:    rootCancel,
		egressLimiter: newTokenBucket(cfg.MaxEgressBytesPerSec, cfg.MaxEgressBurstBytes, cfg.Now()),
	}, nil
}

// Close immediately closes all active peer sessions and prevents new registrations.
func (s *Server) Close() error {
	return s.Shutdown(context.Background())
}

// Shutdown stops new registrations, closes active peer leases, and waits for all
// session goroutines to exit or ctx to expire.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		// All WebSocket I/O uses the session context. Do not wait for a
		// peer's close handshake under the lease lock or ahead of ctx.Done.
		s.rootCancel()
	}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		s.sessionWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// LivePeers returns the current number of active registered leases.
func (s *Server) LivePeers() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.peers)
}

// QueuedBytes returns the current aggregate bytes queued across all live peers.
func (s *Server) QueuedBytes() int64 {
	return s.totalQueuedBytes.Load()
}

// ServeHTTP authenticates the mTLS Ed25519 client leaf, validates the subprotocol
// and local allowlist, enforces duplicate-lease and capacity caps, upgrades to
// WebSocket, and serves the RFC 0002 framing loop.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Enforce pending upgrade concurrency cap; released immediately after upgrade completes.
	select {
	case s.upgradeSem <- struct{}{}:
	default:
		http.Error(w, "too many pending upgrades", http.StatusServiceUnavailable)
		return
	}
	upgradeHeld := true
	releaseUpgrade := func() {
		if upgradeHeld {
			upgradeHeld = false
			<-s.upgradeSem
		}
	}
	defer releaseUpgrade()

	// Reject unauthorized clients before WebSocket upgrade or registration.
	peerKey, err := ValidateClientCert(r.TLS, s.cfg.Now())
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if _, ok := s.allowed[peerKey]; !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Require explicit RFC 0002 subprotocol offer before upgrading.
	if !offersSubprotocol(r.Header, Subprotocol) {
		http.Error(w, "missing required subprotocol", http.StatusBadRequest)
		return
	}

	// Atomically check shutdown, live peer cap, duplicate registration, and sessionWG.Add(1)
	// under `s.mu` so Shutdown() can never race with Wait().
	sessCtx, sessCancel := context.WithCancel(s.rootCtx)
	sess := newPeerSession(s, peerKey, sessCtx, sessCancel)

	leaseID, regErr := s.reserveLease(peerKey, sess)
	if regErr != nil {
		sessCancel()
		switch {
		case errors.Is(regErr, errServerClosed):
			http.Error(w, "relay unavailable", http.StatusServiceUnavailable)
		case errors.Is(regErr, errDuplicateLease):
			http.Error(w, "peer already registered", http.StatusConflict)
		case errors.Is(regErr, errLivePeerCap):
			http.Error(w, "relay capacity reached", http.StatusServiceUnavailable)
		default:
			http.Error(w, "forbidden", http.StatusForbidden)
		}
		return
	}

	defer func() {
		sess.closeLocal()
		s.releaseLease(peerKey, leaseID)
		s.sessionWG.Done()
	}()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{Subprotocol},
		CompressionMode: websocket.CompressionDisabled,
	})
	releaseUpgrade()
	if err != nil {
		return
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != Subprotocol {
		_ = conn.Close(websocket.StatusProtocolError, "subprotocol required")
		return
	}
	conn.SetReadLimit(MaxFrameBytes)
	sess.setConn(conn)

	// Send 0x01 registration confirmation within finite deadline before marking peer routable.
	regCtx, regCancel := context.WithTimeout(sessCtx, s.cfg.RegistrationTimeout)
	err = conn.Write(regCtx, websocket.MessageBinary, []byte{FrameRegistered})
	regCancel()
	if err != nil {
		_ = conn.Close(websocket.StatusGoingAway, "registration write failed")
		return
	}
	// Only accept forwarded payloads after 0x01 has been delivered to the peer.
	sess.ready.Store(true)

	// Run writer, keepalive pinger, and reader loops concurrently; any failure tears down the lease.
	var loopWG sync.WaitGroup
	loopWG.Add(2)
	go func() {
		defer loopWG.Done()
		sess.writeLoop()
	}()
	go func() {
		defer loopWG.Done()
		sess.pingLoop()
	}()

	sess.readLoop()
	sess.closeLocal()
	loopWG.Wait()
}

var (
	errServerClosed   = errors.New("relay: server closed")
	errDuplicateLease = errors.New("relay: peer already has an active lease")
	errLivePeerCap    = errors.New("relay: live peer capacity reached")
)

func (s *Server) reserveLease(key [32]byte, sess *peerSession) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, errServerClosed
	}
	if _, exists := s.peers[key]; exists {
		return 0, errDuplicateLease
	}
	if len(s.peers) >= s.cfg.MaxLivePeers {
		return 0, errLivePeerCap
	}
	s.nextLease++
	sess.leaseID = s.nextLease
	s.peers[key] = sess
	s.sessionWG.Add(1)
	return sess.leaseID, nil
}

// releaseLease fences stale teardown callbacks: a closing session can only remove
// its own leaseID, never a replacement registration for the same key.
func (s *Server) releaseLease(key [32]byte, leaseID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.peers[key]; ok && cur.leaseID == leaseID {
		delete(s.peers, key)
	}
}

func (s *Server) routePayload(src *peerSession, dstKey [32]byte, payload []byte) {
	if s.cfg.AllowRoute != nil && !s.cfg.AllowRoute(src.key, dstKey) {
		s.sendUnavailable(src, dstKey)
		return
	}

	s.mu.RLock()
	dst := s.peers[dstKey]
	s.mu.RUnlock()

	if dst == nil || !dst.ready.Load() {
		s.sendUnavailable(src, dstKey)
		return
	}

	// Construct 0x03 || authenticated_sender_key(32) || unmodified payload.
	frame := make([]byte, 1+PeerKeyBytes+len(payload))
	frame[0] = FrameDeliver
	copy(frame[1:1+PeerKeyBytes], src.key[:])
	copy(frame[1+PeerKeyBytes:], payload)

	dst.enqueue(frame, s.cfg.Now())
}

func (s *Server) sendUnavailable(src *peerSession, dstKey [32]byte) {
	if !src.unavailLimiter.AllowN(s.cfg.Now(), 1) {
		return
	}
	frame := make([]byte, 1+PeerKeyBytes)
	frame[0] = FrameUnavailable
	copy(frame[1:], dstKey[:])
	src.enqueue(frame, s.cfg.Now())
}

func (s *Server) tryReserveTotalBytes(n int) bool {
	delta := int64(n)
	limit := int64(s.cfg.MaxQueuedBytesTotal)
	for {
		cur := s.totalQueuedBytes.Load()
		if cur+delta > limit {
			return false
		}
		if s.totalQueuedBytes.CompareAndSwap(cur, cur+delta) {
			return true
		}
	}
}

func (s *Server) releaseTotalBytes(n int) {
	s.totalQueuedBytes.Add(-int64(n))
}

type queuedFrame struct {
	data       []byte
	enqueuedAt time.Time
}

type peerSession struct {
	server  *Server
	key     [32]byte
	leaseID uint64
	ready   atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc

	connMu sync.Mutex
	conn   *websocket.Conn

	inMsgLimiter   *tokenBucket
	unavailLimiter *tokenBucket

	qMu              sync.Mutex
	closed           bool
	queue            []queuedFrame
	queuedBytes      int
	consecutiveDrops int
	notify           chan struct{}
}

func newPeerSession(srv *Server, key [32]byte, ctx context.Context, cancel context.CancelFunc) *peerSession {
	now := srv.cfg.Now()
	return &peerSession{
		server:         srv,
		key:            key,
		ctx:            ctx,
		cancel:         cancel,
		inMsgLimiter:   newTokenBucket(srv.cfg.MaxMessagesPerSecPerPeer, srv.cfg.MaxMessageBurstPerPeer, now),
		unavailLimiter: newTokenBucket(srv.cfg.UnavailablePerSecPerPeer, srv.cfg.UnavailableBurstPerPeer, now),
		notify:         make(chan struct{}, 1),
	}
}

func (p *peerSession) setConn(c *websocket.Conn) {
	p.connMu.Lock()
	p.conn = c
	p.connMu.Unlock()
}

func (p *peerSession) getConn() *websocket.Conn {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	return p.conn
}

func (p *peerSession) terminate(code websocket.StatusCode, reason string) {
	p.closeLocal()
	if c := p.getConn(); c != nil {
		_ = c.Close(code, reason)
	}
}

func (p *peerSession) closeLocal() {
	p.ready.Store(false)
	p.qMu.Lock()
	wasClosed := p.closed
	p.closed = true
	droppedBytes := p.queuedBytes
	p.queuedBytes = 0
	p.queue = nil
	p.qMu.Unlock()

	if droppedBytes > 0 {
		p.server.releaseTotalBytes(droppedBytes)
	}
	if !wasClosed {
		p.cancel()
		select {
		case p.notify <- struct{}{}:
		default:
		}
	}
}

func (p *peerSession) enqueue(frame []byte, now time.Time) {
	n := len(frame)
	p.qMu.Lock()
	if p.closed {
		p.qMu.Unlock()
		return
	}
	if p.queuedBytes+n > p.server.cfg.MaxQueuedBytesPerPeer || !p.server.tryReserveTotalBytes(n) {
		p.consecutiveDrops++
		shouldClose := p.consecutiveDrops >= p.server.cfg.MaxConsecutiveDropsPerPeer
		p.qMu.Unlock()
		if shouldClose {
			p.terminate(websocket.StatusPolicyViolation, "slow peer")
		}
		return
	}
	p.consecutiveDrops = 0
	p.queue = append(p.queue, queuedFrame{data: frame, enqueuedAt: now})
	p.queuedBytes += n
	p.qMu.Unlock()

	select {
	case p.notify <- struct{}{}:
	default:
	}
}

func (p *peerSession) dequeue() (queuedFrame, bool) {
	p.qMu.Lock()
	defer p.qMu.Unlock()
	if p.closed || len(p.queue) == 0 {
		return queuedFrame{}, false
	}
	item := p.queue[0]
	p.queue[0] = queuedFrame{} // release backing array reference
	p.queue = p.queue[1:]
	if len(p.queue) == 0 {
		p.queue = p.queue[:0]
	}
	p.queuedBytes -= len(item.data)
	p.server.releaseTotalBytes(len(item.data))
	return item, true
}

func (p *peerSession) writeLoop() {
	conn := p.getConn()
	if conn == nil {
		return
	}
	for {
		item, ok := p.dequeue()
		if !ok {
			select {
			case <-p.ctx.Done():
				return
			case <-p.notify:
				continue
			}
		}

		now := p.server.cfg.Now()
		if now.Sub(item.enqueuedAt) > p.server.cfg.MaxQueueAge {
			// Drop stale frame rather than delivering expired datagrams.
			continue
		}
		if !p.server.egressLimiter.AllowN(now, float64(len(item.data))) {
			// Aggregate egress cap exceeded: drop whole payload cleanly.
			continue
		}

		wctx, wcancel := context.WithTimeout(p.ctx, p.server.cfg.WriteTimeout)
		err := conn.Write(wctx, websocket.MessageBinary, item.data)
		wcancel()
		if err != nil {
			p.terminate(websocket.StatusGoingAway, "write timeout")
			return
		}
	}
}

func (p *peerSession) pingLoop() {
	conn := p.getConn()
	if conn == nil {
		return
	}
	ticker := time.NewTicker(p.server.cfg.PingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			pctx, pcancel := context.WithTimeout(p.ctx, p.server.cfg.PongTimeout)
			err := conn.Ping(pctx)
			pcancel()
			if err != nil {
				p.terminate(websocket.StatusGoingAway, "keepalive timeout")
				return
			}
		}
	}
}

func (p *peerSession) readLoop() {
	conn := p.getConn()
	if conn == nil {
		return
	}
	for {
		typ, data, err := conn.Read(p.ctx)
		if err != nil {
			return
		}
		// RFC 0002 §4: Reject text, empty messages, invalid direction, unknown types, and bad lengths.
		if typ != websocket.MessageBinary {
			_ = conn.Close(websocket.StatusUnsupportedData, "binary frames only")
			return
		}
		if len(data) < MinSendFrameBytes || len(data) > MaxFrameBytes || data[0] != FrameSend {
			_ = conn.Close(websocket.StatusProtocolError, "invalid relay frame")
			return
		}
		if !p.inMsgLimiter.AllowN(p.server.cfg.Now(), 1) {
			// Per-peer message rate cap exceeded: drop whole payload cleanly.
			continue
		}

		var dstKey [32]byte
		copy(dstKey[:], data[1:1+PeerKeyBytes])
		payload := data[1+PeerKeyBytes:]
		p.server.routePayload(p, dstKey, payload)
	}
}

func offersSubprotocol(h http.Header, wanted string) bool {
	for _, hdr := range h.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(hdr, ",") {
			if strings.TrimSpace(part) == wanted {
				return true
			}
		}
	}
	return false
}

// tokenBucket is a lightweight mutex-guarded token bucket for rate limiting.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate, burst float64, now time.Time) *tokenBucket {
	return &tokenBucket{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   now,
	}
}

func (tb *tokenBucket) AllowN(now time.Time, n float64) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if now.After(tb.last) {
		elapsed := now.Sub(tb.last).Seconds()
		tb.tokens += elapsed * tb.rate
		if tb.tokens > tb.burst {
			tb.tokens = tb.burst
		}
		tb.last = now
	}
	if tb.tokens < n {
		return false
	}
	tb.tokens -= n
	return true
}
