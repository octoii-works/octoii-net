// Package relay implements the RFC 0002 blind WebSocket relay profiles
// (`octoii-relay.draft1` and `octoii-relay.draft2`) with mutual TLS Ed25519
// client leaf pinning.
package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	// Subprotocol is the RFC 0002 §4 experimental WebSocket subprotocol identifier (single-lease per PeerId).
	Subprotocol = "octoii-relay.draft1"
	// SubprotocolV2 is the multi-process shared-identity extension supporting one stable
	// listener lease (route_id=0) plus multiple Relay-assigned ephemeral dialer routes (route_id>=1)
	// per authenticated PeerId under shared per-PeerId aggregate quotas.
	SubprotocolV2 = "octoii-relay.draft2"

	// RoleHeader selects the registration role on `octoii-relay.draft2` upgrades ("listener" or "dialer").
	RoleHeader   = "X-Octoii-Relay-Role"
	RoleListener = "listener"
	RoleDialer   = "dialer"

	// MaxFrameBytes is the maximum binary WebSocket message size including the 1-byte type header.
	MaxFrameBytes = 65536
	// PeerKeyBytes is the 32-byte raw Ed25519 peer verification key length.
	PeerKeyBytes = 32
	// RouteIDBytes is the 8-byte big-endian Relay-assigned ephemeral route identifier length in draft2.
	RouteIDBytes = 8
	// MinSendFrameBytes is 1 (type) + 32 (destination key) + 1 (min payload byte) in draft1.
	MinSendFrameBytes = 1 + PeerKeyBytes + 1
	// MaxPayloadBytes is the maximum opaque UDP payload length carried in draft1 0x02/0x03 frames.
	MaxPayloadBytes = MaxFrameBytes - 1 - PeerKeyBytes // 65503
	// MinSendFrameBytesV2 is 1 (type) + 32 (destination key) + 8 (route_id) + 1 (min payload byte) in draft2.
	MinSendFrameBytesV2 = 1 + PeerKeyBytes + RouteIDBytes + 1
	// MaxPayloadBytesV2 is the maximum opaque UDP payload length carried in draft2 0x02/0x03 frames.
	MaxPayloadBytesV2 = MaxFrameBytes - 1 - PeerKeyBytes - RouteIDBytes // 65495

	// Wire frame types (RFC 0002 §4 and draft2).
	FrameRegistered  byte = 0x01 // Relay -> Client: empty (draft1) or assigned_route_id(8 BE) (draft2)
	FrameSend        byte = 0x02 // Client -> Relay: dest(32) [|| dst_route_id(8 BE)] || payload
	FrameDeliver     byte = 0x03 // Relay -> Client: sender(32) [|| src_route_id(8 BE)] || payload
	FrameUnavailable byte = 0x04 // Relay -> Client: dest(32) [|| dst_route_id(8 BE)]
)

type wireProtocol uint8

const (
	protoDraft1 wireProtocol = iota + 1
	protoDraft2
)

type sessionRole uint8

const (
	roleListener sessionRole = iota + 1
	roleDialer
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
	MaxSessionsPerPeer         int
	MaxReturnRoutesPerDialer   int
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
	if c.MaxSessionsPerPeer <= 0 {
		c.MaxSessionsPerPeer = 16
	}
	if c.MaxReturnRoutesPerDialer <= 0 {
		c.MaxReturnRoutesPerDialer = 32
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

// peerQuota enforces per-PeerId aggregate quotas shared across a peer's stable
// listener lease and all concurrent ephemeral dialer sessions so multi-process
// route IDs can never bypass per-PeerId limits.
type peerQuota struct {
	sessions       int
	queuedBytes    atomic.Int64
	inMsgLimiter   *tokenBucket
	unavailLimiter *tokenBucket
}

func (q *peerQuota) tryReserveQueuedBytes(n int, limit int) bool {
	delta := int64(n)
	lim := int64(limit)
	for {
		cur := q.queuedBytes.Load()
		if cur+delta > lim {
			return false
		}
		if q.queuedBytes.CompareAndSwap(cur, cur+delta) {
			return true
		}
	}
}

func (q *peerQuota) releaseQueuedBytes(n int) {
	q.queuedBytes.Add(-int64(n))
}

// Server is an embeddable, standalone RFC 0002 relay handler with explicit lifecycle control.
type Server struct {
	cfg     Config
	allowed map[[32]byte]struct{}

	upgradeSem chan struct{}

	mu          sync.RWMutex
	closed      bool
	nextLease   uint64
	nextRouteID uint64
	listeners   map[[32]byte]*peerSession
	ephemeral   map[uint64]*peerSession
	quotas      map[[32]byte]*peerQuota
	sessionWG   sync.WaitGroup
	rootCtx     context.Context
	rootCancel  context.CancelFunc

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
		listeners:     make(map[[32]byte]*peerSession),
		ephemeral:     make(map[uint64]*peerSession),
		quotas:        make(map[[32]byte]*peerQuota),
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

// LivePeers returns the current number of distinct authenticated PeerIds with
// at least one active session (listener and/or ephemeral dialer).
func (s *Server) LivePeers() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.quotas)
}

// LiveSessions returns the total number of active WebSocket sessions across
// stable listeners and ephemeral dialer routes.
func (s *Server) LiveSessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.listeners) + len(s.ephemeral)
}

// QueuedBytes returns the current aggregate bytes queued across all live sessions.
func (s *Server) QueuedBytes() int64 {
	return s.totalQueuedBytes.Load()
}

// ServeHTTP authenticates the mTLS Ed25519 client leaf, negotiates `octoii-relay.draft1`
// or `octoii-relay.draft2` explicitly, validates local allowlist and role/quota caps,
// upgrades to WebSocket, and serves the framing loop.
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

	// Explicit subprotocol negotiation (no silent downgrade).
	var (
		proto    wireProtocol
		protoStr string
		role     sessionRole
	)
	hasV2 := offersSubprotocol(r.Header, SubprotocolV2)
	hasV1 := offersSubprotocol(r.Header, Subprotocol)
	switch {
	case hasV2 && hasV1:
		// Require an unambiguous protocol offer so draft1 and draft2 framing cannot mix silently.
		http.Error(w, "ambiguous subprotocol offer", http.StatusBadRequest)
		return
	case hasV2:
		roleVals := r.Header.Values(RoleHeader)
		if len(roleVals) != 1 {
			http.Error(w, "missing or duplicate relay role", http.StatusBadRequest)
			return
		}
		switch strings.TrimSpace(roleVals[0]) {
		case RoleListener:
			role = roleListener
		case RoleDialer:
			role = roleDialer
		default:
			http.Error(w, "invalid relay role", http.StatusBadRequest)
			return
		}
		proto = protoDraft2
		protoStr = SubprotocolV2
	case hasV1:
		proto = protoDraft1
		protoStr = Subprotocol
		role = roleListener
	default:
		http.Error(w, "missing required subprotocol", http.StatusBadRequest)
		return
	}

	// Atomically check shutdown, live session/peer caps, duplicate listener lease,
	// per-PeerId quota acquisition, and sessionWG.Add(1) under `s.mu`.
	sessCtx, sessCancel := context.WithCancel(s.rootCtx)
	sess := newPeerSession(s, peerKey, proto, role, sessCtx, sessCancel)

	regErr := s.reserveLease(sess)
	if regErr != nil {
		sessCancel()
		switch {
		case errors.Is(regErr, errServerClosed):
			http.Error(w, "relay unavailable", http.StatusServiceUnavailable)
		case errors.Is(regErr, errDuplicateLease):
			http.Error(w, "peer already registered", http.StatusConflict)
		case errors.Is(regErr, errLivePeerCap), errors.Is(regErr, errPeerSessionCap):
			http.Error(w, "relay capacity reached", http.StatusServiceUnavailable)
		default:
			http.Error(w, "forbidden", http.StatusForbidden)
		}
		return
	}

	defer func() {
		sess.closeLocal()
		s.releaseLease(sess)
		s.sessionWG.Done()
	}()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{protoStr},
		CompressionMode: websocket.CompressionDisabled,
	})
	releaseUpgrade()
	if err != nil {
		return
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != protoStr {
		_ = conn.Close(websocket.StatusProtocolError, "subprotocol required")
		return
	}
	conn.SetReadLimit(MaxFrameBytes)
	sess.setConn(conn)

	// Send 0x01 registration confirmation within finite deadline before marking session routable.
	var regFrame []byte
	if proto == protoDraft1 {
		regFrame = []byte{FrameRegistered}
	} else {
		regFrame = make([]byte, 1+RouteIDBytes)
		regFrame[0] = FrameRegistered
		binary.BigEndian.PutUint64(regFrame[1:], sess.routeID)
	}
	regCtx, regCancel := context.WithTimeout(sessCtx, s.cfg.RegistrationTimeout)
	err = conn.Write(regCtx, websocket.MessageBinary, regFrame)
	regCancel()
	if err != nil {
		_ = conn.Close(websocket.StatusGoingAway, "registration write failed")
		return
	}
	// Only accept forwarded payloads after 0x01 has been delivered to the peer.
	sess.ready.Store(true)

	// Run writer, keepalive pinger, and reader loops concurrently; any failure tears down the session.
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
	errDuplicateLease = errors.New("relay: peer already has an active listener lease")
	errLivePeerCap    = errors.New("relay: live session capacity reached")
	errPeerSessionCap = errors.New("relay: per-peer session capacity reached")
)

func (s *Server) reserveLease(sess *peerSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errServerClosed
	}
	if sess.role == roleListener {
		if _, exists := s.listeners[sess.key]; exists {
			return errDuplicateLease
		}
	}
	if len(s.listeners)+len(s.ephemeral) >= s.cfg.MaxLivePeers {
		return errLivePeerCap
	}

	q := s.quotas[sess.key]
	if q != nil && q.sessions >= s.cfg.MaxSessionsPerPeer {
		return errPeerSessionCap
	}
	if q == nil {
		now := s.cfg.Now()
		q = &peerQuota{
			inMsgLimiter:   newTokenBucket(s.cfg.MaxMessagesPerSecPerPeer, s.cfg.MaxMessageBurstPerPeer, now),
			unavailLimiter: newTokenBucket(s.cfg.UnavailablePerSecPerPeer, s.cfg.UnavailableBurstPerPeer, now),
		}
		s.quotas[sess.key] = q
	}
	q.sessions++
	sess.quota = q

	s.nextLease++
	sess.leaseID = s.nextLease
	if sess.role == roleListener {
		sess.routeID = 0
		s.listeners[sess.key] = sess
	} else {
		s.nextRouteID++
		sess.routeID = s.nextRouteID
		s.ephemeral[sess.routeID] = sess
	}
	s.sessionWG.Add(1)
	return nil
}

// releaseLease fences stale teardown callbacks: a closing session can only remove
// its own leaseID, never a replacement registration for the same key or route.
// When an active listener lease exits, any ephemeral dialer return-route permissions
// bound to that exact (listenerKey, listenerLeaseID) are released immediately.
func (s *Server) releaseLease(sess *peerSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := false
	if sess.role == roleListener {
		if cur, ok := s.listeners[sess.key]; ok && cur.leaseID == sess.leaseID {
			delete(s.listeners, sess.key)
			removed = true
		}
	} else {
		if cur, ok := s.ephemeral[sess.routeID]; ok && cur.leaseID == sess.leaseID {
			delete(s.ephemeral, sess.routeID)
			removed = true
		}
	}
	if removed {
		if sess.role == roleListener {
			for _, dialer := range s.ephemeral {
				dialer.revokeReturnLease(sess.key, sess.leaseID)
			}
		}
		if q, ok := s.quotas[sess.key]; ok && q == sess.quota {
			q.sessions--
			if q.sessions <= 0 {
				delete(s.quotas, sess.key)
			}
		}
	}
}

func (s *Server) routePayload(src *peerSession, dstKey [32]byte, dstRouteID uint64, payload []byte) {
	if !src.ready.Load() {
		return
	}
	if s.cfg.AllowRoute != nil && !s.cfg.AllowRoute(src.key, dstKey) {
		// Re-check src is still active before queuing 0x04 so stale callbacks are ignored.
		s.mu.RLock()
		active := src.ready.Load() && ((src.role == roleListener && s.listeners[src.key] == src) ||
			(src.role == roleDialer && s.ephemeral[src.routeID] == src))
		s.mu.RUnlock()
		if active {
			s.sendUnavailable(src, dstKey, dstRouteID)
		}
		return
	}

	// Acquire s.mu.RLock across src lease verification, dst lookup, destination frame
	// size validation, and return-route authorization/check so stale src callbacks
	// cannot race with teardown or write stale authorizations (lock order: s.mu -> returnAuthMu).
	s.mu.RLock()
	if !src.ready.Load() {
		s.mu.RUnlock()
		return
	}
	if src.role == roleListener {
		if cur := s.listeners[src.key]; cur != src || cur.leaseID != src.leaseID {
			s.mu.RUnlock()
			return
		}
	} else {
		if cur := s.ephemeral[src.routeID]; cur != src || cur.leaseID != src.leaseID {
			s.mu.RUnlock()
			return
		}
	}

	var dst *peerSession
	if dstRouteID == 0 {
		dst = s.listeners[dstKey]
	} else {
		if cand := s.ephemeral[dstRouteID]; cand != nil && cand.key == dstKey {
			dst = cand
		}
	}
	if dst == nil || !dst.ready.Load() {
		s.mu.RUnlock()
		s.sendUnavailable(src, dstKey, dstRouteID)
		return
	}
	// Fail closed if an ephemeral dialer targets a draft1 listener that cannot carry src.routeID back.
	if dst.proto == protoDraft1 && src.routeID != 0 {
		s.mu.RUnlock()
		s.sendUnavailable(src, dstKey, dstRouteID)
		return
	}

	// Enforce destination protocol frame ceiling BEFORE authorization or framing so
	// cross-version sends (e.g., draft1 65503B -> draft2 max 65495B) fail cleanly with
	// 0x04 without truncating payloads or disconnecting either peer.
	var dstFrameLen int
	if dst.proto == protoDraft1 {
		dstFrameLen = 1 + PeerKeyBytes + len(payload)
	} else {
		dstFrameLen = 1 + PeerKeyBytes + RouteIDBytes + len(payload)
	}
	if dstFrameLen > MaxFrameBytes {
		s.mu.RUnlock()
		s.sendUnavailable(src, dstKey, dstRouteID)
		return
	}

	// Ruling 1: `route_id` is location only, never authorization.
	// - Non-zero dstRouteID may ONLY be addressed by an active stable listener whose
	//   exact (listenerKey, listenerLeaseID) was previously contacted by `dst`.
	// - When an ephemeral dialer contacts a draft2 listener (dstRouteID == 0), record
	//   a bounded return-route authorization bound to that exact listener lease,
	//   atomically replacing any stale lease for `dst.key` and pruning dead listeners.
	if dstRouteID != 0 {
		if src.role != roleListener || !dst.isReturnAuthorized(src.key, src.leaseID) {
			s.mu.RUnlock()
			s.sendUnavailable(src, dstKey, dstRouteID)
			return
		}
	} else if src.role == roleDialer && dst.role == roleListener {
		if !src.authorizeReturnLocked(dst.key, dst.leaseID, s.cfg.MaxReturnRoutesPerDialer, s.listeners) {
			s.mu.RUnlock()
			s.sendUnavailable(src, dstKey, dstRouteID)
			return
		}
	}
	s.mu.RUnlock()

	var frame []byte
	if dst.proto == protoDraft1 {
		// Construct draft1: 0x03 || authenticated_sender_key(32) || unmodified payload.
		frame = make([]byte, dstFrameLen)
		frame[0] = FrameDeliver
		copy(frame[1:1+PeerKeyBytes], src.key[:])
		copy(frame[1+PeerKeyBytes:], payload)
	} else {
		// Construct draft2: 0x03 || authenticated_sender_key(32) || assigned_src_route_id(8 BE) || unmodified payload.
		frame = make([]byte, dstFrameLen)
		frame[0] = FrameDeliver
		copy(frame[1:1+PeerKeyBytes], src.key[:])
		binary.BigEndian.PutUint64(frame[1+PeerKeyBytes:1+PeerKeyBytes+RouteIDBytes], src.routeID)
		copy(frame[1+PeerKeyBytes+RouteIDBytes:], payload)
	}

	dst.enqueue(frame, s.cfg.Now())
}

func (s *Server) sendUnavailable(src *peerSession, dstKey [32]byte, dstRouteID uint64) {
	if !src.quota.unavailLimiter.AllowN(s.cfg.Now(), 1) {
		return
	}
	var frame []byte
	if src.proto == protoDraft1 {
		frame = make([]byte, 1+PeerKeyBytes)
		frame[0] = FrameUnavailable
		copy(frame[1:], dstKey[:])
	} else {
		frame = make([]byte, 1+PeerKeyBytes+RouteIDBytes)
		frame[0] = FrameUnavailable
		copy(frame[1:1+PeerKeyBytes], dstKey[:])
		binary.BigEndian.PutUint64(frame[1+PeerKeyBytes:], dstRouteID)
	}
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
	proto   wireProtocol
	role    sessionRole
	leaseID uint64
	routeID uint64
	quota   *peerQuota
	ready   atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc

	connMu sync.Mutex
	conn   *websocket.Conn

	returnAuthMu sync.Mutex
	// Keyed by listener PeerId -> exact authorized listener leaseID.
	// Lock order: Server.mu -> returnAuthMu (never reversed).
	returnAuth map[[32]byte]uint64

	qMu              sync.Mutex
	closed           bool
	queue            []queuedFrame
	queuedBytes      int
	consecutiveDrops int
	notify           chan struct{}
}

func newPeerSession(srv *Server, key [32]byte, proto wireProtocol, role sessionRole, ctx context.Context, cancel context.CancelFunc) *peerSession {
	return &peerSession{
		server: srv,
		key:    key,
		proto:  proto,
		role:   role,
		ctx:    ctx,
		cancel: cancel,
		notify: make(chan struct{}, 1),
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

// authorizeReturnLocked records or replaces return-route permission for
// (listenerKey, listenerLeaseID). Caller MUST hold s.mu.RLock().
func (p *peerSession) authorizeReturnLocked(listenerKey [32]byte, listenerLeaseID uint64, limit int, listeners map[[32]byte]*peerSession) bool {
	if !p.ready.Load() {
		return false
	}
	p.returnAuthMu.Lock()
	defer p.returnAuthMu.Unlock()
	if !p.ready.Load() {
		return false
	}
	if p.returnAuth == nil {
		p.returnAuth = make(map[[32]byte]uint64)
	}
	// Same listenerKey: either already authorized for this lease, or replacing a stale
	// lease because this dialer has now explicitly contacted the replacement listener.
	if _, ok := p.returnAuth[listenerKey]; ok {
		p.returnAuth[listenerKey] = listenerLeaseID
		return true
	}
	if len(p.returnAuth) >= limit {
		// Reclaim any slots belonging to listeners that have already closed or been replaced.
		for k, lid := range p.returnAuth {
			cur := listeners[k]
			if cur == nil || cur.leaseID != lid || !cur.ready.Load() {
				delete(p.returnAuth, k)
			}
		}
		if len(p.returnAuth) >= limit {
			return false
		}
	}
	p.returnAuth[listenerKey] = listenerLeaseID
	return true
}

func (p *peerSession) revokeReturnLease(listenerKey [32]byte, listenerLeaseID uint64) {
	p.returnAuthMu.Lock()
	defer p.returnAuthMu.Unlock()
	if p.returnAuth == nil {
		return
	}
	if curLease, ok := p.returnAuth[listenerKey]; ok && curLease == listenerLeaseID {
		delete(p.returnAuth, listenerKey)
	}
}

func (p *peerSession) isReturnAuthorized(listenerKey [32]byte, listenerLeaseID uint64) bool {
	p.returnAuthMu.Lock()
	defer p.returnAuthMu.Unlock()
	if p.returnAuth == nil {
		return false
	}
	curLease, ok := p.returnAuth[listenerKey]
	return ok && curLease == listenerLeaseID
}

func (p *peerSession) closeLocal() {
	p.ready.Store(false)
	p.returnAuthMu.Lock()
	p.returnAuth = nil
	p.returnAuthMu.Unlock()
	p.qMu.Lock()
	wasClosed := p.closed
	p.closed = true
	droppedBytes := p.queuedBytes
	p.queuedBytes = 0
	p.queue = nil
	p.qMu.Unlock()

	if droppedBytes > 0 {
		if p.quota != nil {
			p.quota.releaseQueuedBytes(droppedBytes)
		}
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
	if !p.quota.tryReserveQueuedBytes(n, p.server.cfg.MaxQueuedBytesPerPeer) {
		p.consecutiveDrops++
		shouldClose := p.consecutiveDrops >= p.server.cfg.MaxConsecutiveDropsPerPeer
		p.qMu.Unlock()
		if shouldClose {
			p.terminate(websocket.StatusPolicyViolation, "slow peer")
		}
		return
	}
	if !p.server.tryReserveTotalBytes(n) {
		p.quota.releaseQueuedBytes(n)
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
	p.quota.releaseQueuedBytes(len(item.data))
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
		// Reject text, empty messages, invalid direction, unknown types, and bad lengths.
		if typ != websocket.MessageBinary {
			_ = conn.Close(websocket.StatusUnsupportedData, "binary frames only")
			return
		}
		if p.proto == protoDraft1 {
			if len(data) < MinSendFrameBytes || len(data) > MaxFrameBytes || data[0] != FrameSend {
				_ = conn.Close(websocket.StatusProtocolError, "invalid relay frame")
				return
			}
			if !p.quota.inMsgLimiter.AllowN(p.server.cfg.Now(), 1) {
				// Per-peer message rate cap exceeded: drop whole payload cleanly.
				continue
			}
			var dstKey [32]byte
			copy(dstKey[:], data[1:1+PeerKeyBytes])
			payload := data[1+PeerKeyBytes:]
			p.server.routePayload(p, dstKey, 0, payload)
		} else {
			if len(data) < MinSendFrameBytesV2 || len(data) > MaxFrameBytes || data[0] != FrameSend {
				_ = conn.Close(websocket.StatusProtocolError, "invalid relay frame")
				return
			}
			if !p.quota.inMsgLimiter.AllowN(p.server.cfg.Now(), 1) {
				// Shared per-PeerId message rate cap exceeded: drop whole payload cleanly.
				continue
			}
			var dstKey [32]byte
			copy(dstKey[:], data[1:1+PeerKeyBytes])
			dstRouteID := binary.BigEndian.Uint64(data[1+PeerKeyBytes : 1+PeerKeyBytes+RouteIDBytes])
			payload := data[1+PeerKeyBytes+RouteIDBytes:]
			p.server.routePayload(p, dstKey, dstRouteID, payload)
		}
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
