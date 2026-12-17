package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	// ControlSubprotocol is the sole negotiated WebSocket subprotocol identifier for
	// RFC-0004 Host-managed contact control channels (`octoii-relay-control.v1`).
	ControlSubprotocol = "octoii-relay-control.v1"

	// ControlBindHeader carries the 64-lowercase-hex single-use binding nonce on a
	// managed Host's `octoii-relay.v1` listener upgrade.
	ControlBindHeader = "X-Octoii-Relay-Control-Bind"

	// TargetHeader names the single 64-lowercase-hex target Host PeerId on a
	// managed `octoii-relay.v1` scoped dialer upgrade.
	TargetHeader = "X-Octoii-Relay-Target"

	// ScopeResponseHeader is echoed on HTTP 101 Switching Protocols for scoped
	// managed dialer upgrades (`<64-lower-hex target_host_peer_id>`) so clients
	// never silently downgrade to unscoped static registration against older Relays.
	ScopeResponseHeader = "X-Octoii-Relay-Scope"

	// InviteClaimHeader is reserved for F2 first-contact invitations and explicitly
	// rejected in F1 deployments.
	InviteClaimHeader = "X-Octoii-Relay-Invite-Claim"

	// Capability flags advertised in 0x10 CTRL_HELLO.
	CapContactsV1     uint32 = 1 << 0
	CapScopedDialerV1 uint32 = 1 << 1
	CapInvitesV1      uint32 = 1 << 2 // reserved for F2
	CapRequiredF1     uint32 = CapContactsV1 | CapScopedDialerV1

	// Bounded wire limits for F1 contact control.
	MaxWireContacts                  = 1024
	DefaultMaxManagedContactsPerHost = 128
	BindingNonceBytes                = 32

	// Wire frame types for `octoii-relay-control.v1` (0x10..0x1F reserved for F1).
	FrameCtrlHello        byte = 0x10 // Relay -> Host: flags(4 BE) || max_contacts(4 BE) || binding_nonce(32)
	FrameCtrlBound        byte = 0x11 // Relay -> Host: listener_lease_id(8 BE)
	FrameCtrlSyncContacts byte = 0x12 // Host -> Relay: lease_id(8 BE) || revision(8 BE) || count(2 BE) || peers(32*count)
	FrameCtrlSyncAck      byte = 0x13 // Relay -> Host: lease_id(8 BE) || applied_revision(8 BE) || contact_count(2 BE)
	FrameCtrlError        byte = 0x14 // Relay -> Host: lease_id(8 BE) || revision(8 BE) || error_code(2 BE)

	CtrlHelloFrameBytes   = 1 + 4 + 4 + BindingNonceBytes // 41
	CtrlBoundFrameBytes   = 1 + 8                         // 9
	CtrlSyncHeaderBytes   = 1 + 8 + 8 + 8 + 2             // 27: type(1) || request_id(8) || lease_id(8) || revision(8) || count(2)
	CtrlSyncAckFrameBytes = 1 + 8 + 8 + 8 + 2             // 27
	CtrlErrorFrameBytes   = 1 + 8 + 8 + 8 + 2             // 27
	MaxCtrlSyncFrameBytes = CtrlSyncHeaderBytes + MaxWireContacts*PeerKeyBytes

	// Structured 0x14 CTRL_ERROR codes.
	CtrlErrNotBound            uint16 = 0x0001
	CtrlErrLeaseMismatch       uint16 = 0x0002
	CtrlErrStaleRevision       uint16 = 0x0003
	CtrlErrConflictingRevision uint16 = 0x0004
	CtrlErrQuotaExceeded       uint16 = 0x0005
	CtrlErrInvalidContact      uint16 = 0x0006
	CtrlErrRateLimited         uint16 = 0x0007
)

var (
	// ErrInvalidControlFrame indicates a malformed, oversized, unsorted, duplicate, or wrong-direction control frame.
	ErrInvalidControlFrame = errors.New("relay: invalid control v1 wire frame")
)

func formatHex32Lower(b [32]byte) string {
	return hex.EncodeToString(b[:])
}

func parseHex32Lower(s string) ([32]byte, bool) {
	var out [32]byte
	if len(s) != 64 {
		return out, false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return out, false
		}
	}
	n, err := hex.Decode(out[:], []byte(s))
	if err != nil || n != 32 {
		return out, false
	}
	return out, true
}

func hashCanonicalContacts(contacts [][32]byte) [32]byte {
	h := sha256.New()
	var lenBE [4]byte
	binary.BigEndian.PutUint32(lenBE[:], uint32(len(contacts)))
	_, _ = h.Write(lenBE[:])
	for i := range contacts {
		_, _ = h.Write(contacts[i][:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// EncodeCtrlHello encodes a `0x10 CTRL_HELLO` frame (41 bytes).
func EncodeCtrlHello(flags, maxContacts uint32, nonce [BindingNonceBytes]byte) ([]byte, error) {
	if maxContacts > MaxWireContacts {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlHelloFrameBytes)
	frame[0] = FrameCtrlHello
	binary.BigEndian.PutUint32(frame[1:5], flags)
	binary.BigEndian.PutUint32(frame[5:9], maxContacts)
	copy(frame[9:41], nonce[:])
	return frame, nil
}

// DecodeCtrlHello validates and decodes a `0x10 CTRL_HELLO` frame (41 bytes).
func DecodeCtrlHello(data []byte) (flags, maxContacts uint32, nonce [BindingNonceBytes]byte, err error) {
	if len(data) != CtrlHelloFrameBytes || data[0] != FrameCtrlHello {
		return 0, 0, nonce, ErrInvalidControlFrame
	}
	flags = binary.BigEndian.Uint32(data[1:5])
	maxContacts = binary.BigEndian.Uint32(data[5:9])
	if maxContacts > MaxWireContacts {
		return 0, 0, nonce, ErrInvalidControlFrame
	}
	copy(nonce[:], data[9:41])
	return flags, maxContacts, nonce, nil
}

// EncodeCtrlBound encodes a `0x11 CTRL_BOUND` frame (9 bytes).
func EncodeCtrlBound(listenerLeaseID uint64) ([]byte, error) {
	if listenerLeaseID == 0 {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlBoundFrameBytes)
	frame[0] = FrameCtrlBound
	binary.BigEndian.PutUint64(frame[1:9], listenerLeaseID)
	return frame, nil
}

// DecodeCtrlBound validates and decodes a `0x11 CTRL_BOUND` frame (9 bytes).
func DecodeCtrlBound(data []byte) (uint64, error) {
	if len(data) != CtrlBoundFrameBytes || data[0] != FrameCtrlBound {
		return 0, ErrInvalidControlFrame
	}
	leaseID := binary.BigEndian.Uint64(data[1:9])
	if leaseID == 0 {
		return 0, ErrInvalidControlFrame
	}
	return leaseID, nil
}

// EncodeCtrlSyncContacts encodes a `0x12 CTRL_SYNC_CONTACTS` frame.
// Contacts MUST be strictly sorted ascending (no duplicates).
func EncodeCtrlSyncContacts(requestID, listenerLeaseID, revision uint64, contacts [][32]byte) ([]byte, error) {
	if requestID == 0 || listenerLeaseID == 0 || revision == 0 || len(contacts) > MaxWireContacts {
		return nil, ErrInvalidControlFrame
	}
	for i := 1; i < len(contacts); i++ {
		if bytes.Compare(contacts[i-1][:], contacts[i][:]) >= 0 {
			return nil, ErrInvalidControlFrame
		}
	}
	frame := make([]byte, CtrlSyncHeaderBytes+len(contacts)*PeerKeyBytes)
	frame[0] = FrameCtrlSyncContacts
	binary.BigEndian.PutUint64(frame[1:9], requestID)
	binary.BigEndian.PutUint64(frame[9:17], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[17:25], revision)
	binary.BigEndian.PutUint16(frame[25:27], uint16(len(contacts)))
	for i, k := range contacts {
		off := CtrlSyncHeaderBytes + i*PeerKeyBytes
		copy(frame[off:off+PeerKeyBytes], k[:])
	}
	return frame, nil
}

// DecodeCtrlSyncContacts validates and decodes a Host->Relay `0x12 CTRL_SYNC_CONTACTS` frame.
// Rejects wrong opcodes, malformed lengths, zero request_id/lease/revision, >MaxWireContacts, and unsorted/duplicate keys.
func DecodeCtrlSyncContacts(data []byte) (requestID, listenerLeaseID, revision uint64, contacts [][32]byte, err error) {
	if len(data) < CtrlSyncHeaderBytes || len(data) > MaxCtrlSyncFrameBytes || data[0] != FrameCtrlSyncContacts {
		return 0, 0, 0, nil, ErrInvalidControlFrame
	}
	requestID = binary.BigEndian.Uint64(data[1:9])
	listenerLeaseID = binary.BigEndian.Uint64(data[9:17])
	revision = binary.BigEndian.Uint64(data[17:25])
	count := int(binary.BigEndian.Uint16(data[25:27]))
	if requestID == 0 || listenerLeaseID == 0 || revision == 0 || count > MaxWireContacts {
		return 0, 0, 0, nil, ErrInvalidControlFrame
	}
	if len(data) != CtrlSyncHeaderBytes+count*PeerKeyBytes {
		return 0, 0, 0, nil, ErrInvalidControlFrame
	}
	contacts = make([][32]byte, count)
	for i := 0; i < count; i++ {
		off := CtrlSyncHeaderBytes + i*PeerKeyBytes
		copy(contacts[i][:], data[off:off+PeerKeyBytes])
		if i > 0 && bytes.Compare(contacts[i-1][:], contacts[i][:]) >= 0 {
			return 0, 0, 0, nil, ErrInvalidControlFrame
		}
	}
	return requestID, listenerLeaseID, revision, contacts, nil
}

// EncodeCtrlSyncAck encodes a `0x13 CTRL_SYNC_ACK` frame (27 bytes).
func EncodeCtrlSyncAck(requestID, listenerLeaseID, appliedRevision uint64, contactCount uint16) ([]byte, error) {
	if requestID == 0 || listenerLeaseID == 0 || appliedRevision == 0 || int(contactCount) > MaxWireContacts {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlSyncAckFrameBytes)
	frame[0] = FrameCtrlSyncAck
	binary.BigEndian.PutUint64(frame[1:9], requestID)
	binary.BigEndian.PutUint64(frame[9:17], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[17:25], appliedRevision)
	binary.BigEndian.PutUint16(frame[25:27], contactCount)
	return frame, nil
}

// DecodeCtrlSyncAck validates and decodes a `0x13 CTRL_SYNC_ACK` frame (27 bytes).
func DecodeCtrlSyncAck(data []byte) (requestID, listenerLeaseID, appliedRevision uint64, contactCount uint16, err error) {
	if len(data) != CtrlSyncAckFrameBytes || data[0] != FrameCtrlSyncAck {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	requestID = binary.BigEndian.Uint64(data[1:9])
	listenerLeaseID = binary.BigEndian.Uint64(data[9:17])
	appliedRevision = binary.BigEndian.Uint64(data[17:25])
	contactCount = binary.BigEndian.Uint16(data[25:27])
	if requestID == 0 || listenerLeaseID == 0 || appliedRevision == 0 || int(contactCount) > MaxWireContacts {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	return requestID, listenerLeaseID, appliedRevision, contactCount, nil
}

// EncodeCtrlError encodes a `0x14 CTRL_ERROR` frame (27 bytes).
func EncodeCtrlError(requestID, listenerLeaseID, revision uint64, code uint16) ([]byte, error) {
	if requestID == 0 || code < CtrlErrNotBound || code > CtrlErrRateLimited {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlErrorFrameBytes)
	frame[0] = FrameCtrlError
	binary.BigEndian.PutUint64(frame[1:9], requestID)
	binary.BigEndian.PutUint64(frame[9:17], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[17:25], revision)
	binary.BigEndian.PutUint16(frame[25:27], code)
	return frame, nil
}

// DecodeCtrlError validates and decodes a `0x14 CTRL_ERROR` frame (27 bytes).
func DecodeCtrlError(data []byte) (requestID, listenerLeaseID, revision uint64, code uint16, err error) {
	if len(data) != CtrlErrorFrameBytes || data[0] != FrameCtrlError {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	requestID = binary.BigEndian.Uint64(data[1:9])
	listenerLeaseID = binary.BigEndian.Uint64(data[9:17])
	revision = binary.BigEndian.Uint64(data[17:25])
	code = binary.BigEndian.Uint16(data[25:27])
	if requestID == 0 || code < CtrlErrNotBound || code > CtrlErrRateLimited {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	return requestID, listenerLeaseID, revision, code, nil
}

// parseSoleSubprotocol extracts the single unambiguous WebSocket subprotocol token.
// Returns ("", false) on missing, empty, duplicate, or multi-token offers.
func parseSoleSubprotocol(h http.Header) (string, bool) {
	hdrs := h.Values("Sec-WebSocket-Protocol")
	if len(hdrs) == 0 {
		return "", false
	}
	var sole string
	count := 0
	for _, hdr := range hdrs {
		for _, part := range strings.Split(hdr, ",") {
			tok := strings.TrimSpace(part)
			if tok == "" {
				return "", false
			}
			sole = tok
			count++
			if count > 1 {
				return "", false
			}
		}
	}
	return sole, count == 1
}

// controlSession tracks one managed Host's `octoii-relay-control.v1` channel,
// single-use listener binding nonce, bound listener lease, and versioned contact table.
// Mutable state fields (`nonceConsumed`, `boundListener`, `boundLeaseID`, `applied*`)
// are protected by `Server.mu`.
type controlSession struct {
	server    *Server
	hostKey   [32]byte
	controlID uint64

	nonce          [BindingNonceBytes]byte
	nonceExpiresAt time.Time
	nonceConsumed  bool

	boundListener   *peerSession
	boundLeaseID    uint64
	appliedRevision uint64
	appliedHash     [32]byte
	appliedContacts map[[32]byte]struct{}

	msgLimiter *tokenBucket

	ctx    context.Context
	cancel context.CancelFunc

	connMu  sync.Mutex
	conn    *websocket.Conn
	writeMu sync.Mutex
	closed  bool
}

func newControlSession(srv *Server, hostKey [32]byte, nonce [BindingNonceBytes]byte, now time.Time, ctx context.Context, cancel context.CancelFunc) *controlSession {
	return &controlSession{
		server:         srv,
		hostKey:        hostKey,
		nonce:          nonce,
		nonceExpiresAt: now.Add(srv.cfg.ControlBindTimeout),
		msgLimiter:     newTokenBucket(srv.cfg.MaxControlMsgRatePerHost, srv.cfg.MaxControlMsgRatePerHost, now),
		ctx:            ctx,
		cancel:         cancel,
	}
}

func (cs *controlSession) setConn(c *websocket.Conn) {
	cs.connMu.Lock()
	cs.conn = c
	cs.connMu.Unlock()
}

func (cs *controlSession) getConn() *websocket.Conn {
	cs.connMu.Lock()
	defer cs.connMu.Unlock()
	return cs.conn
}

func (cs *controlSession) closeLocal() {
	cs.connMu.Lock()
	wasClosed := cs.closed
	cs.closed = true
	cs.connMu.Unlock()
	if !wasClosed {
		cs.cancel()
	}
}

func (cs *controlSession) terminate(code websocket.StatusCode, reason string) {
	cs.closeLocal()
	if c := cs.getConn(); c != nil {
		_ = c.Close(code, reason)
	}
}

func (cs *controlSession) writeFrame(frame []byte) error {
	c := cs.getConn()
	if c == nil {
		return errors.New("relay: control conn unavailable")
	}
	cs.writeMu.Lock()
	defer cs.writeMu.Unlock()
	wctx, wcancel := context.WithTimeout(cs.ctx, cs.server.cfg.WriteTimeout)
	err := c.Write(wctx, websocket.MessageBinary, frame)
	wcancel()
	return err
}

// hasContactLocked checks whether `peer` is currently granted in this Host's bound,
// synchronized contact set. Caller MUST hold `s.mu.RLock()` or `s.mu.Lock()`.
func (cs *controlSession) hasContactLocked(peer [32]byte) bool {
	if cs == nil || cs.boundLeaseID == 0 || cs.appliedRevision == 0 || cs.appliedContacts == nil {
		return false
	}
	_, ok := cs.appliedContacts[peer]
	return ok
}

func (s *Server) serveControl(w http.ResponseWriter, r *http.Request, peerKey [32]byte, releaseUpgrade func()) {
	// Control upgrade must not carry data-session role, bind, or target headers.
	if len(r.Header.Values(RoleHeader)) > 0 ||
		len(r.Header.Values(ControlBindHeader)) > 0 ||
		len(r.Header.Values(TargetHeader)) > 0 {
		http.Error(w, "invalid headers for control subprotocol", http.StatusBadRequest)
		return
	}

	var nonce [BindingNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		http.Error(w, "nonce generation failed", http.StatusInternalServerError)
		return
	}

	ctrlCtx, ctrlCancel := context.WithCancel(s.rootCtx)
	now := s.cfg.Now()
	cs := newControlSession(s, peerKey, nonce, now, ctrlCtx, ctrlCancel)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		ctrlCancel()
		http.Error(w, "relay unavailable", http.StatusServiceUnavailable)
		return
	}
	if !s.managedEnabled {
		s.mu.Unlock()
		ctrlCancel()
		http.Error(w, "managed contact control not supported", http.StatusNotImplemented)
		return
	}
	if _, ok := s.managedHosts[peerKey]; !ok {
		s.mu.Unlock()
		ctrlCancel()
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, exists := s.controls[peerKey]; exists {
		s.mu.Unlock()
		ctrlCancel()
		http.Error(w, "host control channel already active", http.StatusConflict)
		return
	}
	if _, exists := s.listeners[peerKey]; exists {
		s.mu.Unlock()
		ctrlCancel()
		http.Error(w, "host listener already active", http.StatusConflict)
		return
	}
	s.nextControlID++
	cs.controlID = s.nextControlID
	s.controls[peerKey] = cs
	s.sessionWG.Add(1)
	s.mu.Unlock()

	defer func() {
		cs.closeLocal()
		s.releaseControlSession(cs)
		s.sessionWG.Done()
	}()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{ControlSubprotocol},
		CompressionMode: websocket.CompressionDisabled,
	})
	releaseUpgrade()
	if err != nil {
		return
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != ControlSubprotocol {
		_ = conn.Close(websocket.StatusProtocolError, "control subprotocol required")
		return
	}
	conn.SetReadLimit(MaxCtrlSyncFrameBytes)
	cs.setConn(conn)

	helloFrame, err := EncodeCtrlHello(CapRequiredF1, uint32(s.cfg.MaxManagedContactsPerHost), cs.nonce)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "hello encode failed")
		return
	}
	if err := cs.writeFrame(helloFrame); err != nil {
		_ = conn.Close(websocket.StatusGoingAway, "hello write failed")
		return
	}

	var loopWG sync.WaitGroup
	loopWG.Add(2)
	go func() {
		defer loopWG.Done()
		cs.pingLoop()
	}()
	go func() {
		defer loopWG.Done()
		cs.bindTimeoutLoop()
	}()

	cs.readLoop()
	cs.closeLocal()
	loopWG.Wait()
}

func (cs *controlSession) bindTimeoutLoop() {
	timer := time.NewTimer(cs.server.cfg.ControlBindTimeout)
	defer timer.Stop()
	select {
	case <-cs.ctx.Done():
		return
	case <-timer.C:
		cs.server.mu.RLock()
		bound := cs.boundLeaseID != 0
		cs.server.mu.RUnlock()
		if !bound {
			cs.terminate(websocket.StatusPolicyViolation, "listener bind timeout")
		}
	}
}

func (cs *controlSession) pingLoop() {
	conn := cs.getConn()
	if conn == nil {
		return
	}
	ticker := time.NewTicker(cs.server.cfg.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-cs.ctx.Done():
			return
		case <-ticker.C:
			pctx, pcancel := context.WithTimeout(cs.ctx, cs.server.cfg.PongTimeout)
			err := conn.Ping(pctx)
			pcancel()
			if err != nil {
				cs.terminate(websocket.StatusGoingAway, "keepalive timeout")
				return
			}
		}
	}
}

func (cs *controlSession) readLoop() {
	conn := cs.getConn()
	if conn == nil {
		return
	}
	for {
		typ, data, err := conn.Read(cs.ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			_ = conn.Close(websocket.StatusUnsupportedData, "binary control frames only")
			return
		}
		if len(data) == 0 || data[0] != FrameCtrlSyncContacts {
			_ = conn.Close(websocket.StatusProtocolError, "invalid control frame type")
			return
		}
		// Inspect fixed header fields BEFORE rate limiting so every CTRL_ERROR (including
		// CtrlErrRateLimited) strictly attributes to the exact (request_id, lease_id, revision).
		if len(data) < CtrlSyncHeaderBytes || len(data) > MaxCtrlSyncFrameBytes {
			_ = conn.Close(websocket.StatusProtocolError, "malformed sync frame length")
			return
		}
		requestID := binary.BigEndian.Uint64(data[1:9])
		leaseID := binary.BigEndian.Uint64(data[9:17])
		revision := binary.BigEndian.Uint64(data[17:25])
		count := int(binary.BigEndian.Uint16(data[25:27]))
		if requestID == 0 || len(data) != CtrlSyncHeaderBytes+count*PeerKeyBytes {
			_ = conn.Close(websocket.StatusProtocolError, "invalid sync request_id or length")
			return
		}
		if !cs.msgLimiter.AllowN(cs.server.cfg.Now(), 1) {
			errFrame, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrRateLimited)
			if err := cs.writeFrame(errFrame); err != nil {
				return
			}
			continue
		}

		respFrame, toTerminate := cs.server.handleSyncContacts(cs, requestID, leaseID, revision, count, data[CtrlSyncHeaderBytes:])
		for _, dialer := range toTerminate {
			dialer.terminate(websocket.StatusPolicyViolation, "contact removed")
		}
		if respFrame != nil {
			if err := cs.writeFrame(respFrame); err != nil {
				return
			}
		}
	}
}

func (s *Server) handleSyncContacts(cs *controlSession, requestID, leaseID, revision uint64, count int, rawContacts []byte) ([]byte, []*peerSession) {
	if revision == 0 {
		f, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrStaleRevision)
		return f, nil
	}
	if count > s.cfg.MaxManagedContactsPerHost || count > MaxWireContacts {
		f, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrQuotaExceeded)
		return f, nil
	}

	contacts := make([][32]byte, count)
	for i := 0; i < count; i++ {
		off := i * PeerKeyBytes
		copy(contacts[i][:], rawContacts[off:off+PeerKeyBytes])
		if contacts[i] == cs.hostKey {
			f, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrInvalidContact)
			return f, nil
		}
		if i > 0 && bytes.Compare(contacts[i-1][:], contacts[i][:]) >= 0 {
			f, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrInvalidContact)
			return f, nil
		}
	}
	newHash := hashCanonicalContacts(contacts)

	s.mu.Lock()
	// Verify control session is still live, host is still authorized, and bound to exact leaseID.
	if s.closed || s.controls[cs.hostKey] != cs {
		s.mu.Unlock()
		return nil, nil
	}
	if _, ok := s.managedHosts[cs.hostKey]; !ok {
		s.mu.Unlock()
		return nil, nil
	}
	if cs.boundLeaseID == 0 || cs.boundListener == nil {
		s.mu.Unlock()
		f, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrNotBound)
		return f, nil
	}
	if leaseID != cs.boundLeaseID {
		s.mu.Unlock()
		f, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrLeaseMismatch)
		return f, nil
	}
	if cs.appliedRevision != 0 {
		if revision < cs.appliedRevision {
			s.mu.Unlock()
			f, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrStaleRevision)
			return f, nil
		}
		if revision == cs.appliedRevision {
			if newHash == cs.appliedHash {
				// Idempotent replay of exact same revision & canonical contact set.
				ack, _ := EncodeCtrlSyncAck(requestID, cs.boundLeaseID, cs.appliedRevision, uint16(len(cs.appliedContacts)))
				s.mu.Unlock()
				return ack, nil
			}
			s.mu.Unlock()
			f, _ := EncodeCtrlError(requestID, leaseID, revision, CtrlErrConflictingRevision)
			return f, nil
		}
	}

	newSet := make(map[[32]byte]struct{}, count)
	for _, k := range contacts {
		newSet[k] = struct{}{}
	}

	// Compute removed contacts and immediately revoke return-routes + collect their active
	// scoped dialer sessions to terminate outside s.mu while preserving all unchanged contacts!
	var removedPeers map[[32]byte]struct{}
	for oldPeer := range cs.appliedContacts {
		if _, kept := newSet[oldPeer]; !kept {
			if removedPeers == nil {
				removedPeers = make(map[[32]byte]struct{})
			}
			removedPeers[oldPeer] = struct{}{}
		}
	}

	cs.appliedRevision = revision
	cs.appliedHash = newHash
	cs.appliedContacts = newSet

	var toTerminate []*peerSession
	if len(removedPeers) > 0 {
		for _, dialer := range s.ephemeral {
			if _, removed := removedPeers[dialer.key]; !removed {
				continue
			}
			// Revoke return-route authorization on this exact Host listener lease for both
			// scoped managed dialers AND any static dialer that previously contacted this Host.
			dialer.revokeReturnLease(cs.hostKey, cs.boundLeaseID)
			if dialer.scopedManaged && dialer.scopedTargetKey == cs.hostKey && dialer.scopedTargetLeaseID == cs.boundLeaseID {
				toTerminate = append(toTerminate, dialer)
			}
		}
	}
	ack, _ := EncodeCtrlSyncAck(requestID, cs.boundLeaseID, cs.appliedRevision, uint16(count))
	s.mu.Unlock()
	return ack, toTerminate
}

// releaseControlSession clears all managed contact grants immediately on control loss,
// terminates any scoped dialers bound to that Host lease, and closes the coupled managed
// listener so a fresh generation starts cleanly from an empty contact table.
func (s *Server) releaseControlSession(cs *controlSession) {
	var boundListener *peerSession
	var toTerminate []*peerSession

	s.mu.Lock()
	if cur, ok := s.controls[cs.hostKey]; ok && cur.controlID == cs.controlID {
		delete(s.controls, cs.hostKey)
		leaseID := cs.boundLeaseID
		boundListener = cs.boundListener
		cs.appliedContacts = nil
		cs.appliedRevision = 0
		cs.boundLeaseID = 0
		cs.boundListener = nil
		if leaseID != 0 {
			for _, dialer := range s.ephemeral {
				dialer.revokeReturnLease(cs.hostKey, leaseID)
				if dialer.scopedManaged && dialer.scopedTargetKey == cs.hostKey && dialer.scopedTargetLeaseID == leaseID {
					toTerminate = append(toTerminate, dialer)
				}
			}
		}
	}
	s.mu.Unlock()

	for _, d := range toTerminate {
		d.terminate(websocket.StatusGoingAway, "host control lost")
	}
	if boundListener != nil {
		boundListener.terminate(websocket.StatusGoingAway, "host control lost")
	}
}

// RevokeManagedHost immediately withdraws operator authorization for a managed Host.
// Overrides all active Host grants, tears down its control channel, bound listener,
// and all scoped dialers targeting that Host, and blocks future registrations.
func (s *Server) RevokeManagedHost(hostKey [32]byte) {
	var ctrl *controlSession
	var listener *peerSession
	var toTerminate []*peerSession

	s.mu.Lock()
	delete(s.managedHosts, hostKey)
	if c, ok := s.controls[hostKey]; ok {
		ctrl = c
		c.appliedContacts = nil
		c.appliedRevision = 0
	}
	if l, ok := s.listeners[hostKey]; ok && l.managedListener {
		listener = l
		for _, dialer := range s.ephemeral {
			dialer.revokeReturnLease(hostKey, l.leaseID)
			if dialer.scopedManaged && dialer.scopedTargetKey == hostKey {
				toTerminate = append(toTerminate, dialer)
			}
		}
	} else {
		for _, dialer := range s.ephemeral {
			if dialer.scopedManaged && dialer.scopedTargetKey == hostKey {
				toTerminate = append(toTerminate, dialer)
			}
		}
	}
	s.mu.Unlock()

	for _, d := range toTerminate {
		d.terminate(websocket.StatusPolicyViolation, "host revoked by operator")
	}
	if ctrl != nil {
		ctrl.terminate(websocket.StatusPolicyViolation, "host revoked by operator")
	}
	if listener != nil {
		listener.terminate(websocket.StatusPolicyViolation, "host revoked by operator")
	}
}

func (s *Server) reserveManagedListenerLease(sess *peerSession, nonce [BindingNonceBytes]byte) (*controlSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errServerClosed
	}
	if !s.managedEnabled {
		return nil, errManagedUnsupported
	}
	if _, ok := s.managedHosts[sess.key]; !ok {
		return nil, errForbidden
	}
	ctrl := s.controls[sess.key]
	if ctrl == nil || ctrl.nonceConsumed || ctrl.boundListener != nil {
		return nil, errInvalidBindNonce
	}
	if s.cfg.Now().After(ctrl.nonceExpiresAt) {
		return nil, errInvalidBindNonce
	}
	if subtle.ConstantTimeCompare(ctrl.nonce[:], nonce[:]) != 1 {
		return nil, errInvalidBindNonce
	}
	if _, exists := s.listeners[sess.key]; exists {
		return nil, errDuplicateLease
	}
	if len(s.listeners)+len(s.ephemeral) >= s.cfg.MaxLivePeers {
		return nil, errLivePeerCap
	}
	q := s.quotas[sess.key]
	if q != nil && q.sessions >= s.cfg.MaxSessionsPerPeer {
		return nil, errPeerSessionCap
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
	sess.routeID = 0
	sess.managedListener = true
	sess.boundControl = ctrl

	ctrl.nonceConsumed = true
	ctrl.boundListener = sess
	ctrl.boundLeaseID = sess.leaseID
	// Always start every new listener lease with an empty managed contact table.
	ctrl.appliedRevision = 0
	ctrl.appliedHash = [32]byte{}
	ctrl.appliedContacts = nil

	s.listeners[sess.key] = sess
	s.sessionWG.Add(1)
	return ctrl, nil
}

func (s *Server) reserveScopedDialerLease(sess *peerSession, targetKey [32]byte) error {
	checkTargetLocked := func() (*peerSession, error) {
		if s.closed {
			return nil, errServerClosed
		}
		if !s.managedEnabled {
			return nil, errManagedUnsupported
		}
		if _, ok := s.managedHosts[targetKey]; !ok {
			return nil, errForbidden
		}
		targetListener := s.listeners[targetKey]
		if targetListener == nil || !targetListener.managedListener || !targetListener.ready.Load() {
			return nil, errHostNotSynced
		}
		ctrl := targetListener.boundControl
		if ctrl == nil || ctrl.boundLeaseID != targetListener.leaseID || ctrl.appliedRevision == 0 {
			return nil, errHostNotSynced
		}
		if !ctrl.hasContactLocked(sess.key) {
			return nil, errForbidden
		}
		return targetListener, nil
	}

	var expectedLeaseID uint64
	if s.cfg.AllowRoute != nil {
		// Pre-check target Host lease and contact grant under RLock, then release s.mu
		// BEFORE invoking the external AllowRoute callback so slow or re-entrant user
		// callbacks never block other Hosts or deadlock on Server locks.
		s.mu.RLock()
		targetListener, err := checkTargetLocked()
		if err == nil {
			expectedLeaseID = targetListener.leaseID
		}
		s.mu.RUnlock()
		if err != nil {
			return err
		}
		if !s.cfg.AllowRoute(sess.key, targetKey) {
			return errForbidden
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	targetListener, err := checkTargetLocked()
	if err != nil {
		return err
	}
	if expectedLeaseID != 0 && targetListener.leaseID != expectedLeaseID {
		// Target Host rotated its listener lease while AllowRoute executed; never bind
		// a pre-rotation authorization decision onto a different lease generation.
		return errHostNotSynced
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
	s.nextRouteID++
	sess.routeID = s.nextRouteID
	sess.scopedManaged = true
	sess.scopedTargetKey = targetKey
	sess.scopedTargetLeaseID = targetListener.leaseID

	s.ephemeral[sess.routeID] = sess
	s.sessionWG.Add(1)
	return nil
}

var (
	errManagedUnsupported = errors.New("relay: managed contact control unsupported")
	errForbidden          = errors.New("relay: forbidden")
	errHostNotSynced      = errors.New("relay: managed host temporarily unavailable or unsynchronized")
	errInvalidBindNonce   = errors.New("relay: invalid or expired control binding nonce")
)
