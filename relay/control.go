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

	// InviteClaimHeader carries the 64-lowercase-hex single-use F2 Relay invite claim secret
	// on a managed `octoii-relay.v1` dialer upgrade (never logged; hashed with SHA-256).
	InviteClaimHeader = "X-Octoii-Relay-Invite-Claim"

	// Capability flags advertised in 0x10 CTRL_HELLO.
	CapContactsV1     uint32 = 1 << 0
	CapScopedDialerV1 uint32 = 1 << 1
	CapInvitesV1      uint32 = 1 << 2
	CapRequiredF1     uint32 = CapContactsV1 | CapScopedDialerV1
	CapRequiredF2     uint32 = CapContactsV1 | CapScopedDialerV1 | CapInvitesV1

	// Bounded wire limits for F1 contact control & F2 invitations.
	MaxWireContacts                  = 1024
	DefaultMaxManagedContactsPerHost = 128
	BindingNonceBytes                = 32
	DefaultMaxOpenInvitesPerHost     = 4
	MaxOpenInvitesPerHostCap         = 16
	MinInviteTTLMs                   = 100
	DefaultInviteTTLMs               = 60_000
	MaxInviteTTLMs                   = 300_000
	InviteSecretBytes                = 32
	InviteFlagTargetedRepair    byte = 1 << 0

	// Wire frame types for `octoii-relay-control.v1` (0x10..0x1F F1; 0x20..0x2F F2).
	FrameCtrlHello          byte = 0x10 // Relay -> Host: flags(4 BE) || max_contacts(4 BE) || binding_nonce(32)
	FrameCtrlBound          byte = 0x11 // Relay -> Host: listener_lease_id(8 BE)
	FrameCtrlSyncContacts   byte = 0x12 // Host -> Relay: req(8) || lease_id(8) || revision(8) || count(2) || peers(32*count)
	FrameCtrlSyncAck        byte = 0x13 // Relay -> Host: req(8) || lease_id(8) || applied_revision(8) || contact_count(2)
	FrameCtrlError          byte = 0x14 // Relay -> Host: req(8) || lease_id(8) || revision_or_invite_id(8) || error_code(2)
	FrameCtrlOpenInvite     byte = 0x20 // Host -> Relay: req(8) || lease_id(8) || invite_id(8) || ttl_ms(4) || flags(1) || claim_hash(32) || [target_peer(32)]
	FrameCtrlInviteAck      byte = 0x21 // Relay -> Host: req(8) || lease_id(8) || invite_id(8) || effective_ttl_ms(4)
	FrameCtrlCloseInvite    byte = 0x22 // Host -> Relay: req(8) || lease_id(8) || invite_id(8)
	FrameCtrlInviteClosed   byte = 0x23 // Relay -> Host: req(8) || lease_id(8) || invite_id(8) || reason(2)
	FrameCtrlInviteClaimed  byte = 0x24 // Relay -> Host: lease_id(8) || invite_id(8) || dialer_route_id(8) || dialer_peer(32)
	FrameCtrlInviteClaimAck byte = 0x25 // Host -> Relay: req(8) || lease_id(8) || invite_id(8) || dialer_route_id(8) || action(1)

	CtrlHelloFrameBytes          = 1 + 4 + 4 + BindingNonceBytes // 41
	CtrlBoundFrameBytes          = 1 + 8                         // 9
	CtrlSyncHeaderBytes          = 1 + 8 + 8 + 8 + 2             // 27
	CtrlSyncAckFrameBytes        = 1 + 8 + 8 + 8 + 2             // 27
	CtrlErrorFrameBytes          = 1 + 8 + 8 + 8 + 2             // 27
	CtrlOpenInviteBaseBytes      = 1 + 8 + 8 + 8 + 4 + 1 + 32    // 62
	CtrlOpenInviteTargetedBytes  = CtrlOpenInviteBaseBytes + 32  // 94
	CtrlInviteAckFrameBytes      = 1 + 8 + 8 + 8 + 4             // 29
	CtrlCloseInviteFrameBytes    = 1 + 8 + 8 + 8                 // 25
	CtrlInviteClosedFrameBytes   = 1 + 8 + 8 + 8 + 2             // 27
	CtrlInviteClaimedFrameBytes  = 1 + 8 + 8 + 8 + 32            // 57
	CtrlInviteClaimAckFrameBytes = 1 + 8 + 8 + 8 + 8 + 1         // 34
	MaxCtrlSyncFrameBytes        = CtrlSyncHeaderBytes + MaxWireContacts*PeerKeyBytes

	// Structured 0x14 CTRL_ERROR codes.
	CtrlErrNotBound            uint16 = 0x0001
	CtrlErrLeaseMismatch       uint16 = 0x0002
	CtrlErrStaleRevision       uint16 = 0x0003
	CtrlErrConflictingRevision uint16 = 0x0004
	CtrlErrQuotaExceeded       uint16 = 0x0005
	CtrlErrInvalidContact      uint16 = 0x0006
	CtrlErrRateLimited         uint16 = 0x0007
	CtrlErrInviteConflict      uint16 = 0x0008
	CtrlErrInviteNotFound      uint16 = 0x0009
	CtrlErrInviteExpired       uint16 = 0x000A

	// Invite close reasons (0x23 CTRL_INVITE_CLOSED).
	InviteCloseHostClosed    uint16 = 0x0001
	InviteCloseExpired       uint16 = 0x0002
	InviteCloseClaimRejected uint16 = 0x0003
	InviteCloseDialerGone    uint16 = 0x0004

	// Host confirmation actions (0x25 CTRL_INVITE_CLAIM_ACK).
	InviteClaimActionAccept byte = 0x01
	InviteClaimActionReject byte = 0x02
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

// HashInviteClaimSecret computes the domain-separated SHA-256 digest of a 32-byte single-use
// F2 Relay invite claim secret (`SHA-256("octoii-relay-invite-claim-v1\x00" || secret)`).
func HashInviteClaimSecret(secret [InviteSecretBytes]byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("octoii-relay-invite-claim-v1\x00"))
	_, _ = h.Write(secret[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func isAllZero32(b [32]byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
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
	if requestID == 0 || code < CtrlErrNotBound || code > CtrlErrInviteExpired {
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
	if requestID == 0 || code < CtrlErrNotBound || code > CtrlErrInviteExpired {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	return requestID, listenerLeaseID, revision, code, nil
}

// EncodeCtrlOpenInvite encodes a `0x20 CTRL_OPEN_INVITE` frame (62 or 94 bytes).
func EncodeCtrlOpenInvite(requestID, listenerLeaseID, inviteID uint64, ttlMs uint32, claimHash [32]byte, targetPeer *[32]byte) ([]byte, error) {
	if requestID == 0 || listenerLeaseID == 0 || inviteID == 0 || ttlMs < MinInviteTTLMs || ttlMs > MaxInviteTTLMs || isAllZero32(claimHash) {
		return nil, ErrInvalidControlFrame
	}
	size := CtrlOpenInviteBaseBytes
	var flags byte
	if targetPeer != nil {
		size = CtrlOpenInviteTargetedBytes
		flags = InviteFlagTargetedRepair
	}
	frame := make([]byte, size)
	frame[0] = FrameCtrlOpenInvite
	binary.BigEndian.PutUint64(frame[1:9], requestID)
	binary.BigEndian.PutUint64(frame[9:17], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[17:25], inviteID)
	binary.BigEndian.PutUint32(frame[25:29], ttlMs)
	frame[29] = flags
	copy(frame[30:62], claimHash[:])
	if targetPeer != nil {
		copy(frame[62:94], targetPeer[:])
	}
	return frame, nil
}

// DecodeCtrlOpenInvite validates and decodes a `0x20 CTRL_OPEN_INVITE` frame.
func DecodeCtrlOpenInvite(data []byte) (requestID, listenerLeaseID, inviteID uint64, ttlMs uint32, claimHash [32]byte, targetPeer *[32]byte, err error) {
	if (len(data) != CtrlOpenInviteBaseBytes && len(data) != CtrlOpenInviteTargetedBytes) || data[0] != FrameCtrlOpenInvite {
		return 0, 0, 0, 0, claimHash, nil, ErrInvalidControlFrame
	}
	requestID = binary.BigEndian.Uint64(data[1:9])
	listenerLeaseID = binary.BigEndian.Uint64(data[9:17])
	inviteID = binary.BigEndian.Uint64(data[17:25])
	ttlMs = binary.BigEndian.Uint32(data[25:29])
	flags := data[29]
	if requestID == 0 || listenerLeaseID == 0 || inviteID == 0 || ttlMs < MinInviteTTLMs || ttlMs > MaxInviteTTLMs {
		return 0, 0, 0, 0, claimHash, nil, ErrInvalidControlFrame
	}
	if (flags &^ InviteFlagTargetedRepair) != 0 {
		return 0, 0, 0, 0, claimHash, nil, ErrInvalidControlFrame
	}
	hasTarget := (flags & InviteFlagTargetedRepair) != 0
	if hasTarget != (len(data) == CtrlOpenInviteTargetedBytes) {
		return 0, 0, 0, 0, claimHash, nil, ErrInvalidControlFrame
	}
	copy(claimHash[:], data[30:62])
	if isAllZero32(claimHash) {
		return 0, 0, 0, 0, claimHash, nil, ErrInvalidControlFrame
	}
	if hasTarget {
		var tp [32]byte
		copy(tp[:], data[62:94])
		targetPeer = &tp
	}
	return requestID, listenerLeaseID, inviteID, ttlMs, claimHash, targetPeer, nil
}

// EncodeCtrlInviteAck encodes a `0x21 CTRL_INVITE_ACK` frame (29 bytes).
func EncodeCtrlInviteAck(requestID, listenerLeaseID, inviteID uint64, effectiveTTLMs uint32) ([]byte, error) {
	if requestID == 0 || listenerLeaseID == 0 || inviteID == 0 || effectiveTTLMs < MinInviteTTLMs || effectiveTTLMs > MaxInviteTTLMs {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlInviteAckFrameBytes)
	frame[0] = FrameCtrlInviteAck
	binary.BigEndian.PutUint64(frame[1:9], requestID)
	binary.BigEndian.PutUint64(frame[9:17], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[17:25], inviteID)
	binary.BigEndian.PutUint32(frame[25:29], effectiveTTLMs)
	return frame, nil
}

// DecodeCtrlInviteAck validates and decodes a `0x21 CTRL_INVITE_ACK` frame.
func DecodeCtrlInviteAck(data []byte) (requestID, listenerLeaseID, inviteID uint64, effectiveTTLMs uint32, err error) {
	if len(data) != CtrlInviteAckFrameBytes || data[0] != FrameCtrlInviteAck {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	requestID = binary.BigEndian.Uint64(data[1:9])
	listenerLeaseID = binary.BigEndian.Uint64(data[9:17])
	inviteID = binary.BigEndian.Uint64(data[17:25])
	effectiveTTLMs = binary.BigEndian.Uint32(data[25:29])
	if requestID == 0 || listenerLeaseID == 0 || inviteID == 0 || effectiveTTLMs < MinInviteTTLMs || effectiveTTLMs > MaxInviteTTLMs {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	return requestID, listenerLeaseID, inviteID, effectiveTTLMs, nil
}

// EncodeCtrlCloseInvite encodes a `0x22 CTRL_CLOSE_INVITE` frame (25 bytes).
func EncodeCtrlCloseInvite(requestID, listenerLeaseID, inviteID uint64) ([]byte, error) {
	if requestID == 0 || listenerLeaseID == 0 || inviteID == 0 {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlCloseInviteFrameBytes)
	frame[0] = FrameCtrlCloseInvite
	binary.BigEndian.PutUint64(frame[1:9], requestID)
	binary.BigEndian.PutUint64(frame[9:17], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[17:25], inviteID)
	return frame, nil
}

// DecodeCtrlCloseInvite validates and decodes a `0x22 CTRL_CLOSE_INVITE` frame.
func DecodeCtrlCloseInvite(data []byte) (requestID, listenerLeaseID, inviteID uint64, err error) {
	if len(data) != CtrlCloseInviteFrameBytes || data[0] != FrameCtrlCloseInvite {
		return 0, 0, 0, ErrInvalidControlFrame
	}
	requestID = binary.BigEndian.Uint64(data[1:9])
	listenerLeaseID = binary.BigEndian.Uint64(data[9:17])
	inviteID = binary.BigEndian.Uint64(data[17:25])
	if requestID == 0 || listenerLeaseID == 0 || inviteID == 0 {
		return 0, 0, 0, ErrInvalidControlFrame
	}
	return requestID, listenerLeaseID, inviteID, nil
}

// EncodeCtrlInviteClosed encodes a `0x23 CTRL_INVITE_CLOSED` frame (27 bytes).
func EncodeCtrlInviteClosed(requestID, listenerLeaseID, inviteID uint64, reason uint16) ([]byte, error) {
	if listenerLeaseID == 0 || inviteID == 0 || reason < InviteCloseHostClosed || reason > InviteCloseDialerGone {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlInviteClosedFrameBytes)
	frame[0] = FrameCtrlInviteClosed
	binary.BigEndian.PutUint64(frame[1:9], requestID)
	binary.BigEndian.PutUint64(frame[9:17], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[17:25], inviteID)
	binary.BigEndian.PutUint16(frame[25:27], reason)
	return frame, nil
}

// DecodeCtrlInviteClosed validates and decodes a `0x23 CTRL_INVITE_CLOSED` frame.
func DecodeCtrlInviteClosed(data []byte) (requestID, listenerLeaseID, inviteID uint64, reason uint16, err error) {
	if len(data) != CtrlInviteClosedFrameBytes || data[0] != FrameCtrlInviteClosed {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	requestID = binary.BigEndian.Uint64(data[1:9])
	listenerLeaseID = binary.BigEndian.Uint64(data[9:17])
	inviteID = binary.BigEndian.Uint64(data[17:25])
	reason = binary.BigEndian.Uint16(data[25:27])
	if listenerLeaseID == 0 || inviteID == 0 || reason < InviteCloseHostClosed || reason > InviteCloseDialerGone {
		return 0, 0, 0, 0, ErrInvalidControlFrame
	}
	return requestID, listenerLeaseID, inviteID, reason, nil
}

// EncodeCtrlInviteClaimed encodes a `0x24 CTRL_INVITE_CLAIMED` frame (57 bytes).
func EncodeCtrlInviteClaimed(listenerLeaseID, inviteID, dialerRouteID uint64, dialerPeer [32]byte) ([]byte, error) {
	if listenerLeaseID == 0 || inviteID == 0 || !IsInviteRouteID(dialerRouteID) {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlInviteClaimedFrameBytes)
	frame[0] = FrameCtrlInviteClaimed
	binary.BigEndian.PutUint64(frame[1:9], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[9:17], inviteID)
	binary.BigEndian.PutUint64(frame[17:25], dialerRouteID)
	copy(frame[25:57], dialerPeer[:])
	return frame, nil
}

// DecodeCtrlInviteClaimed validates and decodes a `0x24 CTRL_INVITE_CLAIMED` frame.
func DecodeCtrlInviteClaimed(data []byte) (listenerLeaseID, inviteID, dialerRouteID uint64, dialerPeer [32]byte, err error) {
	if len(data) != CtrlInviteClaimedFrameBytes || data[0] != FrameCtrlInviteClaimed {
		return 0, 0, 0, dialerPeer, ErrInvalidControlFrame
	}
	listenerLeaseID = binary.BigEndian.Uint64(data[1:9])
	inviteID = binary.BigEndian.Uint64(data[9:17])
	dialerRouteID = binary.BigEndian.Uint64(data[17:25])
	if listenerLeaseID == 0 || inviteID == 0 || !IsInviteRouteID(dialerRouteID) {
		return 0, 0, 0, dialerPeer, ErrInvalidControlFrame
	}
	copy(dialerPeer[:], data[25:57])
	return listenerLeaseID, inviteID, dialerRouteID, dialerPeer, nil
}

// EncodeCtrlInviteClaimAck encodes a `0x25 CTRL_INVITE_CLAIM_ACK` frame (34 bytes).
func EncodeCtrlInviteClaimAck(requestID, listenerLeaseID, inviteID, dialerRouteID uint64, action byte) ([]byte, error) {
	if requestID == 0 || listenerLeaseID == 0 || inviteID == 0 || !IsInviteRouteID(dialerRouteID) || (action != InviteClaimActionAccept && action != InviteClaimActionReject) {
		return nil, ErrInvalidControlFrame
	}
	frame := make([]byte, CtrlInviteClaimAckFrameBytes)
	frame[0] = FrameCtrlInviteClaimAck
	binary.BigEndian.PutUint64(frame[1:9], requestID)
	binary.BigEndian.PutUint64(frame[9:17], listenerLeaseID)
	binary.BigEndian.PutUint64(frame[17:25], inviteID)
	binary.BigEndian.PutUint64(frame[25:33], dialerRouteID)
	frame[33] = action
	return frame, nil
}

// DecodeCtrlInviteClaimAck validates and decodes a `0x25 CTRL_INVITE_CLAIM_ACK` frame.
func DecodeCtrlInviteClaimAck(data []byte) (requestID, listenerLeaseID, inviteID, dialerRouteID uint64, action byte, err error) {
	if len(data) != CtrlInviteClaimAckFrameBytes || data[0] != FrameCtrlInviteClaimAck {
		return 0, 0, 0, 0, 0, ErrInvalidControlFrame
	}
	requestID = binary.BigEndian.Uint64(data[1:9])
	listenerLeaseID = binary.BigEndian.Uint64(data[9:17])
	inviteID = binary.BigEndian.Uint64(data[17:25])
	dialerRouteID = binary.BigEndian.Uint64(data[25:33])
	action = data[33]
	if requestID == 0 || listenerLeaseID == 0 || inviteID == 0 || !IsInviteRouteID(dialerRouteID) || (action != InviteClaimActionAccept && action != InviteClaimActionReject) {
		return 0, 0, 0, 0, 0, ErrInvalidControlFrame
	}
	return requestID, listenerLeaseID, inviteID, dialerRouteID, action, nil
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

type inviteState uint8

const (
	inviteOpen inviteState = iota + 1
	inviteClaimedPendingConfirm
	inviteClaimedConfirmed
)

type managedInvite struct {
	inviteID      uint64
	leaseID       uint64
	claimHash     [32]byte
	hasTarget     bool
	targetPeer    [32]byte
	expiresAt     time.Time
	state         inviteState
	claimedDialer *peerSession
	claimedRoute  uint64
	expiryTimer   *time.Timer
}

// controlSession tracks one managed Host's `octoii-relay-control.v1` channel,
// single-use listener binding nonce, bound listener lease, versioned contact table,
// and bounded F2 single-use invitation windows.
// Mutable state fields (`nonceConsumed`, `boundListener`, `boundLeaseID`, `applied*`, `invites`)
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
	invites         map[uint64]*managedInvite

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

// isExpiredAt enforces exact `now >= expiresAt` expiry semantics, aligned with Zig `now_ns >= expiry_ns`.
func isExpiredAt(now, expiresAt time.Time) bool {
	return !now.Before(expiresAt)
}

// hasConfirmedInviteLocked returns true iff `inviteID` is currently Host-confirmed for the
// exact `(dialerRouteID, dialerKey)` on this Host's active bound lease and has not expired.
// Caller MUST hold `s.mu.RLock()` or `s.mu.Lock()`.
func (cs *controlSession) hasConfirmedInviteLocked(inviteID, dialerRouteID uint64, dialerKey [32]byte, now time.Time) bool {
	if cs == nil || cs.boundLeaseID == 0 || cs.invites == nil || inviteID == 0 || dialerRouteID == 0 {
		return false
	}
	inv := cs.invites[inviteID]
	if inv == nil || inv.leaseID != cs.boundLeaseID || inv.state != inviteClaimedConfirmed {
		return false
	}
	if inv.claimedDialer == nil || inv.claimedRoute != dialerRouteID || inv.claimedDialer.key != dialerKey {
		return false
	}
	return !isExpiredAt(now, inv.expiresAt)
}

// clearAllInvitesLocked stops all invite timers, clears `cs.invites`, and returns all
// claimed dialer sessions to terminate outside `s.mu`. Caller MUST hold `s.mu.Lock()`.
func (cs *controlSession) clearAllInvitesLocked() []*peerSession {
	if cs == nil || len(cs.invites) == 0 {
		return nil
	}
	var toClose []*peerSession
	for _, inv := range cs.invites {
		if inv.expiryTimer != nil {
			inv.expiryTimer.Stop()
			inv.expiryTimer = nil
		}
		if inv.claimedDialer != nil {
			inv.claimedDialer.signalInviteConfirm(false)
			toClose = append(toClose, inv.claimedDialer)
		}
	}
	cs.invites = nil
	return toClose
}

func (s *Server) serveControl(w http.ResponseWriter, r *http.Request, peerKey [32]byte, releaseUpgrade func()) {
	// Control upgrade must not carry data-session role, bind, target, or invite-claim headers.
	if len(r.Header.Values(RoleHeader)) > 0 ||
		len(r.Header.Values(ControlBindHeader)) > 0 ||
		len(r.Header.Values(TargetHeader)) > 0 ||
		len(r.Header.Values(InviteClaimHeader)) > 0 {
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

	helloFrame, err := EncodeCtrlHello(CapRequiredF2, uint32(s.cfg.MaxManagedContactsPerHost), cs.nonce)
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
		if len(data) == 0 {
			_ = conn.Close(websocket.StatusProtocolError, "empty control frame")
			return
		}
		switch data[0] {
		case FrameCtrlSyncContacts:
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

		case FrameCtrlOpenInvite:
			requestID, leaseID, inviteID, ttlMs, claimHash, targetPeer, decErr := DecodeCtrlOpenInvite(data)
			if decErr != nil {
				_ = conn.Close(websocket.StatusProtocolError, "malformed open invite frame")
				return
			}
			if !cs.msgLimiter.AllowN(cs.server.cfg.Now(), 1) {
				errFrame, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrRateLimited)
				if err := cs.writeFrame(errFrame); err != nil {
					return
				}
				continue
			}
			respFrame := cs.server.handleOpenInvite(cs, requestID, leaseID, inviteID, ttlMs, claimHash, targetPeer)
			if respFrame != nil {
				if err := cs.writeFrame(respFrame); err != nil {
					return
				}
			}

		case FrameCtrlCloseInvite:
			requestID, leaseID, inviteID, decErr := DecodeCtrlCloseInvite(data)
			if decErr != nil {
				_ = conn.Close(websocket.StatusProtocolError, "malformed close invite frame")
				return
			}
			if !cs.msgLimiter.AllowN(cs.server.cfg.Now(), 1) {
				errFrame, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrRateLimited)
				if err := cs.writeFrame(errFrame); err != nil {
					return
				}
				continue
			}
			respFrame, toClose := cs.server.handleCloseInvite(cs, requestID, leaseID, inviteID)
			if toClose != nil {
				toClose.terminate(websocket.StatusGoingAway, "invite closed")
			}
			if respFrame != nil {
				if err := cs.writeFrame(respFrame); err != nil {
					return
				}
			}

		case FrameCtrlInviteClaimAck:
			requestID, leaseID, inviteID, routeID, action, decErr := DecodeCtrlInviteClaimAck(data)
			if decErr != nil {
				_ = conn.Close(websocket.StatusProtocolError, "malformed invite claim ack frame")
				return
			}
			if !cs.msgLimiter.AllowN(cs.server.cfg.Now(), 1) {
				errFrame, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrRateLimited)
				if err := cs.writeFrame(errFrame); err != nil {
					return
				}
				continue
			}
			respFrame, toReject := cs.server.handleInviteClaimAck(cs, requestID, leaseID, inviteID, routeID, action)
			if toReject != nil {
				toReject.terminate(websocket.StatusPolicyViolation, "invite claim rejected")
			}
			if respFrame != nil {
				if err := cs.writeFrame(respFrame); err != nil {
					return
				}
			}

		default:
			_ = conn.Close(websocket.StatusProtocolError, "invalid control frame type")
			return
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
		toTerminate = append(toTerminate, cs.clearAllInvitesLocked()...)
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
		toTerminate = append(toTerminate, c.clearAllInvitesLocked()...)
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
	if isExpiredAt(s.cfg.Now(), ctrl.nonceExpiresAt) {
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
	ctrl.invites = nil

	s.listeners[sess.key] = sess
	s.sessionWG.Add(1)
	return ctrl, nil
}

func (s *Server) pruneExpiredInvitesLocked(cs *controlSession, now time.Time) []*peerSession {
	if cs == nil || len(cs.invites) == 0 {
		return nil
	}
	var expiredDialers []*peerSession
	for id, inv := range cs.invites {
		if isExpiredAt(now, inv.expiresAt) {
			if inv.expiryTimer != nil {
				inv.expiryTimer.Stop()
				inv.expiryTimer = nil
			}
			delete(cs.invites, id)
			if inv.claimedDialer != nil {
				inv.claimedDialer.signalInviteConfirm(false)
				expiredDialers = append(expiredDialers, inv.claimedDialer)
			}
		}
	}
	return expiredDialers
}

func (s *Server) expireInvite(cs *controlSession, leaseID uint64, target *managedInvite) {
	if cs == nil || target == nil {
		return
	}
	var toClose *peerSession
	notifyHost := false
	inviteID := target.inviteID

	s.mu.Lock()
	if !s.closed && s.controls[cs.hostKey] == cs && cs.boundLeaseID == leaseID && cs.invites != nil {
		// Exact instance identity check (`inv == target`) ensures a late timer or stale confirm-timeout
		// callback from a closed invite can NEVER delete a newly opened invite that reused `inviteID`.
		if inv, ok := cs.invites[inviteID]; ok && inv == target && inv.leaseID == leaseID {
			if inv.expiryTimer != nil {
				inv.expiryTimer.Stop()
				inv.expiryTimer = nil
			}
			delete(cs.invites, inviteID)
			notifyHost = true
			if inv.claimedDialer != nil {
				inv.claimedDialer.signalInviteConfirm(false)
				toClose = inv.claimedDialer
			}
		}
	}
	s.mu.Unlock()

	if toClose != nil {
		toClose.terminate(websocket.StatusGoingAway, "invite expired")
	}
	if notifyHost {
		if frame, err := EncodeCtrlInviteClosed(0, leaseID, inviteID, InviteCloseExpired); err == nil {
			_ = cs.writeFrame(frame)
		}
	}
}

func (s *Server) handleOpenInvite(cs *controlSession, requestID, leaseID, inviteID uint64, ttlMs uint32, claimHash [32]byte, targetPeer *[32]byte) []byte {
	if targetPeer != nil && *targetPeer == cs.hostKey {
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrInvalidContact)
		return f
	}
	maxTTLMs := uint32(s.cfg.MaxInviteTTL / time.Millisecond)
	if maxTTLMs < MinInviteTTLMs {
		maxTTLMs = MinInviteTTLMs
	}
	if maxTTLMs > MaxInviteTTLMs {
		maxTTLMs = MaxInviteTTLMs
	}
	effectiveTTLMs := ttlMs
	if effectiveTTLMs > maxTTLMs {
		effectiveTTLMs = maxTTLMs
	}

	var expiredDialers []*peerSession
	s.mu.Lock()
	now := s.cfg.Now()
	if s.closed || s.controls[cs.hostKey] != cs {
		s.mu.Unlock()
		return nil
	}
	if _, ok := s.managedHosts[cs.hostKey]; !ok {
		s.mu.Unlock()
		return nil
	}
	if cs.boundLeaseID == 0 || cs.boundListener == nil {
		s.mu.Unlock()
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrNotBound)
		return f
	}
	if leaseID != cs.boundLeaseID {
		s.mu.Unlock()
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrLeaseMismatch)
		return f
	}
	expiredDialers = s.pruneExpiredInvitesLocked(cs, now)
	if cs.invites == nil {
		cs.invites = make(map[uint64]*managedInvite)
	}
	if _, exists := cs.invites[inviteID]; exists {
		s.mu.Unlock()
		for _, d := range expiredDialers {
			d.terminate(websocket.StatusGoingAway, "invite expired")
		}
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrInviteConflict)
		return f
	}
	for _, existing := range cs.invites {
		if subtle.ConstantTimeCompare(existing.claimHash[:], claimHash[:]) == 1 {
			s.mu.Unlock()
			for _, d := range expiredDialers {
				d.terminate(websocket.StatusGoingAway, "invite expired")
			}
			f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrInviteConflict)
			return f
		}
	}
	if len(cs.invites) >= s.cfg.MaxOpenInvitesPerHost {
		s.mu.Unlock()
		for _, d := range expiredDialers {
			d.terminate(websocket.StatusGoingAway, "invite expired")
		}
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrQuotaExceeded)
		return f
	}

	ttlDur := time.Duration(effectiveTTLMs) * time.Millisecond
	inv := &managedInvite{
		inviteID:  inviteID,
		leaseID:   leaseID,
		claimHash: claimHash,
		expiresAt: now.Add(ttlDur),
		state:     inviteOpen,
	}
	if targetPeer != nil {
		inv.hasTarget = true
		inv.targetPeer = *targetPeer
	}
	inv.expiryTimer = time.AfterFunc(ttlDur, func() {
		s.expireInvite(cs, leaseID, inv)
	})
	cs.invites[inviteID] = inv
	ack, _ := EncodeCtrlInviteAck(requestID, leaseID, inviteID, effectiveTTLMs)
	s.mu.Unlock()

	for _, d := range expiredDialers {
		d.terminate(websocket.StatusGoingAway, "invite expired")
	}
	return ack
}

func (s *Server) handleCloseInvite(cs *controlSession, requestID, leaseID, inviteID uint64) ([]byte, *peerSession) {
	var toClose *peerSession
	s.mu.Lock()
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
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrNotBound)
		return f, nil
	}
	if leaseID != cs.boundLeaseID {
		s.mu.Unlock()
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrLeaseMismatch)
		return f, nil
	}
	if cs.invites != nil {
		if inv, ok := cs.invites[inviteID]; ok {
			if inv.expiryTimer != nil {
				inv.expiryTimer.Stop()
				inv.expiryTimer = nil
			}
			delete(cs.invites, inviteID)
			if inv.claimedDialer != nil {
				inv.claimedDialer.signalInviteConfirm(false)
				toClose = inv.claimedDialer
			}
		}
	}
	closedFrame, _ := EncodeCtrlInviteClosed(requestID, leaseID, inviteID, InviteCloseHostClosed)
	s.mu.Unlock()
	return closedFrame, toClose
}

func (s *Server) handleInviteClaimAck(cs *controlSession, requestID, leaseID, inviteID, routeID uint64, action byte) ([]byte, *peerSession) {
	var toReject *peerSession
	var resp []byte

	s.mu.Lock()
	now := s.cfg.Now()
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
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrNotBound)
		return f, nil
	}
	if leaseID != cs.boundLeaseID {
		s.mu.Unlock()
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrLeaseMismatch)
		return f, nil
	}
	inv := cs.invites[inviteID]
	if inv == nil || inv.leaseID != leaseID || inv.state != inviteClaimedPendingConfirm || inv.claimedRoute != routeID || inv.claimedDialer == nil {
		s.mu.Unlock()
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrInviteNotFound)
		return f, nil
	}
	if isExpiredAt(now, inv.expiresAt) {
		if inv.expiryTimer != nil {
			inv.expiryTimer.Stop()
			inv.expiryTimer = nil
		}
		delete(cs.invites, inviteID)
		inv.claimedDialer.signalInviteConfirm(false)
		toReject = inv.claimedDialer
		s.mu.Unlock()
		f, _ := EncodeCtrlError(requestID, leaseID, inviteID, CtrlErrInviteExpired)
		return f, toReject
	}
	if action == InviteClaimActionAccept {
		inv.state = inviteClaimedConfirmed
		inv.claimedDialer.inviteHostConfirmed.Store(true)
		inv.claimedDialer.signalInviteConfirm(true)
		s.mu.Unlock()
		return nil, nil
	}
	// Host rejected the claim: remove invite, terminate dialer, and confirm closure.
	if inv.expiryTimer != nil {
		inv.expiryTimer.Stop()
		inv.expiryTimer = nil
	}
	delete(cs.invites, inviteID)
	inv.claimedDialer.signalInviteConfirm(false)
	toReject = inv.claimedDialer
	resp, _ = EncodeCtrlInviteClosed(0, leaseID, inviteID, InviteCloseClaimRejected)
	s.mu.Unlock()
	return resp, toReject
}

func (s *Server) reserveInviteDialerLease(sess *peerSession, targetKey [32]byte, claimSecret [InviteSecretBytes]byte) (*controlSession, *managedInvite, error) {
	claimHash := HashInviteClaimSecret(claimSecret)

	findOpenInviteLocked := func(now time.Time) (*peerSession, *controlSession, *managedInvite, error) {
		if s.closed {
			return nil, nil, nil, errServerClosed
		}
		if !s.managedEnabled {
			return nil, nil, nil, errManagedUnsupported
		}
		if _, ok := s.managedHosts[targetKey]; !ok {
			return nil, nil, nil, errForbidden
		}
		targetListener := s.listeners[targetKey]
		if targetListener == nil || !targetListener.managedListener || !targetListener.ready.Load() {
			return nil, nil, nil, errForbidden
		}
		ctrl := targetListener.boundControl
		if ctrl == nil || ctrl.boundLeaseID != targetListener.leaseID || len(ctrl.invites) == 0 {
			return nil, nil, nil, errForbidden
		}
		for _, inv := range ctrl.invites {
			if inv.leaseID != targetListener.leaseID || inv.state != inviteOpen {
				continue
			}
			if isExpiredAt(now, inv.expiresAt) {
				continue
			}
			if subtle.ConstantTimeCompare(inv.claimHash[:], claimHash[:]) == 1 {
				if inv.hasTarget && inv.targetPeer != sess.key {
					// Wrong authenticated target peer: reject WITHOUT consuming invite!
					return nil, nil, nil, errForbidden
				}
				return targetListener, ctrl, inv, nil
			}
		}
		return nil, nil, nil, errForbidden
	}

	var expectedLeaseID uint64
	var expectedInviteRef *managedInvite
	if s.cfg.AllowRoute != nil {
		// Evaluate external AllowRoute strictly OUTSIDE s.mu, then re-verify exact
		// target lease, invite instance, open state, expiry, and operator authorization on re-lock.
		s.mu.RLock()
		targetListener, _, inv, err := findOpenInviteLocked(s.cfg.Now())
		if err == nil {
			expectedLeaseID = targetListener.leaseID
			expectedInviteRef = inv
		}
		s.mu.RUnlock()
		if err != nil {
			return nil, nil, err
		}
		if !s.cfg.AllowRoute(sess.key, targetKey) {
			return nil, nil, errForbidden
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	targetListener, ctrl, inv, err := findOpenInviteLocked(now)
	if err != nil {
		return nil, nil, err
	}
	if expectedLeaseID != 0 && (targetListener.leaseID != expectedLeaseID || inv != expectedInviteRef) {
		return nil, nil, errForbidden
	}
	if len(s.listeners)+len(s.ephemeral) >= s.cfg.MaxLivePeers {
		return nil, nil, errLivePeerCap
	}
	q := s.quotas[sess.key]
	if q != nil && q.sessions >= s.cfg.MaxSessionsPerPeer {
		return nil, nil, errPeerSessionCap
	}
	if q == nil {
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
	if s.nextRouteID == 0 || (s.nextRouteID&RouteIDInviteFlag) != 0 {
		q.sessions--
		if q.sessions == 0 {
			delete(s.quotas, sess.key)
		}
		return nil, nil, errLivePeerCap
	}
	sess.routeID = RouteIDInviteFlag | s.nextRouteID
	sess.scopedManaged = true
	sess.scopedTargetKey = targetKey
	sess.scopedTargetLeaseID = targetListener.leaseID
	sess.inviteManaged = true
	sess.inviteID = inv.inviteID
	sess.inviteExpiresAt = inv.expiresAt
	sess.inviteConfirmCh = make(chan bool, 1)

	// Single-use atomic consumption under s.mu.Lock(): concurrent racing claims cannot win.
	// Forwarding stays strictly blocked (`inviteHostConfirmed == false`) until Host sends
	// `0x25 CTRL_INVITE_CLAIM_ACK(accept)` confirming its isolated pairing route is installed
	// (NOT application user approval!).
	inv.state = inviteClaimedPendingConfirm
	inv.claimedDialer = sess
	inv.claimedRoute = sess.routeID

	s.ephemeral[sess.routeID] = sess
	s.sessionWG.Add(1)
	return ctrl, inv, nil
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
	if s.nextRouteID == 0 || (s.nextRouteID&RouteIDInviteFlag) != 0 {
		q.sessions--
		if q.sessions == 0 {
			delete(s.quotas, sess.key)
		}
		return errLivePeerCap
	}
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
