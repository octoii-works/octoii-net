package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func newTestPeer(t *testing.T) *testPeer {
	t.Helper()
	p := makeTestPeer(t, defaultCertOpts())
	return &p
}

func newTestServerCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, _ := makeServerCert(t)
	return cert
}

func sortKeys(keys [][32]byte) [][32]byte {
	out := make([][32]byte, len(keys))
	copy(out, keys)
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i][:], out[j][:]) < 0
	})
	return out
}

func dialControl(t *testing.T, ctx context.Context, srvURL string, p *testPeer) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "wss" + strings.TrimPrefix(srvURL, "https")
	return websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		Subprotocols:    []string{ControlSubprotocol},
		CompressionMode: websocket.CompressionDisabled,
		HTTPClient: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS13,
					InsecureSkipVerify: true,
					Certificates:       []tls.Certificate{p.cert},
				},
			},
		},
	})
}

func dialManagedWithHeaders(t *testing.T, ctx context.Context, srvURL string, p *testPeer, role string, extra http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "wss" + strings.TrimPrefix(srvURL, "https")
	hdr := make(http.Header)
	hdr.Set(RoleHeader, role)
	for k, vals := range extra {
		for _, v := range vals {
			hdr.Add(k, v)
		}
	}
	return websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		Subprotocols:    []string{Subprotocol},
		CompressionMode: websocket.CompressionDisabled,
		HTTPHeader:      hdr,
		HTTPClient: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS13,
					InsecureSkipVerify: true,
					Certificates:       []tls.Certificate{p.cert},
				},
			},
		},
	})
}

func connectManagedHost(t *testing.T, ctx context.Context, srvURL string, host *testPeer) (ctrlConn *websocket.Conn, listConn *websocket.Conn, leaseID uint64, maxContacts uint32) {
	t.Helper()
	var err error
	ctrlConn, _, err = dialControl(t, ctx, srvURL, host)
	if err != nil {
		t.Fatalf("dialControl failed: %v", err)
	}
	typ, helloRaw, err := ctrlConn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary {
		t.Fatalf("read CTRL_HELLO failed: typ=%v err=%v", typ, err)
	}
	flags, mc, nonce, err := DecodeCtrlHello(helloRaw)
	if err != nil {
		t.Fatalf("DecodeCtrlHello failed: %v", err)
	}
	if (flags & CapRequiredF1) != CapRequiredF1 {
		t.Fatalf("expected CapRequiredF1 flags, got 0x%x", flags)
	}
	maxContacts = mc

	hdr := make(http.Header)
	hdr.Set(ControlBindHeader, formatHex32Lower(nonce))
	listConn, _, err = dialManagedWithHeaders(t, ctx, srvURL, host, RoleListener, hdr)
	if err != nil {
		t.Fatalf("dial managed listener failed: %v", err)
	}
	typ, regRaw, err := listConn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary {
		t.Fatalf("read 0x01 REGISTERED failed: typ=%v err=%v", typ, err)
	}
	rid, err := DecodeRegistered(regRaw)
	if err != nil || rid != 0 {
		t.Fatalf("expected listener route_id=0, got rid=%d err=%v", rid, err)
	}
	typ, boundRaw, err := ctrlConn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary {
		t.Fatalf("read CTRL_BOUND failed: typ=%v err=%v", typ, err)
	}
	leaseID, err = DecodeCtrlBound(boundRaw)
	if err != nil || leaseID == 0 {
		t.Fatalf("DecodeCtrlBound failed: lease=%d err=%v", leaseID, err)
	}
	return ctrlConn, listConn, leaseID, maxContacts
}

var testReqCounter uint64 = 100

func nextTestReqID() uint64 {
	testReqCounter++
	return testReqCounter
}

func syncContactsExpectAck(t *testing.T, ctx context.Context, ctrlConn *websocket.Conn, leaseID, rev uint64, contacts [][32]byte) {
	t.Helper()
	sorted := sortKeys(contacts)
	reqID := nextTestReqID()
	frame, err := EncodeCtrlSyncContacts(reqID, leaseID, rev, sorted)
	if err != nil {
		t.Fatalf("EncodeCtrlSyncContacts failed: %v", err)
	}
	if err := ctrlConn.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("write CTRL_SYNC_CONTACTS failed: %v", err)
	}
	typ, resp, err := ctrlConn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary {
		t.Fatalf("read CTRL_SYNC_ACK failed: typ=%v err=%v", typ, err)
	}
	gotReq, gotLease, gotRev, gotCount, err := DecodeCtrlSyncAck(resp)
	if err != nil {
		t.Fatalf("DecodeCtrlSyncAck failed (raw=%x): %v", resp, err)
	}
	if gotReq != reqID || gotLease != leaseID || gotRev != rev || int(gotCount) != len(sorted) {
		t.Fatalf("unexpected ACK req=%d lease=%d rev=%d count=%d (want %d/%d/%d/%d)", gotReq, gotLease, gotRev, gotCount, reqID, leaseID, rev, len(sorted))
	}
}

func connectScopedDialer(t *testing.T, ctx context.Context, srvURL string, client, targetHost *testPeer) (*websocket.Conn, uint64) {
	t.Helper()
	hdr := make(http.Header)
	hdr.Set(TargetHeader, formatHex32Lower(targetHost.key))
	conn, resp, err := dialManagedWithHeaders(t, ctx, srvURL, client, RoleDialer, hdr)
	if err != nil {
		t.Fatalf("dial scoped dialer failed: %v", err)
	}
	if gotScope := resp.Header.Get(ScopeResponseHeader); gotScope != formatHex32Lower(targetHost.key) {
		t.Fatalf("expected %s=%s, got %q", ScopeResponseHeader, formatHex32Lower(targetHost.key), gotScope)
	}
	typ, regRaw, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary {
		t.Fatalf("read 0x01 REGISTERED failed: typ=%v err=%v", typ, err)
	}
	rid, err := DecodeRegistered(regRaw)
	if err != nil || rid == 0 {
		t.Fatalf("expected non-zero dialer route_id, got %d err=%v", rid, err)
	}
	return conn, rid
}

func TestControlGoldenVectors(t *testing.T) {
	// Exact shared golden vectors matching `src/transport/relay_control.zig`.
	var k1, k2, nonce [32]byte
	for i := 0; i < 32; i++ {
		k1[i] = byte(i)
		k2[i] = byte(0x10 + i)
		nonce[i] = byte(0xa0 + i)
	}

	// 1. 0x10 CTRL_HELLO (41 bytes)
	hello, err := EncodeCtrlHello(CapRequiredF1, DefaultMaxManagedContactsPerHost, nonce)
	if err != nil {
		t.Fatalf("EncodeCtrlHello: %v", err)
	}
	var expHello [41]byte
	expHello[0] = 0x10
	copy(expHello[1:5], []byte{0x00, 0x00, 0x00, 0x03})
	copy(expHello[5:9], []byte{0x00, 0x00, 0x00, 0x80})
	copy(expHello[9:41], nonce[:])
	if !bytes.Equal(hello, expHello[:]) {
		t.Fatalf("CTRL_HELLO vector mismatch:\ngot:  %x\nwant: %x", hello, expHello)
	}
	flags, mc, decNonce, err := DecodeCtrlHello(hello)
	if err != nil || flags != CapRequiredF1 || mc != 128 || decNonce != nonce {
		t.Fatalf("DecodeCtrlHello mismatch: flags=%x mc=%d err=%v", flags, mc, err)
	}

	// 2. 0x11 CTRL_BOUND (9 bytes)
	bound, err := EncodeCtrlBound(42)
	if err != nil {
		t.Fatalf("EncodeCtrlBound: %v", err)
	}
	expBound := []byte{0x11, 0, 0, 0, 0, 0, 0, 0, 0x2a}
	if !bytes.Equal(bound, expBound) {
		t.Fatalf("CTRL_BOUND mismatch: got %x want %x", bound, expBound)
	}
	if got, err := DecodeCtrlBound(bound); err != nil || got != 42 {
		t.Fatalf("DecodeCtrlBound: got=%d err=%v", got, err)
	}

	// 3. 0x12 CTRL_SYNC_CONTACTS empty (27 bytes): 12 | Q=9(8) | L=42(8) | V=7(8) | 0000
	sync0, err := EncodeCtrlSyncContacts(9, 42, 7, nil)
	if err != nil {
		t.Fatalf("EncodeCtrlSyncContacts(0): %v", err)
	}
	expSync0 := []byte{0x12, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x00, 0x00}
	if !bytes.Equal(sync0, expSync0) {
		t.Fatalf("CTRL_SYNC_CONTACTS(0) mismatch: got %x want %x", sync0, expSync0)
	}

	// 4. 0x12 CTRL_SYNC_CONTACTS 2 contacts (91 bytes): 12 | Q=9(8) | L=42(8) | V=7(8) | 0002 | K1(32) | K2(32)
	sync2, err := EncodeCtrlSyncContacts(9, 42, 7, [][32]byte{k1, k2})
	if err != nil {
		t.Fatalf("EncodeCtrlSyncContacts(2): %v", err)
	}
	expSync2 := make([]byte, 91)
	copy(expSync2[0:27], []byte{0x12, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x00, 0x02})
	copy(expSync2[27:59], k1[:])
	copy(expSync2[59:91], k2[:])
	if !bytes.Equal(sync2, expSync2) {
		t.Fatalf("CTRL_SYNC_CONTACTS(2) mismatch")
	}
	dq, dl, dr, dc, err := DecodeCtrlSyncContacts(sync2)
	if err != nil || dq != 9 || dl != 42 || dr != 7 || len(dc) != 2 || dc[0] != k1 || dc[1] != k2 {
		t.Fatalf("DecodeCtrlSyncContacts(2) mismatch: %v", err)
	}

	// 5. 0x13 CTRL_SYNC_ACK (27 bytes)
	ack, err := EncodeCtrlSyncAck(9, 42, 7, 2)
	if err != nil {
		t.Fatalf("EncodeCtrlSyncAck: %v", err)
	}
	expAck := []byte{0x13, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x00, 0x02}
	if !bytes.Equal(ack, expAck) {
		t.Fatalf("CTRL_SYNC_ACK mismatch: got %x want %x", ack, expAck)
	}

	// 6. 0x14 CTRL_ERROR (27 bytes, conflicting_revision = 0x0004)
	errF, err := EncodeCtrlError(9, 42, 7, CtrlErrConflictingRevision)
	if err != nil {
		t.Fatalf("EncodeCtrlError: %v", err)
	}
	expErr := []byte{0x14, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x00, 0x04}
	if !bytes.Equal(errF, expErr) {
		t.Fatalf("CTRL_ERROR mismatch: got %x want %x", errF, expErr)
	}

	// Negative codec checks: zero request_id, unsorted, duplicates, zero lease/rev, wrong opcodes.
	if _, err := EncodeCtrlSyncContacts(0, 42, 7, nil); err == nil {
		t.Fatal("expected zero request_id to fail")
	}
	if _, err := EncodeCtrlError(0, 42, 7, CtrlErrRateLimited); err == nil {
		t.Fatal("expected zero request_id in CTRL_ERROR to fail")
	}
	if _, err := EncodeCtrlSyncContacts(9, 42, 7, [][32]byte{k2, k1}); err == nil {
		t.Fatal("expected unsorted contacts to fail")
	}
	if _, err := EncodeCtrlSyncContacts(9, 42, 7, [][32]byte{k1, k1}); err == nil {
		t.Fatal("expected duplicate contacts to fail")
	}
	if _, _, _, _, err := DecodeCtrlSyncContacts(ack); err == nil {
		t.Fatal("expected wrong opcode to fail DecodeCtrlSyncContacts")
	}
}

func TestStaticOnlyRelayRejectsManagedExplicitly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	peerA := newTestPeer(t)
	peerB := newTestPeer(t)
	// Static-only Relay: AllowedPeers set, ManagedHosts empty.
	srv, err := NewWithConfig(Config{
		AllowedPeers: [][32]byte{peerA.key, peerB.key},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	// 1. Control subprotocol must fail with 501 Not Implemented (even for an AllowedPeer).
	if _, resp, err := dialControl(t, ctx, ts.URL, peerA); err == nil || resp == nil || resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 for control on static-only relay, got resp=%v err=%v", resp, err)
	}

	// 2. Scoped dialer header must fail with 501 (NEVER fall back to static!).
	hdr := make(http.Header)
	hdr.Set(TargetHeader, formatHex32Lower(peerB.key))
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, peerA, RoleDialer, hdr); err == nil || resp == nil || resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 for scoped dialer on static-only relay, got resp=%v err=%v", resp, err)
	}

	// 3. F2 invite-claim headers on static-only Relay:
	//    - malformed/missing-target returns 400 Bad Request
	//    - well-formed Target + InviteClaim returns 501 Not Implemented (NEVER static fallback).
	hdrInvBad := make(http.Header)
	hdrInvBad.Set(InviteClaimHeader, "deadbeef")
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, peerA, RoleDialer, hdrInvBad); err == nil || resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed/missing-target invite claim, got resp=%v err=%v", resp, err)
	}
	var secret32 [32]byte
	for i := range secret32 {
		secret32[i] = byte(0x50 + i)
	}
	hdrInv := make(http.Header)
	hdrInv.Set(TargetHeader, formatHex32Lower(peerB.key))
	hdrInv.Set(InviteClaimHeader, formatHex32Lower(secret32))
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, peerA, RoleDialer, hdrInv); err == nil || resp == nil || resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 for well-formed invite claim on static-only relay, got resp=%v err=%v", resp, err)
	}

	// 4. Static mode still works completely normally!
	lConn, _, err := dialManagedWithHeaders(t, ctx, ts.URL, peerB, RoleListener, nil)
	if err != nil {
		t.Fatalf("static listener failed: %v", err)
	}
	defer lConn.CloseNow()
	_, regB, _ := lConn.Read(ctx)
	if rid, err := DecodeRegistered(regB); err != nil || rid != 0 {
		t.Fatalf("static listener reg failed: %d %v", rid, err)
	}
}

func TestManagedContactsLifecycleAndSiblingContinuity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	host := newTestPeer(t)
	clientA := newTestPeer(t)
	clientB := newTestPeer(t)

	// Operator provisions ONLY the Host (zero static AllowedPeers!).
	srv, err := NewWithConfig(Config{
		ManagedHosts:              [][32]byte{host.key},
		MaxManagedContactsPerHost: 2,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	// Host cannot open an unbound static listener (not in static AllowedPeers).
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, host, RoleListener, nil); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unbound static listener by managed-only host, got resp=%v err=%v", resp, err)
	}

	// Start managed Host with ZERO contacts.
	ctrlConn, listConn, leaseID, maxContacts := connectManagedHost(t, ctx, ts.URL, host)
	defer ctrlConn.CloseNow()
	defer listConn.CloseNow()
	if maxContacts != 2 {
		t.Fatalf("expected maxContacts=2, got %d", maxContacts)
	}

	// Duplicate control channel must be rejected with 409 Conflict.
	if _, resp, err := dialControl(t, ctx, ts.URL, host); err == nil || resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate control channel, got resp=%v err=%v", resp, err)
	}

	// Client A cannot connect before Host completes initial contact sync (appliedRevision == 0 -> 503, zero routes allocated).
	hdrT := make(http.Header)
	hdrT.Set(TargetHeader, formatHex32Lower(host.key))
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrT); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for unsynchronized managed host (appliedRevision=0), got resp=%v err=%v", resp, err)
	}

	// Rev 1: grant [A].
	syncContactsExpectAck(t, ctx, ctrlConn, leaseID, 1, [][32]byte{clientA.key})

	// A cannot register as a listener (grant only permits scoped dialer!).
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleListener, nil); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for granted contact trying listener role, got resp=%v err=%v", resp, err)
	}

	// A connects as scoped dialer and exchanges packets with Host!
	connA, routeA := connectScopedDialer(t, ctx, ts.URL, clientA, host)
	defer connA.CloseNow()

	sendFrame, _ := EncodeSend(host.key, 0, []byte("hello-from-A"))
	if err := connA.Write(ctx, websocket.MessageBinary, sendFrame); err != nil {
		t.Fatalf("A write failed: %v", err)
	}
	_, deliv, err := listConn.Read(ctx)
	if err != nil {
		t.Fatalf("Host read failed: %v", err)
	}
	srcKey, srcRoute, pay, err := DecodeDeliver(deliv)
	if err != nil || srcKey != clientA.key || srcRoute != routeA || string(pay) != "hello-from-A" {
		t.Fatalf("unexpected deliver: src=%x route=%d pay=%q err=%v", srcKey, srcRoute, pay, err)
	}
	replyA, _ := EncodeSend(clientA.key, routeA, []byte("ack-to-A"))
	if err := listConn.Write(ctx, websocket.MessageBinary, replyA); err != nil {
		t.Fatalf("Host reply A failed: %v", err)
	}
	_, gotA, err := connA.Read(ctx)
	if err != nil {
		t.Fatalf("A read reply failed: %v", err)
	}
	if _, _, p, err := DecodeDeliver(gotA); err != nil || string(p) != "ack-to-A" {
		t.Fatalf("unexpected reply to A: %q err=%v", p, err)
	}

	// Rev 2: add B -> [A, B]; open TWO simultaneous dialers sharing identity B while A stays live!
	syncContactsExpectAck(t, ctx, ctrlConn, leaseID, 2, [][32]byte{clientA.key, clientB.key})
	connB1, routeB1 := connectScopedDialer(t, ctx, ts.URL, clientB, host)
	defer connB1.CloseNow()
	connB2, routeB2 := connectScopedDialer(t, ctx, ts.URL, clientB, host)
	defer connB2.CloseNow()
	if routeB1 == routeB2 {
		t.Fatalf("expected distinct route IDs for simultaneous same-identity dialers, got %d", routeB1)
	}

	for _, pair := range []struct {
		c   *websocket.Conn
		rid uint64
		msg string
	}{
		{connB1, routeB1, "from-B1"},
		{connB2, routeB2, "from-B2"},
	} {
		sf, _ := EncodeSend(host.key, 0, []byte(pair.msg))
		if err := pair.c.Write(ctx, websocket.MessageBinary, sf); err != nil {
			t.Fatalf("%s write: %v", pair.msg, err)
		}
		_, df, err := listConn.Read(ctx)
		if err != nil {
			t.Fatalf("host read %s: %v", pair.msg, err)
		}
		sk, sr, pp, err := DecodeDeliver(df)
		if err != nil || sk != clientB.key || sr != pair.rid || string(pp) != pair.msg {
			t.Fatalf("bad deliver for %s: %v %d %q", pair.msg, err, sr, pp)
		}
	}

	// Rev 3: remove A -> [B]. A MUST be terminated & rejected immediately; BOTH B1 & B2 keep streaming!
	syncContactsExpectAck(t, ctx, ctrlConn, leaseID, 3, [][32]byte{clientB.key})

	// A's existing dialer must close promptly!
	readACtx, readACancel := context.WithTimeout(ctx, 2*time.Second)
	_, _, aErr := connA.Read(readACtx)
	readACancel()
	if aErr == nil {
		t.Fatal("expected removed contact A dialer to be terminated")
	}
	// A cannot re-register!
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrT); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for removed contact A re-dial, got resp=%v err=%v", resp, err)
	}

	// Both B1 and B2 MUST continue bidirectional traffic completely uninterrupted!
	for _, pair := range []struct {
		c   *websocket.Conn
		rid uint64
		msg string
	}{
		{connB1, routeB1, "B1-after-A-removed"},
		{connB2, routeB2, "B2-after-A-removed"},
	} {
		rf, _ := EncodeSend(clientB.key, pair.rid, []byte(pair.msg))
		if err := listConn.Write(ctx, websocket.MessageBinary, rf); err != nil {
			t.Fatalf("host->%s failed: %v", pair.msg, err)
		}
		_, gotB, err := pair.c.Read(ctx)
		if err != nil {
			t.Fatalf("%s read failed after A removed: %v", pair.msg, err)
		}
		if _, _, p, err := DecodeDeliver(gotB); err != nil || string(p) != pair.msg {
			t.Fatalf("unexpected %s payload: %q err=%v", pair.msg, p, err)
		}
	}

	// Rev 4: empty snapshot [] clears remaining grants and terminates B1 & B2.
	syncContactsExpectAck(t, ctx, ctrlConn, leaseID, 4, nil)
	for _, c := range []*websocket.Conn{connB1, connB2} {
		rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
		_, _, err := c.Read(rctx)
		rcancel()
		if err == nil {
			t.Fatal("expected B dialer to close after empty snapshot")
		}
	}
}

func TestManagedIsolationTwoHostsStaticPeerAndErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	host1 := newTestPeer(t)
	host2 := newTestPeer(t)
	staticPeer := newTestPeer(t)
	clientA := newTestPeer(t)
	extraPeer := newTestPeer(t)

	srv, err := NewWithConfig(Config{
		AllowedPeers:              [][32]byte{staticPeer.key},
		ManagedHosts:              [][32]byte{host1.key, host2.key},
		MaxManagedContactsPerHost: 1,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	// Check CtrlErrNotBound before listener binds.
	ctrlPre, _, err := dialControl(t, ctx, ts.URL, host1)
	if err != nil {
		t.Fatalf("dialControl pre: %v", err)
	}
	_, helloRaw, _ := ctrlPre.Read(ctx)
	_, _, nonce1, _ := DecodeCtrlHello(helloRaw)

	preSync, _ := EncodeCtrlSyncContacts(501, 1, 1, nil)
	_ = ctrlPre.Write(ctx, websocket.MessageBinary, preSync)
	_, errRaw, err := ctrlPre.Read(ctx)
	if err != nil {
		t.Fatalf("read CtrlErrNotBound: %v", err)
	}
	if reqID, _, _, code, err := DecodeCtrlError(errRaw); err != nil || reqID != 501 || code != CtrlErrNotBound {
		t.Fatalf("expected CtrlErrNotBound(req=501), got req=%d code=%d err=%v", reqID, code, err)
	}

	// Host2 cannot steal Host1's binding nonce!
	hdrSteal := make(http.Header)
	hdrSteal.Set(ControlBindHeader, formatHex32Lower(nonce1))
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, host2, RoleListener, hdrSteal); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-host nonce theft, got resp=%v err=%v", resp, err)
	}

	// Bind Host1 properly using nonce1.
	list1, _, err := dialManagedWithHeaders(t, ctx, ts.URL, host1, RoleListener, hdrSteal)
	if err != nil {
		t.Fatalf("bind host1 failed: %v", err)
	}
	defer ctrlPre.CloseNow()
	defer list1.CloseNow()
	_, _, _ = list1.Read(ctx) // 0x01
	_, bound1Raw, _ := ctrlPre.Read(ctx)
	lease1, err := DecodeCtrlBound(bound1Raw)
	if err != nil || lease1 == 0 {
		t.Fatalf("bound1 failed: %v", err)
	}

	// Nonce1 is single-use and cannot be reused even by Host1.
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, host1, RoleListener, hdrSteal); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for reused nonce, got resp=%v err=%v", resp, err)
	}

	// Bind Host2 (0 contacts).
	ctrl2, list2, lease2, _ := connectManagedHost(t, ctx, ts.URL, host2)
	defer ctrl2.CloseNow()
	defer list2.CloseNow()

	// Test structured control errors on Host1 (every error strictly echoes exact request_id):
	// (a) Wrong lease ID -> CtrlErrLeaseMismatch
	badLease, _ := EncodeCtrlSyncContacts(502, lease1+999, 1, nil)
	_ = ctrlPre.Write(ctx, websocket.MessageBinary, badLease)
	_, er, _ := ctrlPre.Read(ctx)
	if reqID, l, r, code, err := DecodeCtrlError(er); err != nil || reqID != 502 || l != lease1+999 || r != 1 || code != CtrlErrLeaseMismatch {
		t.Fatalf("expected CtrlErrLeaseMismatch(req=502), got req=%d l=%d r=%d code=%d err=%v", reqID, l, r, code, err)
	}
	// (b) Quota exceeded (> 1) -> CtrlErrQuotaExceeded
	overQuota, _ := EncodeCtrlSyncContacts(503, lease1, 1, sortKeys([][32]byte{clientA.key, extraPeer.key}))
	_ = ctrlPre.Write(ctx, websocket.MessageBinary, overQuota)
	_, er, _ = ctrlPre.Read(ctx)
	if reqID, _, _, code, err := DecodeCtrlError(er); err != nil || reqID != 503 || code != CtrlErrQuotaExceeded {
		t.Fatalf("expected CtrlErrQuotaExceeded(req=503), got req=%d code=%d err=%v", reqID, code, err)
	}
	// (c) Self-contact -> CtrlErrInvalidContact
	selfSync, _ := EncodeCtrlSyncContacts(504, lease1, 1, [][32]byte{host1.key})
	_ = ctrlPre.Write(ctx, websocket.MessageBinary, selfSync)
	_, er, _ = ctrlPre.Read(ctx)
	if reqID, _, _, code, err := DecodeCtrlError(er); err != nil || reqID != 504 || code != CtrlErrInvalidContact {
		t.Fatalf("expected CtrlErrInvalidContact(req=504), got req=%d code=%d err=%v", reqID, code, err)
	}

	// Grant clientA on Host1 at rev 2.
	syncContactsExpectAck(t, ctx, ctrlPre, lease1, 2, [][32]byte{clientA.key})
	// Idempotent same rev + same content -> ACK!
	syncContactsExpectAck(t, ctx, ctrlPre, lease1, 2, [][32]byte{clientA.key})
	// Conflicting same rev + different content -> CtrlErrConflictingRevision!
	confSync, _ := EncodeCtrlSyncContacts(505, lease1, 2, [][32]byte{extraPeer.key})
	_ = ctrlPre.Write(ctx, websocket.MessageBinary, confSync)
	_, er, _ = ctrlPre.Read(ctx)
	if reqID, _, _, code, err := DecodeCtrlError(er); err != nil || reqID != 505 || code != CtrlErrConflictingRevision {
		t.Fatalf("expected CtrlErrConflictingRevision(req=505), got req=%d code=%d err=%v", reqID, code, err)
	}
	// Stale revision -> CtrlErrStaleRevision!
	staleSync, _ := EncodeCtrlSyncContacts(506, lease1, 1, nil)
	_ = ctrlPre.Write(ctx, websocket.MessageBinary, staleSync)
	_, er, _ = ctrlPre.Read(ctx)
	if reqID, _, _, code, err := DecodeCtrlError(er); err != nil || reqID != 506 || code != CtrlErrStaleRevision {
		t.Fatalf("expected CtrlErrStaleRevision(req=506), got req=%d code=%d err=%v", reqID, code, err)
	}

	// Before Host2 syncs (appliedRevision == 0), targeting Host2 yields 503; once Host2
	// confirms an empty contact table (rev 1, 0 contacts), Client A granted on Host1 MUST get 403!
	hdrH2 := make(http.Header)
	hdrH2.Set(TargetHeader, formatHex32Lower(host2.key))
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrH2); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for unsynchronized Host2 before sync, got resp=%v err=%v", resp, err)
	}
	syncContactsExpectAck(t, ctx, ctrl2, lease2, 1, nil)
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrH2); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for A targeting synchronized empty Host2, got resp=%v err=%v", resp, err)
	}

	// Connect A to Host1 and StaticPeer as static listener.
	connA, routeA := connectScopedDialer(t, ctx, ts.URL, clientA, host1)
	defer connA.CloseNow()
	staticConn, _, err := dialManagedWithHeaders(t, ctx, ts.URL, staticPeer, RoleListener, nil)
	if err != nil {
		t.Fatalf("static peer listener failed: %v", err)
	}
	defer staticConn.CloseNow()
	_, _, _ = staticConn.Read(ctx) // 0x01

	// A tries to send to Host2 -> MUST get 0x04 PEER_UNAVAILABLE!
	badAtoH2, _ := EncodeSend(host2.key, 0, []byte("cross-host"))
	_ = connA.Write(ctx, websocket.MessageBinary, badAtoH2)
	_, u1, err := connA.Read(ctx)
	if err != nil {
		t.Fatalf("read unavail A->H2: %v", err)
	}
	if dk, dr, err := DecodeUnavailable(u1); err != nil || dk != host2.key || dr != 0 {
		t.Fatalf("expected 0x04 for A->H2, got %x %d %v", dk, dr, err)
	}

	// A tries to send to StaticPeer -> MUST get 0x04 PEER_UNAVAILABLE!
	badAtoS, _ := EncodeSend(staticPeer.key, 0, []byte("to-static"))
	_ = connA.Write(ctx, websocket.MessageBinary, badAtoS)
	_, u2, _ := connA.Read(ctx)
	if dk, _, err := DecodeUnavailable(u2); err != nil || dk != staticPeer.key {
		t.Fatalf("expected 0x04 for A->Static, got %x %v", dk, err)
	}

	// StaticPeer tries to reach managed Host1 WITHOUT being in Host1's contact table -> MUST get 0x04!
	badStoH1, _ := EncodeSend(host1.key, 0, []byte("static-bypass"))
	_ = staticConn.Write(ctx, websocket.MessageBinary, badStoH1)
	_, u3, _ := staticConn.Read(ctx)
	if dk, _, err := DecodeUnavailable(u3); err != nil || dk != host1.key {
		t.Fatalf("expected 0x04 for Static->managed Host1 bypass, got %x %v", dk, err)
	}

	// Managed-only Host1 tries to send to Host2 -> MUST get 0x04 (Host gets NO global permission)!
	badH1toH2, _ := EncodeSend(host2.key, 0, []byte("host-to-host"))
	_ = list1.Write(ctx, websocket.MessageBinary, badH1toH2)
	_, u4, _ := list1.Read(ctx)
	if dk, _, err := DecodeUnavailable(u4); err != nil || dk != host2.key {
		t.Fatalf("expected 0x04 for H1->H2, got %x %v", dk, err)
	}

	// Host2 tries to send directly to A's routeID -> MUST get 0x04!
	badH2toA, _ := EncodeSend(clientA.key, routeA, []byte("h2-hijack-A"))
	_ = list2.Write(ctx, websocket.MessageBinary, badH2toA)
	_, u5, _ := list2.Read(ctx)
	if dk, dr, err := DecodeUnavailable(u5); err != nil || dk != clientA.key || dr != routeA {
		t.Fatalf("expected 0x04 for H2->A(routeA), got %x %d %v", dk, dr, err)
	}

	// Control loss on Host1 MUST clear grants, close A's dialer, close Host1's listener,
	// and a subsequent Host1 reconnect MUST start with an EMPTY contact table!
	_ = ctrlPre.Close(websocket.StatusNormalClosure, "control drop")
	rctx1, rcan1 := context.WithTimeout(ctx, 2*time.Second)
	_, _, aDropErr := connA.Read(rctx1)
	rcan1()
	if aDropErr == nil {
		t.Fatal("expected A dialer to terminate on Host1 control loss")
	}
	rctx2, rcan2 := context.WithTimeout(ctx, 2*time.Second)
	_, _, lDropErr := list1.Read(rctx2)
	rcan2()
	if lDropErr == nil {
		t.Fatal("expected Host1 listener to terminate on Host1 control loss")
	}

	// Wait briefly for releaseLease cleanup, then reconnect Host1 on generation 2.
	deadline := time.Now().Add(2 * time.Second)
	for srv.LivePeers() > 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ctrl1Gen2, list1Gen2, lease1Gen2, _ := connectManagedHost(t, ctx, ts.URL, host1)
	defer ctrl1Gen2.CloseNow()
	defer list1Gen2.CloseNow()
	if lease1Gen2 == lease1 {
		t.Fatalf("expected new lease ID on gen 2, got same %d", lease1Gen2)
	}
	// New generation starts unsynchronized (appliedRevision == 0) -> A receives retryable 503
	// with zero routes allocated until Host1 reconciles its contact table!
	hdrH1 := make(http.Header)
	hdrH1.Set(TargetHeader, formatHex32Lower(host1.key))
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrH1); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on fresh unsynchronized gen-2 listener before sync, got resp=%v err=%v", resp, err)
	}

	// Re-sync rev 2 on gen 2, then test Operator Withdrawal (`RevokeManagedHost`)!
	syncContactsExpectAck(t, ctx, ctrl1Gen2, lease1Gen2, 2, [][32]byte{clientA.key})
	connA2, _ := connectScopedDialer(t, ctx, ts.URL, clientA, host1)
	defer connA2.CloseNow()

	srv.RevokeManagedHost(host1.key)
	for _, c := range []*websocket.Conn{connA2, ctrl1Gen2, list1Gen2} {
		wctx, wcan := context.WithTimeout(ctx, 2*time.Second)
		_, _, err := c.Read(wctx)
		wcan()
		if err == nil {
			t.Fatal("expected immediate teardown after operator RevokeManagedHost")
		}
	}
	if _, resp, err := dialControl(t, ctx, ts.URL, host1); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked host re-connect, got resp=%v err=%v", resp, err)
	}
	_ = ed25519.PublicKeySize // keep ed25519 reference clean if needed
}

func TestControlRateLimitAttributedToExactRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	host := newTestPeer(t)
	clientA := newTestPeer(t)

	now := time.Now()
	var nowMu = make(chan struct{}, 1)
	nowMu <- struct{}{}
	getNow := func() time.Time {
		<-nowMu
		v := now
		nowMu <- struct{}{}
		return v
	}
	advance := func(d time.Duration) {
		<-nowMu
		now = now.Add(d)
		nowMu <- struct{}{}
	}

	srv, err := NewWithConfig(Config{
		ManagedHosts:             [][32]byte{host.key},
		MaxControlMsgRatePerHost: 1, // burst=1, rate=1/sec
		Now:                      getNow,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	ctrlConn, listConn, leaseID, _ := connectManagedHost(t, ctx, ts.URL, host)
	defer ctrlConn.CloseNow()
	defer listConn.CloseNow()

	// Request 701 consumes the sole burst token -> ACK echoes exact req=701!
	f1, err := EncodeCtrlSyncContacts(701, leaseID, 1, [][32]byte{clientA.key})
	if err != nil {
		t.Fatalf("encode f1: %v", err)
	}
	if err := ctrlConn.Write(ctx, websocket.MessageBinary, f1); err != nil {
		t.Fatalf("write f1: %v", err)
	}
	_, r1, err := ctrlConn.Read(ctx)
	if err != nil {
		t.Fatalf("read r1: %v", err)
	}
	if reqID, l, rev, cnt, err := DecodeCtrlSyncAck(r1); err != nil || reqID != 701 || l != leaseID || rev != 1 || cnt != 1 {
		t.Fatalf("expected ACK(701, %d, 1, 1), got (%d, %d, %d, %d) err=%v", leaseID, reqID, l, rev, cnt, err)
	}

	// Request 702 arrives immediately with 0 tokens -> MUST return CtrlErrRateLimited
	// carrying the EXACT (req=702, lease=leaseID, rev=2), NEVER (0, 0)!
	f2, err := EncodeCtrlSyncContacts(702, leaseID, 2, nil)
	if err != nil {
		t.Fatalf("encode f2: %v", err)
	}
	if err := ctrlConn.Write(ctx, websocket.MessageBinary, f2); err != nil {
		t.Fatalf("write f2: %v", err)
	}
	_, r2, err := ctrlConn.Read(ctx)
	if err != nil {
		t.Fatalf("read r2: %v", err)
	}
	if reqID, l, rev, code, err := DecodeCtrlError(r2); err != nil || reqID != 702 || l != leaseID || rev != 2 || code != CtrlErrRateLimited {
		t.Fatalf("expected CtrlErrRateLimited(702, %d, 2), got (%d, %d, %d, code=%d) err=%v", leaseID, reqID, l, rev, code, err)
	}

	// Advance clock by 2s and retry rev 2 with fresh req=703 -> succeeds with ACK(703)!
	advance(2 * time.Second)
	f3, err := EncodeCtrlSyncContacts(703, leaseID, 2, nil)
	if err != nil {
		t.Fatalf("encode f3: %v", err)
	}
	if err := ctrlConn.Write(ctx, websocket.MessageBinary, f3); err != nil {
		t.Fatalf("write f3: %v", err)
	}
	_, r3, err := ctrlConn.Read(ctx)
	if err != nil {
		t.Fatalf("read r3: %v", err)
	}
	if reqID, l, rev, cnt, err := DecodeCtrlSyncAck(r3); err != nil || reqID != 703 || l != leaseID || rev != 2 || cnt != 0 {
		t.Fatalf("expected ACK(703, %d, 2, 0), got (%d, %d, %d, %d) err=%v", leaseID, reqID, l, rev, cnt, err)
	}
}

func TestManagedHostRecoveryWindow503Vs403(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	host := newTestPeer(t)
	unknownTarget := newTestPeer(t)
	clientA := newTestPeer(t)
	clientB := newTestPeer(t)

	srv, err := NewWithConfig(Config{
		ManagedHosts:              [][32]byte{host.key},
		MaxManagedContactsPerHost: 4,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	hdrHost := make(http.Header)
	hdrHost.Set(TargetHeader, formatHex32Lower(host.key))
	hdrUnknown := make(http.Header)
	hdrUnknown.Set(TargetHeader, formatHex32Lower(unknownTarget.key))

	// 1. Unknown target MUST return 403 Forbidden (never 503).
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrUnknown); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown target, got resp=%v err=%v", resp, err)
	}

	// 2. Configured managed Host temporarily offline (no listener) -> 503 Service Unavailable, zero sessions allocated.
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrHost); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for offline configured managed host, got resp=%v err=%v", resp, err)
	}
	if srv.LiveSessions() != 0 {
		t.Fatalf("expected 0 live sessions after 503, got %d", srv.LiveSessions())
	}

	// 3. Managed Host control open, listener NOT yet bound -> 503 Service Unavailable.
	ctrlConn, _, err := dialControl(t, ctx, ts.URL, host)
	if err != nil {
		t.Fatalf("dialControl: %v", err)
	}
	defer ctrlConn.CloseNow()
	_, helloRaw, err := ctrlConn.Read(ctx)
	if err != nil {
		t.Fatalf("read CTRL_HELLO: %v", err)
	}
	_, _, nonce, err := DecodeCtrlHello(helloRaw)
	if err != nil {
		t.Fatalf("DecodeCtrlHello: %v", err)
	}
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrHost); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while host listener unbound, got resp=%v err=%v", resp, err)
	}

	// 4. Listener bound, appliedRevision == 0 -> 503 Service Unavailable.
	hdrBind := make(http.Header)
	hdrBind.Set(ControlBindHeader, formatHex32Lower(nonce))
	listConn, _, err := dialManagedWithHeaders(t, ctx, ts.URL, host, RoleListener, hdrBind)
	if err != nil {
		t.Fatalf("bind listener: %v", err)
	}
	defer listConn.CloseNow()
	_, _, _ = listConn.Read(ctx) // 0x01 REGISTERED
	_, boundRaw, err := ctrlConn.Read(ctx)
	if err != nil {
		t.Fatalf("read CTRL_BOUND: %v", err)
	}
	leaseID, err := DecodeCtrlBound(boundRaw)
	if err != nil {
		t.Fatalf("DecodeCtrlBound: %v", err)
	}
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrHost); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while appliedRevision==0, got resp=%v err=%v", resp, err)
	}

	// 5. Host confirms an empty contact table (rev 1, 0 contacts) -> 403 Forbidden!
	syncContactsExpectAck(t, ctx, ctrlConn, leaseID, 1, nil)
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrHost); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 once host confirmed empty contact table, got resp=%v err=%v", resp, err)
	}

	// 6. Host grants A (rev 2 [A]) -> A gets 101, ungranted B gets 403!
	syncContactsExpectAck(t, ctx, ctrlConn, leaseID, 2, [][32]byte{clientA.key})
	connA, _ := connectScopedDialer(t, ctx, ts.URL, clientA, host)
	defer connA.CloseNow()
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientB, RoleDialer, hdrHost); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ungranted B on synced host, got resp=%v err=%v", resp, err)
	}

	// 7. Operator revokes managed Host -> even with no listener, targeting revoked Host MUST return 403 (NEVER 503)!
	srv.RevokeManagedHost(host.key)
	_, _, _ = connA.Read(ctx)
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrHost); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after operator RevokeManagedHost, got resp=%v err=%v", resp, err)
	}
}

func TestScopedDialerAllowRouteOutsideLockAndRecheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	host1 := newTestPeer(t)
	host2 := newTestPeer(t)
	clientA := newTestPeer(t)
	clientB := newTestPeer(t)

	var srv *Server
	var gateMu sync.Mutex
	var entered chan struct{}
	var release chan struct{}
	var gateTarget [32]byte

	srv, err := NewWithConfig(Config{
		ManagedHosts:              [][32]byte{host1.key, host2.key},
		MaxManagedContactsPerHost: 4,
		AllowRoute: func(src, dst [32]byte) bool {
			// Re-entrantly inspect Server state (acquires s.mu.RLock) to prove AllowRoute
			// never executes while Server.mu is exclusively held!
			_ = srv.LivePeers()
			gateMu.Lock()
			e := entered
			r := release
			tKey := gateTarget
			gateMu.Unlock()
			if e != nil && src == clientA.key && dst == tKey {
				select {
				case e <- struct{}{}:
				default:
				}
				<-r
			}
			return true
		},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	ctrl1, list1, lease1, _ := connectManagedHost(t, ctx, ts.URL, host1)
	defer ctrl1.CloseNow()
	defer list1.CloseNow()
	syncContactsExpectAck(t, ctx, ctrl1, lease1, 1, [][32]byte{clientA.key})

	armGate := func(target [32]byte) (chan struct{}, chan struct{}) {
		e := make(chan struct{}, 1)
		r := make(chan struct{})
		gateMu.Lock()
		entered = e
		release = r
		gateTarget = target
		gateMu.Unlock()
		return e, r
	}
	clearGate := func() {
		gateMu.Lock()
		entered = nil
		release = nil
		gateTarget = [32]byte{}
		gateMu.Unlock()
	}

	hdrH1 := make(http.Header)
	hdrH1.Set(TargetHeader, formatHex32Lower(host1.key))

	// 1. Slow AllowRoute(A, H1) MUST NOT block unrelated Host2 registration, sync, or B<->H2 traffic;
	//    meanwhile H1 removes A before AllowRoute returns -> re-lock MUST reject with 403!
	e1, r1 := armGate(host1.key)
	type dialRes struct {
		conn *websocket.Conn
		resp *http.Response
		err  error
	}
	resCh1 := make(chan dialRes, 1)
	go func() {
		c, resp, dErr := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrH1)
		resCh1 <- dialRes{c, resp, dErr}
	}()
	<-e1

	// While A's AllowRoute is blocked, Host2 attaches, syncs [B], and B connects & echoes freely!
	ctrl2, list2, lease2, _ := connectManagedHost(t, ctx, ts.URL, host2)
	defer ctrl2.CloseNow()
	defer list2.CloseNow()
	syncContactsExpectAck(t, ctx, ctrl2, lease2, 1, [][32]byte{clientB.key})
	connB, _ := connectScopedDialer(t, ctx, ts.URL, clientB, host2)
	defer connB.CloseNow()

	// Remove A from Host1's contacts while A is STILL inside AllowRoute!
	syncContactsExpectAck(t, ctx, ctrl1, lease1, 2, nil)
	clearGate()
	close(r1)

	d1 := <-resCh1
	if d1.conn != nil {
		d1.conn.CloseNow()
	}
	if d1.err == nil || d1.resp == nil || d1.resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when contact removed during slow AllowRoute, got resp=%v err=%v", d1.resp, d1.err)
	}

	// 2. Host1 re-grants A, then rotates listener lease while A is inside AllowRoute ->
	//    Phase 2 MUST detect lease mismatch (`targetListener.leaseID != expectedLeaseID`) and return 503!
	syncContactsExpectAck(t, ctx, ctrl1, lease1, 3, [][32]byte{clientA.key})
	e2, r2 := armGate(host1.key)
	resCh2 := make(chan dialRes, 1)
	go func() {
		c, resp, dErr := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrH1)
		resCh2 <- dialRes{c, resp, dErr}
	}()
	<-e2

	// Close Host1's old lease and re-bind a fresh lease + re-grant A while AllowRoute is paused.
	_ = ctrl1.Close(websocket.StatusNormalClosure, "rotate")
	_ = list1.Close(websocket.StatusNormalClosure, "rotate")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.RLock()
		_, hasL := srv.listeners[host1.key]
		_, hasC := srv.controls[host1.key]
		srv.mu.RUnlock()
		if !hasL && !hasC {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	ctrl1New, list1New, lease1New, _ := connectManagedHost(t, ctx, ts.URL, host1)
	defer ctrl1New.CloseNow()
	defer list1New.CloseNow()
	if lease1New == lease1 {
		t.Fatalf("expected rotated lease ID, got same %d", lease1New)
	}
	syncContactsExpectAck(t, ctx, ctrl1New, lease1New, 1, [][32]byte{clientA.key})
	clearGate()
	close(r2)

	d2 := <-resCh2
	if d2.conn != nil {
		d2.conn.CloseNow()
	}
	if d2.err == nil || d2.resp == nil || d2.resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when target lease rotated during slow AllowRoute, got resp=%v err=%v", d2.resp, d2.err)
	}

	// 3. Operator revokes Host1 while A is inside AllowRoute -> Phase 2 MUST reject with 403!
	e3, r3 := armGate(host1.key)
	resCh3 := make(chan dialRes, 1)
	go func() {
		c, resp, dErr := dialManagedWithHeaders(t, ctx, ts.URL, clientA, RoleDialer, hdrH1)
		resCh3 <- dialRes{c, resp, dErr}
	}()
	<-e3

	srv.RevokeManagedHost(host1.key)
	clearGate()
	close(r3)

	d3 := <-resCh3
	if d3.conn != nil {
		d3.conn.CloseNow()
	}
	if d3.err == nil || d3.resp == nil || d3.resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when operator revoked host during slow AllowRoute, got resp=%v err=%v", d3.resp, d3.err)
	}
}

func TestControlGoldenVectorsF2(t *testing.T) {
	var secret, k1 [32]byte
	for i := 0; i < 32; i++ {
		secret[i] = byte(0xc0 + i)
		k1[i] = byte(i)
	}
	claimHash := HashInviteClaimSecret(secret)
	if isAllZero32(claimHash) {
		t.Fatal("expected non-zero claim hash")
	}

	// 1. 0x20 CTRL_OPEN_INVITE untargeted (62 bytes): 20 | Q=11 | L=42 | I=5 | ttl=30000 | flags=00 | hash(32)
	openWire, err := EncodeCtrlOpenInvite(11, 42, 5, 30_000, claimHash, nil)
	if err != nil {
		t.Fatalf("EncodeCtrlOpenInvite untargeted: %v", err)
	}
	expOpenHdr := []byte{
		0x20,
		0, 0, 0, 0, 0, 0, 0, 0x0b,
		0, 0, 0, 0, 0, 0, 0, 0x2a,
		0, 0, 0, 0, 0, 0, 0, 0x05,
		0x00, 0x00, 0x75, 0x30,
		0x00,
	}
	if len(openWire) != 62 || !bytes.Equal(openWire[:30], expOpenHdr) || !bytes.Equal(openWire[30:62], claimHash[:]) {
		t.Fatalf("untargeted 0x20 mismatch: len=%d got=%x", len(openWire), openWire)
	}
	q, l, invID, ttl, gotHash, gotTargetPtr, err := DecodeCtrlOpenInvite(openWire)
	if err != nil || q != 11 || l != 42 || invID != 5 || ttl != 30_000 || gotHash != claimHash || gotTargetPtr != nil {
		t.Fatalf("DecodeCtrlOpenInvite untargeted failed: %d %d %d %d %v %v", q, l, invID, ttl, gotTargetPtr, err)
	}

	// 2. 0x20 CTRL_OPEN_INVITE targeted repair (94 bytes): flags=01 | hash(32) | K1(32)
	openTWire, err := EncodeCtrlOpenInvite(12, 42, 6, 15_000, claimHash, &k1)
	if err != nil {
		t.Fatalf("EncodeCtrlOpenInvite targeted: %v", err)
	}
	if len(openTWire) != 94 || openTWire[29] != InviteFlagTargetedRepair || !bytes.Equal(openTWire[62:94], k1[:]) {
		t.Fatalf("targeted 0x20 mismatch: len=%d flag=%x", len(openTWire), openTWire[29])
	}
	_, _, _, _, _, gotTargetPtr, err = DecodeCtrlOpenInvite(openTWire)
	if err != nil || gotTargetPtr == nil || *gotTargetPtr != k1 {
		t.Fatalf("DecodeCtrlOpenInvite targeted failed: %v %v", gotTargetPtr, err)
	}

	// 3. 0x21 CTRL_INVITE_ACK (29 bytes)
	iack, err := EncodeCtrlInviteAck(11, 42, 5, 30_000)
	if err != nil {
		t.Fatalf("EncodeCtrlInviteAck: %v", err)
	}
	expIack := []byte{
		0x21,
		0, 0, 0, 0, 0, 0, 0, 0x0b,
		0, 0, 0, 0, 0, 0, 0, 0x2a,
		0, 0, 0, 0, 0, 0, 0, 0x05,
		0x00, 0x00, 0x75, 0x30,
	}
	if !bytes.Equal(iack, expIack) {
		t.Fatalf("0x21 mismatch: got=%x want=%x", iack, expIack)
	}
	if q, l, invID, ttl, err = DecodeCtrlInviteAck(iack); err != nil || q != 11 || l != 42 || invID != 5 || ttl != 30_000 {
		t.Fatalf("DecodeCtrlInviteAck failed: %v", err)
	}

	// 4. 0x22 CTRL_CLOSE_INVITE (25 bytes)
	closeWire, err := EncodeCtrlCloseInvite(13, 42, 5)
	if err != nil {
		t.Fatalf("EncodeCtrlCloseInvite: %v", err)
	}
	expClose := []byte{
		0x22,
		0, 0, 0, 0, 0, 0, 0, 0x0d,
		0, 0, 0, 0, 0, 0, 0, 0x2a,
		0, 0, 0, 0, 0, 0, 0, 0x05,
	}
	if !bytes.Equal(closeWire, expClose) {
		t.Fatalf("0x22 mismatch: got=%x want=%x", closeWire, expClose)
	}
	if q, l, invID, err := DecodeCtrlCloseInvite(closeWire); err != nil || q != 13 || l != 42 || invID != 5 {
		t.Fatalf("DecodeCtrlCloseInvite failed: %v", err)
	}

	// 5. 0x23 CTRL_INVITE_CLOSED (27 bytes)
	closedWire, err := EncodeCtrlInviteClosed(13, 42, 5, InviteCloseHostClosed)
	if err != nil {
		t.Fatalf("EncodeCtrlInviteClosed: %v", err)
	}
	expClosed := []byte{
		0x23,
		0, 0, 0, 0, 0, 0, 0, 0x0d,
		0, 0, 0, 0, 0, 0, 0, 0x2a,
		0, 0, 0, 0, 0, 0, 0, 0x05,
		0x00, 0x01,
	}
	if !bytes.Equal(closedWire, expClosed) {
		t.Fatalf("0x23 mismatch: got=%x want=%x", closedWire, expClosed)
	}
	if q, l, invID, reason, err := DecodeCtrlInviteClosed(closedWire); err != nil || q != 13 || l != 42 || invID != 5 || reason != InviteCloseHostClosed {
		t.Fatalf("DecodeCtrlInviteClosed failed: %v", err)
	}

	// 6. 0x24 CTRL_INVITE_CLAIMED (57 bytes; invite route_id MUST set bit 63 RouteIDInviteFlag)
	const goldenInviteRouteID uint64 = RouteIDInviteFlag | 99
	claimedWire, err := EncodeCtrlInviteClaimed(42, 5, goldenInviteRouteID, k1)
	if err != nil {
		t.Fatalf("EncodeCtrlInviteClaimed: %v", err)
	}
	expClaimedHdr := []byte{
		0x24,
		0, 0, 0, 0, 0, 0, 0, 0x2a,
		0, 0, 0, 0, 0, 0, 0, 0x05,
		0x80, 0, 0, 0, 0, 0, 0, 0x63,
	}
	if len(claimedWire) != 57 || !bytes.Equal(claimedWire[:25], expClaimedHdr) || !bytes.Equal(claimedWire[25:57], k1[:]) {
		t.Fatalf("0x24 mismatch: len=%d got=%x", len(claimedWire), claimedWire)
	}
	if l, invID, rid, dp, err := DecodeCtrlInviteClaimed(claimedWire); err != nil || l != 42 || invID != 5 || rid != goldenInviteRouteID || dp != k1 {
		t.Fatalf("DecodeCtrlInviteClaimed failed: %v", err)
	}

	// 7. 0x25 CTRL_INVITE_CLAIM_ACK (34 bytes; invite route_id MUST set bit 63 RouteIDInviteFlag)
	cackWire, err := EncodeCtrlInviteClaimAck(14, 42, 5, goldenInviteRouteID, InviteClaimActionAccept)
	if err != nil {
		t.Fatalf("EncodeCtrlInviteClaimAck: %v", err)
	}
	expCack := []byte{
		0x25,
		0, 0, 0, 0, 0, 0, 0, 0x0e,
		0, 0, 0, 0, 0, 0, 0, 0x2a,
		0, 0, 0, 0, 0, 0, 0, 0x05,
		0x80, 0, 0, 0, 0, 0, 0, 0x63,
		0x01,
	}
	if !bytes.Equal(cackWire, expCack) {
		t.Fatalf("0x25 mismatch: got=%x want=%x", cackWire, expCack)
	}
	if q, l, invID, rid, act, err := DecodeCtrlInviteClaimAck(cackWire); err != nil || q != 14 || l != 42 || invID != 5 || rid != goldenInviteRouteID || act != InviteClaimActionAccept {
		t.Fatalf("DecodeCtrlInviteClaimAck failed: %v", err)
	}

	// Negative invite route_id namespace checks: ordinary unflagged ID and bare flag (seq=0) rejected.
	if _, err := EncodeCtrlInviteClaimed(42, 5, 99, k1); err == nil {
		t.Fatal("expected unflagged dialerRouteID=99 to fail EncodeCtrlInviteClaimed")
	}
	if _, err := EncodeCtrlInviteClaimed(42, 5, RouteIDInviteFlag, k1); err == nil {
		t.Fatal("expected bare RouteIDInviteFlag (seq=0) to fail EncodeCtrlInviteClaimed")
	}
	if _, err := EncodeCtrlInviteClaimAck(14, 42, 5, 99, InviteClaimActionAccept); err == nil {
		t.Fatal("expected unflagged dialerRouteID=99 to fail EncodeCtrlInviteClaimAck")
	}
	badClaimed := append([]byte(nil), claimedWire...)
	badClaimed[17] = 0x00 // clear RouteIDInviteFlag
	if _, _, _, _, err := DecodeCtrlInviteClaimed(badClaimed); err == nil {
		t.Fatal("expected unflagged dialerRouteID in 0x24 decode to fail")
	}
	badCack := append([]byte(nil), cackWire...)
	badCack[25] = 0x00 // clear RouteIDInviteFlag
	if _, _, _, _, _, err := DecodeCtrlInviteClaimAck(badCack); err == nil {
		t.Fatal("expected unflagged dialerRouteID in 0x25 decode to fail")
	}

	// Negative checks: zero TTL, > max TTL, zero claim hash, unknown flags, invalid claim action.
	if _, err := EncodeCtrlOpenInvite(1, 1, 1, 0, claimHash, nil); err == nil {
		t.Fatal("expected zero TTL to fail")
	}
	if _, err := EncodeCtrlOpenInvite(1, 1, 1, MaxInviteTTLMs+1, claimHash, nil); err == nil {
		t.Fatal("expected oversized TTL to fail")
	}
	if _, err := EncodeCtrlOpenInvite(1, 1, 1, 1000, [32]byte{}, nil); err == nil {
		t.Fatal("expected zero claimHash to fail")
	}
	badFlag := append([]byte(nil), openWire...)
	badFlag[29] = 0x02
	if _, _, _, _, _, _, err := DecodeCtrlOpenInvite(badFlag); err == nil {
		t.Fatal("expected unknown flag bit to fail")
	}
	badAct := append([]byte(nil), cackWire...)
	badAct[33] = 0x99
	if _, _, _, _, _, err := DecodeCtrlInviteClaimAck(badAct); err == nil {
		t.Fatal("expected invalid claim action to fail")
	}
}

func openInviteExpectAck(
	t *testing.T,
	ctx context.Context,
	ctrl *websocket.Conn,
	reqID, leaseID, inviteID uint64,
	ttlMs uint32,
	secret [32]byte,
	hasTarget bool,
	target [32]byte,
) uint32 {
	t.Helper()
	var tp *[32]byte
	if hasTarget {
		tp = &target
	}
	frame, err := EncodeCtrlOpenInvite(reqID, leaseID, inviteID, ttlMs, HashInviteClaimSecret(secret), tp)
	if err != nil {
		t.Fatalf("EncodeCtrlOpenInvite: %v", err)
	}
	if err := ctrl.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("write 0x20: %v", err)
	}
	_, ackBytes, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read 0x21: %v", err)
	}
	gotReq, gotLease, gotInv, effTTL, err := DecodeCtrlInviteAck(ackBytes)
	if err != nil || gotReq != reqID || gotLease != leaseID || gotInv != inviteID {
		t.Fatalf("unexpected 0x21: req=%d lease=%d inv=%d ttl=%d err=%v raw=%x", gotReq, gotLease, gotInv, effTTL, err, ackBytes)
	}
	return effTTL
}

func dialInviteRaw(
	t *testing.T,
	ctx context.Context,
	serverURL string,
	client *testPeer,
	targetHost *testPeer,
	secret [32]byte,
) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	hdr := make(http.Header)
	hdr.Set(TargetHeader, formatHex32Lower(targetHost.key))
	hdr.Set(InviteClaimHeader, formatHex32Lower(secret))
	return dialManagedWithHeaders(t, ctx, serverURL, client, RoleDialer, hdr)
}

func TestManagedInviteLifecycleHostConfirmAndZeroPreConfirmForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	host1 := newTestPeer(t)
	host2 := newTestPeer(t)
	sibling := newTestPeer(t)
	unknown := newTestPeer(t)
	bystander := newTestPeer(t)

	srv, err := NewWithConfig(Config{
		ManagedHosts:          [][32]byte{host1.key, host2.key},
		MaxOpenInvitesPerHost: 2,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	ctrl1, list1, lease1, _ := connectManagedHost(t, ctx, ts.URL, host1)
	defer ctrl1.CloseNow()
	defer list1.CloseNow()
	syncContactsExpectAck(t, ctx, ctrl1, lease1, 1, [][32]byte{sibling.key})

	ctrl2, list2, lease2, _ := connectManagedHost(t, ctx, ts.URL, host2)
	defer ctrl2.CloseNow()
	defer list2.CloseNow()
	syncContactsExpectAck(t, ctx, ctrl2, lease2, 1, nil)

	// Sibling ordinary contact is live throughout.
	sibConn, sibRoute := connectScopedDialer(t, ctx, ts.URL, sibling, host1)
	defer sibConn.CloseNow()

	assertSiblingEcho := func(tag string) {
		t.Helper()
		sf, _ := EncodeSend(host1.key, 0, []byte("sib-ping-"+tag))
		if err := sibConn.Write(ctx, websocket.MessageBinary, sf); err != nil {
			t.Fatalf("sibling write %s: %v", tag, err)
		}
		_, df, err := list1.Read(ctx)
		if err != nil {
			t.Fatalf("host1 read sibling %s: %v", tag, err)
		}
		sk, sr, p, err := DecodeDeliver(df)
		if err != nil || sk != sibling.key || sr != sibRoute || string(p) != "sib-ping-"+tag {
			t.Fatalf("bad sibling deliver %s: %x %d %q %v", tag, sk, sr, p, err)
		}
		rf, _ := EncodeSend(sibling.key, sibRoute, []byte("sib-pong-"+tag))
		if err := list1.Write(ctx, websocket.MessageBinary, rf); err != nil {
			t.Fatalf("host1 reply sibling %s: %v", tag, err)
		}
		_, got, err := sibConn.Read(ctx)
		if err != nil {
			t.Fatalf("sibling read pong %s: %v", tag, err)
		}
		if _, _, rp, err := DecodeDeliver(got); err != nil || string(rp) != "sib-pong-"+tag {
			t.Fatalf("bad sibling pong %s: %q %v", tag, rp, err)
		}
	}
	assertSiblingEcho("before-invite")

	var secret [32]byte
	for i := range secret {
		secret[i] = byte(0x71 + i)
	}
	openInviteExpectAck(t, ctx, ctrl1, 10, lease1, 101, 30_000, secret, false, [32]byte{})

	// Wrong Host target with Host1's valid claim secret MUST fail with 403 and NOT consume Host1's invite!
	if c, resp, err := dialInviteRaw(t, ctx, ts.URL, unknown, host2, secret); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		if c != nil {
			c.CloseNow()
		}
		t.Fatalf("expected 403 for wrong-Host invite claim, got resp=%v err=%v", resp, err)
	}

	// Unknown peer claims Host1's invite: WS 101 completes with ScopeResponseHeader, Host gets 0x24,
	// and Relay holds back 0x01 REGISTERED + blocks ALL forwarding until Host sends 0x25(accept).
	invConn, invResp, err := dialInviteRaw(t, ctx, ts.URL, unknown, host1, secret)
	if err != nil {
		t.Fatalf("dialInviteRaw failed: %v", err)
	}
	defer invConn.CloseNow()
	if gotScope := invResp.Header.Get(ScopeResponseHeader); gotScope != formatHex32Lower(host1.key) {
		t.Fatalf("expected scope echo %s, got %q", formatHex32Lower(host1.key), gotScope)
	}

	_, claimedBytes, err := ctrl1.Read(ctx)
	if err != nil {
		t.Fatalf("read 0x24: %v", err)
	}
	cLease, cInvID, cRoute, cPeer, err := DecodeCtrlInviteClaimed(claimedBytes)
	if err != nil || cLease != lease1 || cInvID != 101 || cRoute == 0 || cPeer != unknown.key {
		t.Fatalf("bad 0x24: lease=%d inv=%d route=%d peer=%x err=%v", cLease, cInvID, cRoute, cPeer, err)
	}

	// Pre-confirm barrier check 1: start reading 0x01 asynchronously (cancelling a nhooyr.io/websocket
	// Read context closes the conn) and prove 0x01 does NOT arrive before Host sends 0x25(accept).
	type regReadRes struct {
		data []byte
		err  error
	}
	regCh := make(chan regReadRes, 1)
	go func() {
		_, b, rErr := invConn.Read(ctx)
		regCh <- regReadRes{b, rErr}
	}()
	select {
	case early := <-regCh:
		t.Fatalf("expected dialer to wait for Host 0x25(accept) before 0x01, got frame=%x err=%v", early.data, early.err)
	case <-time.After(120 * time.Millisecond):
	}

	// Pre-confirm barrier check 2: Host sending 0x02 BEFORE 0x25(accept) MUST NOT forward (0x04 PEER_UNAVAILABLE).
	preSend, _ := EncodeSend(unknown.key, cRoute, []byte("forbidden-before-confirm"))
	if err := list1.Write(ctx, websocket.MessageBinary, preSend); err != nil {
		t.Fatalf("list1 pre-confirm write: %v", err)
	}
	_, unavailBytes, err := list1.Read(ctx)
	if err != nil {
		t.Fatalf("list1 read 0x04: %v", err)
	}
	uPeer, uRoute, err := DecodeUnavailable(unavailBytes)
	if err != nil || uPeer != unknown.key || uRoute != cRoute {
		t.Fatalf("expected 0x04 PEER_UNAVAILABLE before confirm, got peer=%x route=%d err=%v raw=%x", uPeer, uRoute, err, unavailBytes)
	}

	// Replay of already-claimed secret MUST fail with 403 even while pending confirm.
	if c, resp, err := dialInviteRaw(t, ctx, ts.URL, bystander, host1, secret); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		if c != nil {
			c.CloseNow()
		}
		t.Fatalf("expected 403 for replay of claimed invite, got resp=%v err=%v", resp, err)
	}

	// Now Host confirms installation via 0x25 CTRL_INVITE_CLAIM_ACK(accept).
	cack, err := EncodeCtrlInviteClaimAck(11, lease1, 101, cRoute, InviteClaimActionAccept)
	if err != nil {
		t.Fatalf("EncodeCtrlInviteClaimAck: %v", err)
	}
	if err := ctrl1.Write(ctx, websocket.MessageBinary, cack); err != nil {
		t.Fatalf("write 0x25: %v", err)
	}

	// Dialer now receives 0x01 REGISTERED with exact route ID.
	regRes := <-regCh
	if regRes.err != nil {
		t.Fatalf("invConn read 0x01: %v", regRes.err)
	}
	gotRoute, err := DecodeRegistered(regRes.data)
	if err != nil || gotRoute != cRoute {
		t.Fatalf("unexpected invite 0x01 route: got=%d want=%d err=%v", gotRoute, cRoute, err)
	}

	// Bidirectional traffic works on the confirmed invite route.
	sf, _ := EncodeSend(host1.key, 0, []byte("pair-hello"))
	if err := invConn.Write(ctx, websocket.MessageBinary, sf); err != nil {
		t.Fatalf("invConn write: %v", err)
	}
	_, deliv, err := list1.Read(ctx)
	if err != nil {
		t.Fatalf("list1 read pair-hello: %v", err)
	}
	sk, sr, p, err := DecodeDeliver(deliv)
	if err != nil || sk != unknown.key || sr != cRoute || string(p) != "pair-hello" {
		t.Fatalf("bad pair deliver: %x %d %q %v", sk, sr, p, err)
	}
	rf, _ := EncodeSend(unknown.key, cRoute, []byte("pair-ok"))
	if err := list1.Write(ctx, websocket.MessageBinary, rf); err != nil {
		t.Fatalf("list1 reply pair-ok: %v", err)
	}
	_, invReply, err := invConn.Read(ctx)
	if err != nil {
		t.Fatalf("invConn read reply: %v", err)
	}
	if _, _, rp, err := DecodeDeliver(invReply); err != nil || string(rp) != "pair-ok" {
		t.Fatalf("bad pair reply: %q %v", rp, err)
	}

	// Claimed invite dialer CANNOT target host2 (strictly scoped to host1!).
	badTarget, _ := EncodeSend(host2.key, 0, []byte("cross-host"))
	if err := invConn.Write(ctx, websocket.MessageBinary, badTarget); err != nil {
		t.Fatalf("invConn cross-host write: %v", err)
	}
	_, crossUnavail, err := invConn.Read(ctx)
	if err != nil {
		t.Fatalf("invConn read cross-host 0x04: %v", err)
	}
	if uP, _, err := DecodeUnavailable(crossUnavail); err != nil || uP != host2.key {
		t.Fatalf("expected 0x04 for cross-host send, got %x %v", uP, err)
	}

	assertSiblingEcho("during-invite")

	// Host closes the invite explicitly -> 0x23(host_closed), invite dialer terminates, sibling survives!
	closeFrame, _ := EncodeCtrlCloseInvite(12, lease1, 101)
	if err := ctrl1.Write(ctx, websocket.MessageBinary, closeFrame); err != nil {
		t.Fatalf("write 0x22: %v", err)
	}
	_, closedBytes, err := ctrl1.Read(ctx)
	if err != nil {
		t.Fatalf("read 0x23: %v", err)
	}
	clReq, clLease, clInv, clReason, err := DecodeCtrlInviteClosed(closedBytes)
	if err != nil || clReq != 12 || clLease != lease1 || clInv != 101 || clReason != InviteCloseHostClosed {
		t.Fatalf("unexpected 0x23: req=%d lease=%d inv=%d reason=%d err=%v", clReq, clLease, clInv, clReason, err)
	}

	// Invite dialer MUST close promptly.
	deadCtx, deadCancel := context.WithTimeout(ctx, 2*time.Second)
	_, _, closeErr := invConn.Read(deadCtx)
	deadCancel()
	if closeErr == nil {
		t.Fatal("expected claimed invite dialer to terminate after Host closed invite")
	}

	// Replay after close MUST fail with 403.
	if c, resp, err := dialInviteRaw(t, ctx, ts.URL, unknown, host1, secret); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		if c != nil {
			c.CloseNow()
		}
		t.Fatalf("expected 403 for post-close invite replay, got resp=%v err=%v", resp, err)
	}

	assertSiblingEcho("after-invite-close")
}

func TestManagedInviteConcurrentClaimsTargetedRepairAndNegatives(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	host := newTestPeer(t)
	targetPeer := newTestPeer(t)
	wrongPeer := newTestPeer(t)

	var gateMu sync.Mutex
	var entered chan struct{}
	var release chan struct{}
	var gatePeer [32]byte

	srv, err := NewWithConfig(Config{
		ManagedHosts:              [][32]byte{host.key},
		MaxOpenInvitesPerHost:     2,
		InviteClaimConfirmTimeout: 150 * time.Millisecond,
		AllowRoute: func(src, dst [32]byte) bool {
			gateMu.Lock()
			e, r, gp := entered, release, gatePeer
			gateMu.Unlock()
			if e != nil && src == gp {
				select {
				case e <- struct{}{}:
				default:
				}
				<-r
			}
			return true
		},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	ctrl, list, leaseID, _ := connectManagedHost(t, ctx, ts.URL, host)
	defer ctrl.CloseNow()
	defer list.CloseNow()
	syncContactsExpectAck(t, ctx, ctrl, leaseID, 1, nil)

	// 1. Concurrent racing claims (N=6): EXACTLY 1 wins, 5 get 403.
	var raceSecret [32]byte
	for i := range raceSecret {
		raceSecret[i] = byte(0x11 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 20, leaseID, 201, 30_000, raceSecret, false, [32]byte{})

	const racers = 6
	type raceRes struct {
		conn *websocket.Conn
		resp *http.Response
		err  error
	}
	resCh := make(chan raceRes, racers)
	startCh := make(chan struct{})
	for i := 0; i < racers; i++ {
		p := newTestPeer(t)
		go func(peer *testPeer) {
			<-startCh
			c, resp, dErr := dialInviteRaw(t, ctx, ts.URL, peer, host, raceSecret)
			resCh <- raceRes{c, resp, dErr}
		}(p)
	}
	close(startCh)

	// Host receives exactly one 0x24 and accepts it.
	_, claimedBytes, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("race read 0x24: %v", err)
	}
	_, cInvID, cRoute, _, err := DecodeCtrlInviteClaimed(claimedBytes)
	if err != nil || cInvID != 201 {
		t.Fatalf("bad race 0x24: inv=%d err=%v", cInvID, err)
	}
	cack, _ := EncodeCtrlInviteClaimAck(21, leaseID, 201, cRoute, InviteClaimActionAccept)
	if err := ctrl.Write(ctx, websocket.MessageBinary, cack); err != nil {
		t.Fatalf("race write 0x25: %v", err)
	}

	winners := 0
	forbids := 0
	var winConn *websocket.Conn
	for i := 0; i < racers; i++ {
		r := <-resCh
		if r.err == nil {
			winners++
			winConn = r.conn
		} else if r.resp != nil && r.resp.StatusCode == http.StatusForbidden {
			forbids++
		} else {
			t.Fatalf("unexpected race outcome: resp=%v err=%v", r.resp, r.err)
		}
	}
	if winners != 1 || forbids != racers-1 {
		t.Fatalf("expected 1 winner and %d 403s, got winners=%d forbids=%d", racers-1, winners, forbids)
	}
	// Winner gets 0x01; close winner -> Host receives 0x23(0, dialer_gone).
	if _, regB, err := winConn.Read(ctx); err != nil {
		t.Fatalf("winner read 0x01: %v", err)
	} else if rid, err := DecodeRegistered(regB); err != nil || rid != cRoute {
		t.Fatalf("bad winner 0x01: %d %v", rid, err)
	}
	_ = winConn.Close(websocket.StatusNormalClosure, "done")
	_, goneBytes, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read 0x23 dialer_gone: %v", err)
	}
	if _, _, invID, reason, err := DecodeCtrlInviteClosed(goneBytes); err != nil || invID != 201 || reason != InviteCloseDialerGone {
		t.Fatalf("expected 0x23(dialer_gone), got inv=%d reason=%d err=%v", invID, reason, err)
	}

	// 2. Targeted repair invite: wrong peer rejected with 403 WITHOUT consuming invite; true target succeeds!
	var repairSecret [32]byte
	for i := range repairSecret {
		repairSecret[i] = byte(0x22 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 22, leaseID, 202, 30_000, repairSecret, true, targetPeer.key)

	if c, resp, err := dialInviteRaw(t, ctx, ts.URL, wrongPeer, host, repairSecret); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		if c != nil {
			c.CloseNow()
		}
		t.Fatalf("expected 403 for wrong peer on targeted repair invite, got resp=%v err=%v", resp, err)
	}
	repairConn, _, err := dialInviteRaw(t, ctx, ts.URL, targetPeer, host, repairSecret)
	if err != nil {
		t.Fatalf("expected true target peer to claim unconsumed targeted repair invite, got %v", err)
	}
	_, repClaimed, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read targeted 0x24: %v", err)
	}
	_, _, repRoute, repPeer, err := DecodeCtrlInviteClaimed(repClaimed)
	if err != nil || repPeer != targetPeer.key {
		t.Fatalf("bad targeted 0x24: peer=%x err=%v", repPeer, err)
	}
	repAck, _ := EncodeCtrlInviteClaimAck(23, leaseID, 202, repRoute, InviteClaimActionAccept)
	_ = ctrl.Write(ctx, websocket.MessageBinary, repAck)
	if _, regB, err := repairConn.Read(ctx); err != nil {
		t.Fatalf("repairConn read 0x01: %v", err)
	} else if rid, err := DecodeRegistered(regB); err != nil || rid != repRoute {
		t.Fatalf("bad repair 0x01: %d %v", rid, err)
	}
	closeRep, _ := EncodeCtrlCloseInvite(24, leaseID, 202)
	_ = ctrl.Write(ctx, websocket.MessageBinary, closeRep)
	if _, closedB, err := ctrl.Read(ctx); err != nil {
		t.Fatalf("read targeted 0x23: %v", err)
	} else if _, _, invID, reason, err := DecodeCtrlInviteClosed(closedB); err != nil || invID != 202 || reason != InviteCloseHostClosed {
		t.Fatalf("bad targeted 0x23: inv=%d reason=%d err=%v", invID, reason, err)
	}
	repairConn.CloseNow()

	// 3. Host rejects claim via 0x25(reject) -> dialer never receives 0x01, Host gets 0x23(host_rejected).
	var rejSecret [32]byte
	for i := range rejSecret {
		rejSecret[i] = byte(0x33 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 25, leaseID, 203, 30_000, rejSecret, false, [32]byte{})
	rejConn, _, err := dialInviteRaw(t, ctx, ts.URL, wrongPeer, host, rejSecret)
	if err != nil {
		t.Fatalf("dialInviteRaw for reject case: %v", err)
	}
	defer rejConn.CloseNow()
	_, rejClaimed, _ := ctrl.Read(ctx)
	_, _, rejRoute, _, _ := DecodeCtrlInviteClaimed(rejClaimed)
	rejAck, _ := EncodeCtrlInviteClaimAck(26, leaseID, 203, rejRoute, InviteClaimActionReject)
	_ = ctrl.Write(ctx, websocket.MessageBinary, rejAck)
	_, rejClosed, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read reject 0x23: %v", err)
	}
	if _, _, invID, reason, err := DecodeCtrlInviteClosed(rejClosed); err != nil || invID != 203 || reason != InviteCloseClaimRejected {
		t.Fatalf("expected 0x23(host_rejected), got inv=%d reason=%d err=%v", invID, reason, err)
	}
	if _, _, err := rejConn.Read(ctx); err == nil {
		t.Fatal("expected rejected invite dialer to close without 0x01")
	}

	// 4. Confirm timeout -> dialer closes without 0x01, Host receives 0x23(0, expired), late 0x25 gets InviteNotFound.
	var toSecret [32]byte
	for i := range toSecret {
		toSecret[i] = byte(0x44 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 27, leaseID, 204, 30_000, toSecret, false, [32]byte{})
	toConn, _, err := dialInviteRaw(t, ctx, ts.URL, wrongPeer, host, toSecret)
	if err != nil {
		t.Fatalf("dialInviteRaw timeout case: %v", err)
	}
	defer toConn.CloseNow()
	_, toClaimed, _ := ctrl.Read(ctx)
	_, _, toRoute, _, _ := DecodeCtrlInviteClaimed(toClaimed)
	// Intentionally do NOT send 0x25 -> wait for InviteClaimConfirmTimeout (150ms).
	if _, _, err := toConn.Read(ctx); err == nil {
		t.Fatal("expected unconfirmed invite dialer to close on confirm timeout")
	}
	_, toClosed, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read confirm-timeout 0x23: %v", err)
	}
	if req, _, invID, reason, err := DecodeCtrlInviteClosed(toClosed); err != nil || req != 0 || invID != 204 || reason != InviteCloseExpired {
		t.Fatalf("expected unsolicited 0x23(expired), got req=%d inv=%d reason=%d err=%v", req, invID, reason, err)
	}
	lateAck, _ := EncodeCtrlInviteClaimAck(28, leaseID, 204, toRoute, InviteClaimActionAccept)
	_ = ctrl.Write(ctx, websocket.MessageBinary, lateAck)
	_, lateErrFrame, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read late-ack 0x14: %v", err)
	}
	if req, _, _, code, err := DecodeCtrlError(lateErrFrame); err != nil || req != 28 || code != CtrlErrInviteNotFound {
		t.Fatalf("expected 0x14(InviteNotFound) for late 0x25, got req=%d code=%d err=%v", req, code, err)
	}

	// 5. TTL expiry (open invite) -> unsolicited 0x23(0, expired) + subsequent claim rejected 403.
	var expSecret [32]byte
	for i := range expSecret {
		expSecret[i] = byte(0x55 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 29, leaseID, 205, 120, expSecret, false, [32]byte{})
	_, expClosed, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read ttl-expired 0x23: %v", err)
	}
	if req, _, invID, reason, err := DecodeCtrlInviteClosed(expClosed); err != nil || req != 0 || invID != 205 || reason != InviteCloseExpired {
		t.Fatalf("expected unsolicited 0x23(expired), got req=%d inv=%d reason=%d err=%v", req, invID, reason, err)
	}
	if c, resp, err := dialInviteRaw(t, ctx, ts.URL, wrongPeer, host, expSecret); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		if c != nil {
			c.CloseNow()
		}
		t.Fatalf("expected 403 for expired invite claim, got resp=%v err=%v", resp, err)
	}

	// 6. Quota cap (MaxOpenInvitesPerHost=2), duplicate invite_id / claim_hash (CtrlErrInviteConflict),
	//    and closing an invite while AllowRoute is paused outside Server.mu -> Phase 2 rejects with 403!
	var qSecret1, qSecret2, qSecret3 [32]byte
	for i := range qSecret1 {
		qSecret1[i] = byte(0x61 + i)
		qSecret2[i] = byte(0x81 + i)
		qSecret3[i] = byte(0xa1 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 30, leaseID, 206, 30_000, qSecret1, false, [32]byte{})
	// Duplicate invite_id -> CtrlErrInviteConflict.
	dupID, _ := EncodeCtrlOpenInvite(31, leaseID, 206, 30_000, HashInviteClaimSecret(qSecret2), nil)
	_ = ctrl.Write(ctx, websocket.MessageBinary, dupID)
	if _, ef, err := ctrl.Read(ctx); err != nil {
		t.Fatalf("read dup-id 0x14: %v", err)
	} else if _, _, _, code, err := DecodeCtrlError(ef); err != nil || code != CtrlErrInviteConflict {
		t.Fatalf("expected CtrlErrInviteConflict for duplicate invite_id, got %d %v", code, err)
	}
	// Duplicate claim_hash -> CtrlErrInviteConflict.
	dupHash, _ := EncodeCtrlOpenInvite(32, leaseID, 207, 30_000, HashInviteClaimSecret(qSecret1), nil)
	_ = ctrl.Write(ctx, websocket.MessageBinary, dupHash)
	if _, ef, err := ctrl.Read(ctx); err != nil {
		t.Fatalf("read dup-hash 0x14: %v", err)
	} else if _, _, _, code, err := DecodeCtrlError(ef); err != nil || code != CtrlErrInviteConflict {
		t.Fatalf("expected CtrlErrInviteConflict for duplicate claim_hash, got %d %v", code, err)
	}
	openInviteExpectAck(t, ctx, ctrl, 33, leaseID, 207, 30_000, qSecret2, false, [32]byte{})
	// 3rd invite exceeds quota 2 -> CtrlErrQuotaExceeded.
	overQ, _ := EncodeCtrlOpenInvite(34, leaseID, 208, 30_000, HashInviteClaimSecret(qSecret3), nil)
	_ = ctrl.Write(ctx, websocket.MessageBinary, overQ)
	if _, ef, err := ctrl.Read(ctx); err != nil {
		t.Fatalf("read quota 0x14: %v", err)
	} else if _, _, _, code, err := DecodeCtrlError(ef); err != nil || code != CtrlErrQuotaExceeded {
		t.Fatalf("expected CtrlErrQuotaExceeded, got %d %v", code, err)
	}

	// Slow AllowRoute: pause claim for 206, close 206 via control, then release AllowRoute -> MUST get 403!
	eCh := make(chan struct{}, 1)
	rCh := make(chan struct{})
	gateMu.Lock()
	entered, release, gatePeer = eCh, rCh, wrongPeer.key
	gateMu.Unlock()

	slowCh := make(chan raceRes, 1)
	go func() {
		c, resp, dErr := dialInviteRaw(t, ctx, ts.URL, wrongPeer, host, qSecret1)
		slowCh <- raceRes{c, resp, dErr}
	}()
	<-eCh

	close206, _ := EncodeCtrlCloseInvite(35, leaseID, 206)
	_ = ctrl.Write(ctx, websocket.MessageBinary, close206)
	if _, closedB, err := ctrl.Read(ctx); err != nil {
		t.Fatalf("read slow-close 0x23: %v", err)
	} else if _, _, invID, reason, err := DecodeCtrlInviteClosed(closedB); err != nil || invID != 206 || reason != InviteCloseHostClosed {
		t.Fatalf("bad slow-close 0x23: inv=%d reason=%d err=%v", invID, reason, err)
	}
	gateMu.Lock()
	entered, release, gatePeer = nil, nil, [32]byte{}
	gateMu.Unlock()
	close(rCh)

	slowRes := <-slowCh
	if slowRes.conn != nil {
		slowRes.conn.CloseNow()
	}
	if slowRes.err == nil || slowRes.resp == nil || slowRes.resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when invite closed during slow AllowRoute, got resp=%v err=%v", slowRes.resp, slowRes.err)
	}

	// 7. Claim invite 207, confirm it, then RevokeManagedHost -> active invite dialer MUST terminate immediately!
	liveConn, _, err := dialInviteRaw(t, ctx, ts.URL, targetPeer, host, qSecret2)
	if err != nil {
		t.Fatalf("claim 207: %v", err)
	}
	defer liveConn.CloseNow()
	_, cl207, _ := ctrl.Read(ctx)
	_, _, r207, _, _ := DecodeCtrlInviteClaimed(cl207)
	ack207, _ := EncodeCtrlInviteClaimAck(36, leaseID, 207, r207, InviteClaimActionAccept)
	_ = ctrl.Write(ctx, websocket.MessageBinary, ack207)
	if _, _, err := liveConn.Read(ctx); err != nil {
		t.Fatalf("liveConn read 0x01: %v", err)
	}

	srv.RevokeManagedHost(host.key)
	deadCtx, deadCancel := context.WithTimeout(ctx, 2*time.Second)
	_, _, revErr := liveConn.Read(deadCtx)
	deadCancel()
	if revErr == nil {
		t.Fatal("expected active invite dialer to terminate after RevokeManagedHost")
	}
}

func TestManagedInviteExactBoundaryExpiryMatchesZig(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	host := newTestPeer(t)
	clientA := newTestPeer(t)
	clientB := newTestPeer(t)
	clientC := newTestPeer(t)

	var clockMu sync.Mutex
	curTime := time.Now().Truncate(time.Millisecond)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	setTime := func(tm time.Time) {
		clockMu.Lock()
		curTime = tm
		clockMu.Unlock()
	}

	srv, err := NewWithConfig(Config{
		ManagedHosts:          [][32]byte{host.key},
		MaxOpenInvitesPerHost: 4,
		Now:                   nowFn,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	ctrl, list, leaseID, _ := connectManagedHost(t, ctx, ts.URL, host)
	defer ctrl.CloseNow()
	defer list.CloseNow()
	syncContactsExpectAck(t, ctx, ctrl, leaseID, 1, nil)

	// Open 3 invites with 30s TTL at t0 (real wall timer won't fire during this test; fake clock controls exact boundary).
	t0 := nowFn()
	exactExpiry := t0.Add(30 * time.Second)
	var sOpen, sConfirm, sForward [32]byte
	for i := range sOpen {
		sOpen[i] = byte(0x10 + i)
		sConfirm[i] = byte(0x30 + i)
		sForward[i] = byte(0x50 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 100, leaseID, 301, 30_000, sOpen, false, [32]byte{})
	openInviteExpectAck(t, ctx, ctrl, 101, leaseID, 302, 30_000, sConfirm, false, [32]byte{})
	openInviteExpectAck(t, ctx, ctrl, 102, leaseID, 303, 30_000, sForward, false, [32]byte{})

	// Claim sForward and sConfirm at t0 (wall confirmTimeout=5s, fake clock controls exact decision boundary).
	fwdConn, _, err := dialInviteRaw(t, ctx, ts.URL, clientC, host, sForward)
	if err != nil {
		t.Fatalf("claim 303 at t0: %v", err)
	}
	defer fwdConn.CloseNow()
	_, cl303, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read 0x24 for 303: %v", err)
	}
	_, _, r303, _, _ := DecodeCtrlInviteClaimed(cl303)

	confConn, _, err := dialInviteRaw(t, ctx, ts.URL, clientB, host, sConfirm)
	if err != nil {
		t.Fatalf("claim 302 at t0: %v", err)
	}
	defer confConn.CloseNow()
	_, cl302, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read 0x24 for 302: %v", err)
	}
	_, _, r302, _, _ := DecodeCtrlInviteClaimed(cl302)

	// At exactExpiry - 1ns: confirm 303 (0x25 accept), verify 0x01 + bidirectional forwarding,
	// and verify open invite 301 is NOT pruned yet.
	setTime(exactExpiry.Add(-time.Nanosecond))
	srv.mu.Lock()
	if pruned := srv.pruneExpiredInvitesLocked(srv.controls[host.key], nowFn()); len(pruned) != 0 {
		srv.mu.Unlock()
		t.Fatalf("unexpected prune at exactExpiry-1ns: %d", len(pruned))
	}
	if _, stillOpen := srv.controls[host.key].invites[301]; !stillOpen {
		srv.mu.Unlock()
		t.Fatal("open invite 301 must remain valid at exactExpiry-1ns")
	}
	srv.mu.Unlock()

	ack303, _ := EncodeCtrlInviteClaimAck(103, leaseID, 303, r303, InviteClaimActionAccept)
	if err := ctrl.Write(ctx, websocket.MessageBinary, ack303); err != nil {
		t.Fatalf("write 0x25 for 303: %v", err)
	}
	if _, _, err := fwdConn.Read(ctx); err != nil {
		t.Fatalf("fwdConn read 0x01 at exactExpiry-1ns: %v", err)
	}
	sfOk, _ := EncodeSend(host.key, 0, []byte("before-boundary"))
	if err := fwdConn.Write(ctx, websocket.MessageBinary, sfOk); err != nil {
		t.Fatalf("fwdConn write before-boundary: %v", err)
	}
	if _, df, err := list.Read(ctx); err != nil {
		t.Fatalf("list read before-boundary: %v", err)
	} else if _, _, p, err := DecodeDeliver(df); err != nil || string(p) != "before-boundary" {
		t.Fatalf("unexpected deliver before-boundary: %q %v", p, err)
	}
	rfOk, _ := EncodeSend(clientC.key, r303, []byte("before-boundary-reply"))
	if err := list.Write(ctx, websocket.MessageBinary, rfOk); err != nil {
		t.Fatalf("list write before-boundary-reply: %v", err)
	}
	if _, df, err := fwdConn.Read(ctx); err != nil {
		t.Fatalf("fwdConn read before-boundary-reply: %v", err)
	} else if _, _, p, err := DecodeDeliver(df); err != nil || string(p) != "before-boundary-reply" {
		t.Fatalf("unexpected deliver before-boundary-reply: %q %v", p, err)
	}

	// Advance fake clock to EXACT `now == expiresAt`:
	setTime(exactExpiry)

	// 1. Entry check: open invite 301 MUST be rejected with 403 at `now == expiresAt`.
	if c, resp, err := dialInviteRaw(t, ctx, ts.URL, clientA, host, sOpen); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		if c != nil {
			c.CloseNow()
		}
		t.Fatalf("expected 403 for open invite at exact now==expiresAt, got resp=%v err=%v", resp, err)
	}

	// 2. Confirm check: 0x25(accept) for 302 at `now == expiresAt` MUST fail with CtrlErrInviteExpired and close dialer.
	ack302, _ := EncodeCtrlInviteClaimAck(104, leaseID, 302, r302, InviteClaimActionAccept)
	if err := ctrl.Write(ctx, websocket.MessageBinary, ack302); err != nil {
		t.Fatalf("write 0x25 for 302: %v", err)
	}
	_, errFrame, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read 0x14 for 302: %v", err)
	}
	if req, _, _, code, err := DecodeCtrlError(errFrame); err != nil || req != 104 || code != CtrlErrInviteExpired {
		t.Fatalf("expected CtrlErrInviteExpired at exact now==expiresAt, got req=%d code=%d err=%v", req, code, err)
	}
	if _, _, err := confConn.Read(ctx); err == nil {
		t.Fatal("expected confConn to close when 0x25 arrived at exact now==expiresAt")
	}

	// 3. Bidirectional forwarding check: confirmed invite 303 MUST return 0x04 in BOTH directions at `now == expiresAt`!
	sfExp, _ := EncodeSend(host.key, 0, []byte("at-boundary-c2h"))
	if err := fwdConn.Write(ctx, websocket.MessageBinary, sfExp); err != nil {
		t.Fatalf("fwdConn write at-boundary: %v", err)
	}
	if _, u1, err := fwdConn.Read(ctx); err != nil {
		t.Fatalf("fwdConn read 0x04 at-boundary: %v", err)
	} else if uk, ur, err := DecodeUnavailable(u1); err != nil || uk != host.key || ur != 0 {
		t.Fatalf("expected 0x04 for dialer->host at exact now==expiresAt, got %x %d %v", uk, ur, err)
	}
	rfExp, _ := EncodeSend(clientC.key, r303, []byte("at-boundary-h2c"))
	if err := list.Write(ctx, websocket.MessageBinary, rfExp); err != nil {
		t.Fatalf("list write at-boundary: %v", err)
	}
	if _, u2, err := list.Read(ctx); err != nil {
		t.Fatalf("list read 0x04 at-boundary: %v", err)
	} else if uk, ur, err := DecodeUnavailable(u2); err != nil || uk != clientC.key || ur != r303 {
		t.Fatalf("expected 0x04 for host->dialer at exact now==expiresAt, got %x %d %v", uk, ur, err)
	}

	// 4. Prune check: `pruneExpiredInvitesLocked` at exact `now == expiresAt` removes open 301 and confirmed 303.
	srv.mu.Lock()
	pruned := srv.pruneExpiredInvitesLocked(srv.controls[host.key], nowFn())
	remCount := len(srv.controls[host.key].invites)
	srv.mu.Unlock()
	if remCount != 0 || len(pruned) != 1 {
		t.Fatalf("expected prune at exact now==expiresAt to remove all invites and return 1 dialer, got rem=%d pruned=%d", remCount, len(pruned))
	}
	for _, d := range pruned {
		d.terminate(websocket.StatusGoingAway, "invite expired")
	}
}

func TestManagedInviteStaleExpireCallbackCannotDeleteReopenedSameID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	host := newTestPeer(t)
	client := newTestPeer(t)

	srv, err := NewWithConfig(Config{
		ManagedHosts:          [][32]byte{host.key},
		MaxOpenInvitesPerHost: 2,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	ctrl, list, leaseID, _ := connectManagedHost(t, ctx, ts.URL, host)
	defer ctrl.CloseNow()
	defer list.CloseNow()
	syncContactsExpectAck(t, ctx, ctrl, leaseID, 1, nil)

	// Open invite id=500, capture its exact internal *managedInvite instance, then close id=500.
	var oldSecret, newSecret [32]byte
	for i := range oldSecret {
		oldSecret[i] = byte(0x41 + i)
		newSecret[i] = byte(0x91 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 200, leaseID, 500, 30_000, oldSecret, false, [32]byte{})

	srv.mu.RLock()
	ctrlSess := srv.controls[host.key]
	oldInv := ctrlSess.invites[500]
	srv.mu.RUnlock()
	if ctrlSess == nil || oldInv == nil {
		t.Fatal("expected internal controlSession and old *managedInvite instance")
	}

	closeOld, _ := EncodeCtrlCloseInvite(201, leaseID, 500)
	if err := ctrl.Write(ctx, websocket.MessageBinary, closeOld); err != nil {
		t.Fatalf("write close 500: %v", err)
	}
	if _, closedB, err := ctrl.Read(ctx); err != nil {
		t.Fatalf("read close 500 ack: %v", err)
	} else if _, _, invID, reason, err := DecodeCtrlInviteClosed(closedB); err != nil || invID != 500 || reason != InviteCloseHostClosed {
		t.Fatalf("bad close 500 ack: inv=%d reason=%d err=%v", invID, reason, err)
	}

	// Re-open a brand-new invite reusing the exact same invite_id=500 on the same lease!
	openInviteExpectAck(t, ctx, ctrl, 202, leaseID, 500, 30_000, newSecret, false, [32]byte{})

	// Deterministically fire the stale timer / confirm-timeout callback from `oldInv`!
	srv.expireInvite(ctrlSess, leaseID, oldInv)

	// The new invite id=500 MUST remain intact, claimable, confirmable, and ZERO spurious 0x23 may arrive!
	invConn, _, err := dialInviteRaw(t, ctx, ts.URL, client, host, newSecret)
	if err != nil {
		t.Fatalf("expected reopened invite 500 to survive stale expireInvite callback, got %v", err)
	}
	defer invConn.CloseNow()

	// Next control frame MUST be 0x24 CTRL_INVITE_CLAIMED (NOT a spurious 0x23 CTRL_INVITE_CLOSED!).
	_, frame, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read control frame after stale callback: %v", err)
	}
	cLease, cInv, cRoute, cPeer, err := DecodeCtrlInviteClaimed(frame)
	if err != nil || cLease != leaseID || cInv != 500 || cPeer != client.key {
		t.Fatalf("expected 0x24 for reopened invite 500 (zero spurious 0x23), got err=%v raw=%x", err, frame)
	}
	cack, _ := EncodeCtrlInviteClaimAck(203, leaseID, 500, cRoute, InviteClaimActionAccept)
	if err := ctrl.Write(ctx, websocket.MessageBinary, cack); err != nil {
		t.Fatalf("write 0x25 for reopened 500: %v", err)
	}
	if _, _, err := invConn.Read(ctx); err != nil {
		t.Fatalf("invConn read 0x01 for reopened 500: %v", err)
	}
}

func TestInviteRouteIDPartitionAndContactIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	host := newTestPeer(t)
	client := newTestPeer(t)

	srv, err := NewWithConfig(Config{
		ManagedHosts: [][32]byte{host.key},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = NewServerTLSConfig(newTestServerCert(t))
	ts.StartTLS()
	defer ts.Close()

	ctrl, list, leaseID, _ := connectManagedHost(t, ctx, ts.URL, host)
	defer ctrl.CloseNow()
	defer list.CloseNow()

	// Grant `client` as an ordinary contact BEFORE opening an invite so `client` is simultaneously
	// an applied ordinary contact and claims an invite route.
	syncFrame, err := EncodeCtrlSyncContacts(1, leaseID, 1, [][32]byte{client.key})
	if err != nil {
		t.Fatalf("encode sync: %v", err)
	}
	if err := ctrl.Write(ctx, websocket.MessageBinary, syncFrame); err != nil {
		t.Fatalf("write sync: %v", err)
	}
	if _, ackB, err := ctrl.Read(ctx); err != nil {
		t.Fatalf("read sync ack: %v", err)
	} else if _, _, rev, cnt, err := DecodeCtrlSyncAck(ackB); err != nil || rev != 1 || cnt != 1 {
		t.Fatalf("bad sync ack: rev=%d cnt=%d err=%v", rev, cnt, err)
	}

	// Ordinary scoped dialer MUST receive an unflagged route_id (`!IsInviteRouteID`).
	ordHdr := make(http.Header)
	ordHdr.Set(TargetHeader, formatHex32Lower(host.key))
	ordConn, _, err := dialManagedWithHeaders(t, ctx, ts.URL, client, RoleDialer, ordHdr)
	if err != nil {
		t.Fatalf("dialScoped: %v", err)
	}
	defer ordConn.CloseNow()
	_, ordReg, err := ordConn.Read(ctx)
	if err != nil {
		t.Fatalf("ordConn read 0x01: %v", err)
	}
	if len(ordReg) != 9 || ordReg[0] != FrameRegistered {
		t.Fatalf("bad ordReg: %x", ordReg)
	}
	ordRouteID := binary.BigEndian.Uint64(ordReg[1:9])
	if ordRouteID == 0 || IsInviteRouteID(ordRouteID) {
		t.Fatalf("ordinary scoped dialer must receive unflagged non-zero route_id, got 0x%x", ordRouteID)
	}

	// Open and claim an invite by the SAME `client` peer.
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(0xa0 + i)
	}
	openInviteExpectAck(t, ctx, ctrl, 2, leaseID, 600, 30_000, secret, false, [32]byte{})
	invConn, _, err := dialInviteRaw(t, ctx, ts.URL, client, host, secret)
	if err != nil {
		t.Fatalf("dialInviteRaw: %v", err)
	}
	defer invConn.CloseNow()

	_, claimB, err := ctrl.Read(ctx)
	if err != nil {
		t.Fatalf("read 0x24: %v", err)
	}
	cLease, cInv, invRouteID, cPeer, err := DecodeCtrlInviteClaimed(claimB)
	if err != nil || cLease != leaseID || cInv != 600 || cPeer != client.key {
		t.Fatalf("bad 0x24: err=%v", err)
	}
	if !IsInviteRouteID(invRouteID) {
		t.Fatalf("invite dialer must receive flagged route_id (bit 63 set), got 0x%x", invRouteID)
	}
	if invRouteID == ordRouteID {
		t.Fatalf("invite route_id must never collide with ordinary route_id")
	}

	cack, err := EncodeCtrlInviteClaimAck(3, leaseID, 600, invRouteID, InviteClaimActionAccept)
	if err != nil {
		t.Fatalf("encode 0x25: %v", err)
	}
	if err := ctrl.Write(ctx, websocket.MessageBinary, cack); err != nil {
		t.Fatalf("write 0x25: %v", err)
	}
	_, invReg, err := invConn.Read(ctx)
	if err != nil {
		t.Fatalf("invConn read 0x01: %v", err)
	}
	if len(invReg) != 9 || invReg[0] != FrameRegistered || binary.BigEndian.Uint64(invReg[1:9]) != invRouteID {
		t.Fatalf("bad invReg: %x want route=0x%x", invReg, invRouteID)
	}

	// Host closes the invite while `client` REMAINS an applied ordinary contact!
	closeFrame, _ := EncodeCtrlCloseInvite(4, leaseID, 600)
	if err := ctrl.Write(ctx, websocket.MessageBinary, closeFrame); err != nil {
		t.Fatalf("write close 600: %v", err)
	}
	if _, closedB, err := ctrl.Read(ctx); err != nil {
		t.Fatalf("read closed 600: %v", err)
	} else if _, _, invID, reason, err := DecodeCtrlInviteClosed(closedB); err != nil || invID != 600 || reason != InviteCloseHostClosed {
		t.Fatalf("bad closed 600: inv=%d reason=%d err=%v", invID, reason, err)
	}

	// Invite dialer MUST be torn down despite `client` being in appliedContacts.
	rctx, rcan := context.WithTimeout(ctx, 2*time.Second)
	_, _, rerr := invConn.Read(rctx)
	rcan()
	if rerr == nil {
		t.Fatal("invite dialer must close after CTRL_CLOSE_INVITE even when peer is an ordinary contact")
	}

	// Host attempting to send to the closed flagged invite route_id MUST receive 0x04 UNAVAILABLE.
	badSend, err := EncodeSend(client.key, invRouteID, []byte("late-on-invite"))
	if err != nil {
		t.Fatalf("encode badSend: %v", err)
	}
	if err := list.Write(ctx, websocket.MessageBinary, badSend); err != nil {
		t.Fatalf("write badSend: %v", err)
	}
	_, unavailB, err := list.Read(ctx)
	if err != nil {
		t.Fatalf("read unavail: %v", err)
	}
	if len(unavailB) != 41 || unavailB[0] != FrameUnavailable || binary.BigEndian.Uint64(unavailB[33:41]) != invRouteID {
		t.Fatalf("expected 0x04 for closed invite route 0x%x, got %x", invRouteID, unavailB)
	}

	// Meanwhile the SAME peer's independent ordinary scoped dialer (`ordRouteID`) MUST still
	// forward cleanly in both directions!
	ordPing, _ := EncodeSend(host.key, 0, []byte("ord-ping"))
	if err := ordConn.Write(ctx, websocket.MessageBinary, ordPing); err != nil {
		t.Fatalf("ordConn write: %v", err)
	}
	_, delivB, err := list.Read(ctx)
	if err != nil {
		t.Fatalf("list read ord-ping: %v", err)
	}
	if len(delivB) < 42 || delivB[0] != FrameDeliver || binary.BigEndian.Uint64(delivB[33:41]) != ordRouteID || string(delivB[41:]) != "ord-ping" {
		t.Fatalf("bad ordinary deliver: %x", delivB)
	}
	ordPong, _ := EncodeSend(client.key, ordRouteID, []byte("ord-pong"))
	if err := list.Write(ctx, websocket.MessageBinary, ordPong); err != nil {
		t.Fatalf("list write ord-pong: %v", err)
	}
	_, pongB, err := ordConn.Read(ctx)
	if err != nil {
		t.Fatalf("ordConn read ord-pong: %v", err)
	}
	if len(pongB) < 42 || pongB[0] != FrameDeliver || string(pongB[41:]) != "ord-pong" {
		t.Fatalf("bad ordinary return: %x", pongB)
	}
}
