package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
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

	// 3. Reserved F2 invite-claim header must fail with 501.
	hdrInv := make(http.Header)
	hdrInv.Set(InviteClaimHeader, "deadbeef")
	if _, resp, err := dialManagedWithHeaders(t, ctx, ts.URL, peerA, RoleDialer, hdrInv); err == nil || resp == nil || resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 for invite claim in F1, got resp=%v err=%v", resp, err)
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
