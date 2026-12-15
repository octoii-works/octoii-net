package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func dialPeerWithHeaders(t *testing.T, wsURL string, serverCA *x509.CertPool, clientCert *tls.Certificate, subprotocols []string, hdr http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    serverCA,
		ServerName: "localhost",
	}
	if clientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*clientCert}
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	t.Cleanup(tr.CloseIdleConnections)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: tr},
		Subprotocols: subprotocols,
		HTTPHeader:   hdr,
	})
}

func dialAndRegisterV2(t *testing.T, wsURL string, pool *x509.CertPool, p testPeer, role string) (*websocket.Conn, uint64) {
	t.Helper()
	hdr := http.Header{}
	hdr.Set(RoleHeader, role)
	conn, resp, err := dialPeerWithHeaders(t, wsURL, pool, &p.cert, []string{SubprotocolV2}, hdr)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("dialAndRegisterV2(%s) failed (status=%d): %v", role, status, err)
	}
	if conn.Subprotocol() != SubprotocolV2 {
		conn.CloseNow()
		t.Fatalf("expected subprotocol %q, got %q", SubprotocolV2, conn.Subprotocol())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		conn.CloseNow()
		t.Fatalf("read 0x01 failed: %v", err)
	}
	if typ != websocket.MessageBinary || len(data) != 1+RouteIDBytes || data[0] != FrameRegistered {
		conn.CloseNow()
		t.Fatalf("expected 9-byte 0x01 frame, got typ=%v len=%d data=%x", typ, len(data), data)
	}
	routeID := binary.BigEndian.Uint64(data[1:])
	if role == RoleListener && routeID != 0 {
		conn.CloseNow()
		t.Fatalf("listener expected route_id=0, got %d", routeID)
	}
	if role == RoleDialer && routeID == 0 {
		conn.CloseNow()
		t.Fatalf("dialer expected non-zero route_id, got 0")
	}
	return conn, routeID
}

func writeSendV2(t *testing.T, conn *websocket.Conn, dstKey [32]byte, dstRouteID uint64, payload []byte) {
	t.Helper()
	frame := make([]byte, 1+PeerKeyBytes+RouteIDBytes+len(payload))
	frame[0] = FrameSend
	copy(frame[1:1+PeerKeyBytes], dstKey[:])
	binary.BigEndian.PutUint64(frame[1+PeerKeyBytes:1+PeerKeyBytes+RouteIDBytes], dstRouteID)
	copy(frame[1+PeerKeyBytes+RouteIDBytes:], payload)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("writeSendV2: %v", err)
	}
}

func readDeliverV2(t *testing.T, conn *websocket.Conn) ([32]byte, uint64, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("readDeliverV2: %v", err)
	}
	if typ != websocket.MessageBinary || len(data) < MinSendFrameBytesV2 || data[0] != FrameDeliver {
		t.Fatalf("expected draft2 0x03 deliver, got typ=%v len=%d first=%x", typ, len(data), data[0])
	}
	var srcKey [32]byte
	copy(srcKey[:], data[1:1+PeerKeyBytes])
	srcRouteID := binary.BigEndian.Uint64(data[1+PeerKeyBytes : 1+PeerKeyBytes+RouteIDBytes])
	return srcKey, srcRouteID, append([]byte(nil), data[1+PeerKeyBytes+RouteIDBytes:]...)
}

func readUnavailableV2(t *testing.T, conn *websocket.Conn) ([32]byte, uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("readUnavailableV2: %v", err)
	}
	if typ != websocket.MessageBinary || len(data) != 1+PeerKeyBytes+RouteIDBytes || data[0] != FrameUnavailable {
		t.Fatalf("expected draft2 0x04 unavailable (41 bytes), got typ=%v len=%d", typ, len(data))
	}
	var dstKey [32]byte
	copy(dstKey[:], data[1:1+PeerKeyBytes])
	dstRouteID := binary.BigEndian.Uint64(data[1+PeerKeyBytes:])
	return dstKey, dstRouteID
}

func TestRelayV2NegotiationAndRoleValidation(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	srv, err := NewWithConfig(Config{AllowedPeers: [][32]byte{peerA.key}})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	// Missing X-Octoii-Relay-Role header -> 400
	if c, resp, err := dialPeerWithHeaders(t, wsURL, pool, &peerA.cert, []string{SubprotocolV2}, nil); err == nil {
		c.CloseNow()
		t.Fatalf("expected 400 when X-Octoii-Relay-Role missing")
	} else if resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got resp=%v err=%v", resp, err)
	}

	// Invalid role -> 400
	badHdr := http.Header{}
	badHdr.Set(RoleHeader, "proxy")
	if c, resp, err := dialPeerWithHeaders(t, wsURL, pool, &peerA.cert, []string{SubprotocolV2}, badHdr); err == nil {
		c.CloseNow()
		t.Fatalf("expected 400 for invalid role")
	} else if resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got resp=%v err=%v", resp, err)
	}

	// Ambiguous draft1+draft2 offer -> 400 (no silent downgrade)
	goodHdr := http.Header{}
	goodHdr.Set(RoleHeader, RoleDialer)
	if c, resp, err := dialPeerWithHeaders(t, wsURL, pool, &peerA.cert, []string{SubprotocolV2, Subprotocol}, goodHdr); err == nil {
		c.CloseNow()
		t.Fatalf("expected 400 for ambiguous draft1+draft2 offer")
	} else if resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got resp=%v err=%v", resp, err)
	}
}

func TestRelayV2SharedIdentityCoexistenceAndListenerUniqueness(t *testing.T) {
	device := makeTestPeer(t, defaultCertOpts())
	target := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers: [][32]byte{device.key, target.key},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	// Target server registers stable listener (route_id=0).
	srvConn, srvRoute := dialAndRegisterV2(t, wsURL, pool, target, RoleListener)
	defer srvConn.CloseNow()
	if srvRoute != 0 {
		t.Fatalf("expected srvRoute=0")
	}

	// Two independent dialers with the SAME device PeerId register simultaneously.
	cliA, routeA := dialAndRegisterV2(t, wsURL, pool, device, RoleDialer)
	defer cliA.CloseNow()
	cliB, routeB := dialAndRegisterV2(t, wsURL, pool, device, RoleDialer)
	defer cliB.CloseNow()
	if routeA == 0 || routeB == 0 || routeA == routeB {
		t.Fatalf("expected distinct non-zero route IDs, got A=%d B=%d", routeA, routeB)
	}

	// Starting a stable listener with the SAME device PeerId succeeds and MUST NOT evict cliA or cliB.
	devListen, devListenRoute := dialAndRegisterV2(t, wsURL, pool, device, RoleListener)
	defer devListen.CloseNow()
	if devListenRoute != 0 {
		t.Fatalf("expected devListenRoute=0")
	}
	if srv.LivePeers() != 2 || srv.LiveSessions() != 4 {
		t.Fatalf("expected 2 live peers and 4 live sessions, got peers=%d sessions=%d", srv.LivePeers(), srv.LiveSessions())
	}

	// A second stable listener for device PeerId (either draft2 listener OR draft1) MUST be rejected with 409
	// without disturbing devListen, cliA, or cliB.
	lHdr := http.Header{}
	lHdr.Set(RoleHeader, RoleListener)
	if c, resp, err := dialPeerWithHeaders(t, wsURL, pool, &device.cert, []string{SubprotocolV2}, lHdr); err == nil {
		c.CloseNow()
		t.Fatalf("expected 409 for duplicate draft2 listener")
	} else if resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409, got resp=%v err=%v", resp, err)
	}
	if c, resp, err := dialPeerWithHeaders(t, wsURL, pool, &device.cert, []string{Subprotocol}, nil); err == nil {
		c.CloseNow()
		t.Fatalf("expected 409 for draft1 conflicting with draft2 listener")
	} else if resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409, got resp=%v err=%v", resp, err)
	}

	// Both cliA and cliB exchange bidirectional traffic with target server independently.
	writeSendV2(t, cliA, target.key, 0, []byte("from-A"))
	k, r, p := readDeliverV2(t, srvConn)
	if k != device.key || r != routeA || !bytes.Equal(p, []byte("from-A")) {
		t.Fatalf("unexpected deliver from A: route=%d payload=%q", r, p)
	}
	writeSendV2(t, cliB, target.key, 0, []byte("from-B"))
	k, r, p = readDeliverV2(t, srvConn)
	if k != device.key || r != routeB || !bytes.Equal(p, []byte("from-B")) {
		t.Fatalf("unexpected deliver from B: route=%d payload=%q", r, p)
	}

	writeSendV2(t, srvConn, device.key, routeA, []byte("reply-A"))
	k, r, p = readDeliverV2(t, cliA)
	if k != target.key || r != 0 || !bytes.Equal(p, []byte("reply-A")) {
		t.Fatalf("unexpected reply to A: route=%d payload=%q", r, p)
	}
	writeSendV2(t, srvConn, device.key, routeB, []byte("reply-B"))
	k, r, p = readDeliverV2(t, cliB)
	if k != target.key || r != 0 || !bytes.Equal(p, []byte("reply-B")) {
		t.Fatalf("unexpected reply to B: route=%d payload=%q", r, p)
	}

	// Closing cliA makes ONLY routeA unavailable; cliB and devListen remain completely healthy.
	_ = cliA.Close(websocket.StatusNormalClosure, "bye")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.LiveSessions() > 3 {
		time.Sleep(5 * time.Millisecond)
	}

	writeSendV2(t, srvConn, device.key, routeA, []byte("after-close-A"))
	uk, ur := readUnavailableV2(t, srvConn)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 for (device, %d), got (%x, %d)", routeA, uk[:4], ur)
	}

	// cliB still works bidirectionally!
	writeSendV2(t, srvConn, device.key, routeB, []byte("still-alive-B"))
	k, r, p = readDeliverV2(t, cliB)
	if k != target.key || r != 0 || !bytes.Equal(p, []byte("still-alive-B")) {
		t.Fatalf("cliB affected by cliA close: route=%d payload=%q", r, p)
	}

	// Reconnecting cliA gets a brand-new route_id; stale sends to old routeA do NOT cross-talk into routeA2.
	cliA2, routeA2 := dialAndRegisterV2(t, wsURL, pool, device, RoleDialer)
	defer cliA2.CloseNow()
	if routeA2 <= routeB || routeA2 == routeA {
		t.Fatalf("expected monotonic fresh routeA2 > %d, got %d", routeB, routeA2)
	}
	writeSendV2(t, srvConn, device.key, routeA, []byte("stale-to-old-A"))
	uk, ur = readUnavailableV2(t, srvConn)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 for stale routeA=%d, got %d", routeA, ur)
	}
}

func TestRelayV2ReturnRouteAuthorizationAndLeaseIsolation(t *testing.T) {
	device := makeTestPeer(t, defaultCertOpts())
	serverS := makeTestPeer(t, defaultCertOpts())
	unrelatedU := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers:             [][32]byte{device.key, serverS.key, unrelatedU.key},
		MaxReturnRoutesPerDialer: 2,
		UnavailablePerSecPerPeer: 100,
		UnavailableBurstPerPeer:  100,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	sConn, _ := dialAndRegisterV2(t, wsURL, pool, serverS, RoleListener)
	uConn, _ := dialAndRegisterV2(t, wsURL, pool, unrelatedU, RoleListener)
	defer uConn.CloseNow()

	cliA, routeA := dialAndRegisterV2(t, wsURL, pool, device, RoleDialer)
	defer cliA.CloseNow()
	cliB, routeB := dialAndRegisterV2(t, wsURL, pool, device, RoleDialer)
	defer cliB.CloseNow()

	// 1. Before cliA contacts serverS, serverS CANNOT send to (device, routeA) even if it knows routeA!
	writeSendV2(t, sConn, device.key, routeA, []byte("unsolicited-from-S"))
	uk, ur := readUnavailableV2(t, sConn)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 before dialer contacted S, got (%x, %d)", uk[:4], ur)
	}

	// 2. cliA contacts serverS -> authorizes ONLY (serverS, sConn.leaseID).
	writeSendV2(t, cliA, serverS.key, 0, []byte("hello-S"))
	k, r, p := readDeliverV2(t, sConn)
	if k != device.key || r != routeA || !bytes.Equal(p, []byte("hello-S")) {
		t.Fatalf("unexpected deliver: %x %d %q", k[:4], r, p)
	}

	// 3. Unrelated registered listener U guessing (device, routeA) MUST be rejected with 0x04!
	writeSendV2(t, uConn, device.key, routeA, []byte("spoof-from-U"))
	uk, ur = readUnavailableV2(t, uConn)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 for unrelated listener U, got (%x, %d)", uk[:4], ur)
	}

	// 4. Another dialer cliB guessing (device, routeA) MUST be rejected with 0x04!
	writeSendV2(t, cliB, device.key, routeA, []byte("spoof-from-dialer-B"))
	uk, ur = readUnavailableV2(t, cliB)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 for dialer B guessing routeA, got (%x, %d)", uk[:4], ur)
	}
	_ = routeB

	// 5. Wrong PeerId paired with valid routeA MUST be rejected with 0x04!
	writeSendV2(t, sConn, unrelatedU.key, routeA, []byte("wrong-peer-for-routeA"))
	uk, ur = readUnavailableV2(t, sConn)
	if uk != unrelatedU.key || ur != routeA {
		t.Fatalf("expected 0x04 for mismatched (peer, route_id), got (%x, %d)", uk[:4], ur)
	}

	// 6. Authorized sConn CAN reply to (device, routeA).
	writeSendV2(t, sConn, device.key, routeA, []byte("ok-from-S"))
	k, r, p = readDeliverV2(t, cliA)
	if k != serverS.key || r != 0 || !bytes.Equal(p, []byte("ok-from-S")) {
		t.Fatalf("expected authorized reply from S, got %q", p)
	}

	// 7. serverS closes and a NEW replacement listener sConn2 re-registers serverS.key.
	//    sConn2 MUST NOT inherit sConn's return-route permission for cliA until cliA contacts sConn2!
	_ = sConn.Close(websocket.StatusNormalClosure, "restart-S")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.RLock()
		_, still := srv.listeners[serverS.key]
		srv.mu.RUnlock()
		if !still {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	sConn2, _ := dialAndRegisterV2(t, wsURL, pool, serverS, RoleListener)
	defer sConn2.CloseNow()

	writeSendV2(t, sConn2, device.key, routeA, []byte("inherited-from-old-lease?"))
	uk, ur = readUnavailableV2(t, sConn2)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04: replacement listener must not inherit old lease return auth, got (%x, %d)", uk[:4], ur)
	}

	// Once cliA actively sends to sConn2, return path works again.
	writeSendV2(t, cliA, serverS.key, 0, []byte("recontact-S2"))
	_, _, _ = readDeliverV2(t, sConn2)
	writeSendV2(t, sConn2, device.key, routeA, []byte("ok-from-S2"))
	_, _, p = readDeliverV2(t, cliA)
	if !bytes.Equal(p, []byte("ok-from-S2")) {
		t.Fatalf("expected ok-from-S2, got %q", p)
	}
}

func TestRelayV2AggregatePeerQuotasAndDraft1InteropBoundary(t *testing.T) {
	device := makeTestPeer(t, defaultCertOpts())
	v1Listener := makeTestPeer(t, defaultCertOpts())
	v2Listener := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers:             [][32]byte{device.key, v1Listener.key, v2Listener.key},
		MaxSessionsPerPeer:       2,
		MaxQueuedBytesPerPeer:    256,
		MaxQueuedBytesTotal:      4096,
		UnavailablePerSecPerPeer: 100,
		UnavailableBurstPerPeer:  100,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	// MaxSessionsPerPeer=2 allows 2 sessions for device, rejects 3rd with 503 while keeping existing 2 alive.
	d1, r1 := dialAndRegisterV2(t, wsURL, pool, device, RoleDialer)
	defer d1.CloseNow()
	d2, _ := dialAndRegisterV2(t, wsURL, pool, device, RoleDialer)
	defer d2.CloseNow()

	dHdr := http.Header{}
	dHdr.Set(RoleHeader, RoleDialer)
	if c3, resp, err := dialPeerWithHeaders(t, wsURL, pool, &device.cert, []string{SubprotocolV2}, dHdr); err == nil {
		c3.CloseNow()
		t.Fatalf("expected MaxSessionsPerPeer=2 to reject 3rd session")
	} else if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for MaxSessionsPerPeer cap, got resp=%v err=%v", resp, err)
	}

	// Verify draft2 dialer -> draft1 listener fails closed with 0x04 (draft1 cannot carry route_id back).
	l1 := dialAndRegister(t, wsURL, pool, v1Listener)
	defer l1.CloseNow()
	writeSendV2(t, d1, v1Listener.key, 0, []byte("dialer-to-v1"))
	uk, ur := readUnavailableV2(t, d1)
	if uk != v1Listener.key || ur != 0 {
		t.Fatalf("expected 0x04 when draft2 dialer targets draft1 listener, got (%x, %d)", uk[:4], ur)
	}

	// Verify draft2 listener (route_id=0) <-> draft1 listener (route_id=0) interop works cleanly.
	l2, _ := dialAndRegisterV2(t, wsURL, pool, v2Listener, RoleListener)
	defer l2.CloseNow()
	writeSendV2(t, l2, v1Listener.key, 0, []byte("v2listener-to-v1"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := l1.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || data[0] != FrameDeliver || !bytes.Equal(data[1+PeerKeyBytes:], []byte("v2listener-to-v1")) {
		t.Fatalf("v2 listener -> v1 listener failed: err=%v data=%x", err, data)
	}

	// Verify aggregate queued bytes quota is shared across d1 and d2 (same PeerId).
	srv.mu.RLock()
	sess1 := srv.ephemeral[r1]
	q := srv.quotas[device.key]
	srv.mu.RUnlock()
	if sess1 == nil || q == nil {
		t.Fatalf("missing session/quota")
	}
	if !q.tryReserveQueuedBytes(200, srv.cfg.MaxQueuedBytesPerPeer) {
		t.Fatalf("expected 200 <= 256 to reserve")
	}
	if q.tryReserveQueuedBytes(100, srv.cfg.MaxQueuedBytesPerPeer) {
		t.Fatalf("expected aggregate 300 > 256 to be denied across shared peerQuota")
	}
	q.releaseQueuedBytes(200)

	// Confirm d1 is still alive after 503 rejection of 3rd session!
	writeSendV2(t, d1, v2Listener.key, 0, []byte("d1-alive"))
	_, r, p := readDeliverV2(t, l2)
	if r != r1 || !bytes.Equal(p, []byte("d1-alive")) {
		t.Fatalf("expected d1 alive after quota rejection, got r=%d p=%q", r, p)
	}
}

func TestRelayV2ReturnRouteSlotReclaimAndStaleSrcFence(t *testing.T) {
	dialerKey := [32]byte{0xD1}
	listenerLKey := [32]byte{0x01, 0x01}
	listenerMKey := [32]byte{0x02, 0x02}
	listenerNKey := [32]byte{0x03, 0x03}

	srv, err := NewWithConfig(Config{
		AllowedPeers:             [][32]byte{dialerKey, listenerLKey, listenerMKey, listenerNKey},
		MaxReturnRoutesPerDialer: 1,
		UnavailablePerSecPerPeer: 100,
		UnavailableBurstPerPeer:  100,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	makeSession := func(key [32]byte, role sessionRole) *peerSession {
		ctx, cancel := context.WithCancel(context.Background())
		s := newPeerSession(srv, key, protoDraft2, role, ctx, cancel)
		if err := srv.reserveLease(s); err != nil {
			cancel()
			t.Fatalf("reserveLease: %v", err)
		}
		s.ready.Store(true)
		return s
	}
	popFrame := func(s *peerSession) []byte {
		s.qMu.Lock()
		defer s.qMu.Unlock()
		if len(s.queue) == 0 {
			return nil
		}
		f := s.queue[0].data
		s.queue = s.queue[1:]
		s.queuedBytes -= len(f)
		return f
	}
	dropSession := func(s *peerSession) {
		s.closeLocal()
		srv.releaseLease(s)
		srv.sessionWG.Done()
	}

	d := makeSession(dialerKey, roleDialer)
	defer dropSession(d)
	l1 := makeSession(listenerLKey, roleListener)

	// 1. d contacts L1 (fills MaxReturnRoutesPerDialer=1); L1 can reply.
	srv.routePayload(d, listenerLKey, 0, []byte("to-L1"))
	if f := popFrame(l1); f == nil || f[0] != FrameDeliver {
		t.Fatalf("expected deliver to L1, got %x", f)
	}
	srv.routePayload(l1, dialerKey, d.routeID, []byte("from-L1"))
	if f := popFrame(d); f == nil || f[0] != FrameDeliver {
		t.Fatalf("expected L1 reply delivered to d, got %x", f)
	}

	// 2. L1 closes and releases lease; same-key replacement L2 registers.
	dropSession(l1)
	l2 := makeSession(listenerLKey, roleListener)

	// 2a. Before d recontacts L2, L2 MUST NOT inherit L1's return permission.
	srv.routePayload(l2, dialerKey, d.routeID, []byte("unauth-L2"))
	if f := popFrame(l2); f == nil || f[0] != FrameUnavailable {
		t.Fatalf("expected 0x04 for replacement L2 before recontact, got %x", f)
	}
	if f := popFrame(d); f != nil {
		t.Fatalf("d should not receive packet from unauthorized L2, got %x", f)
	}

	// 2b. Stale L1 callback invoking routePayload MUST be ignored (no deliver, no 0x04).
	srv.routePayload(l1, dialerKey, d.routeID, []byte("stale-L1"))
	if f := popFrame(d); f != nil {
		t.Fatalf("stale L1 must not deliver to d, got %x", f)
	}

	// 2c. Once d explicitly contacts L2, quota (1) MUST NOT be blocked by old L1 lease!
	srv.routePayload(d, listenerLKey, 0, []byte("to-L2"))
	if f := popFrame(l2); f == nil || f[0] != FrameDeliver {
		t.Fatalf("expected d -> L2 to succeed after L1 released, got %x (d queue=%x)", f, popFrame(d))
	}
	srv.routePayload(l2, dialerKey, d.routeID, []byte("from-L2"))
	if f := popFrame(d); f == nil || f[0] != FrameDeliver {
		t.Fatalf("expected L2 reply after recontact, got %x", f)
	}

	// 3. Different-key slot reclamation when L2 closes (test BOTH closeLocal-before-releaseLease
	//    AND full releaseLease), while still enforcing cap=1 against two simultaneously live listeners.
	m := makeSession(listenerMKey, roleListener)
	defer dropSession(m)
	n := makeSession(listenerNKey, roleListener)
	defer dropSession(n)

	// While L2 is still live, contacting M MUST fail with 0x04 (cap=1 enforced).
	srv.routePayload(d, listenerMKey, 0, []byte("blocked-by-live-L2"))
	if f := popFrame(d); f == nil || f[0] != FrameUnavailable {
		t.Fatalf("expected 0x04 when active return-route cap=1 is full, got %x", f)
	}
	if f := popFrame(m); f != nil {
		t.Fatalf("M must not receive packet while cap=1 is full with live L2")
	}

	// Close L2 locally (even BEFORE releaseLease runs): authorizeReturnLocked must prune dead L2!
	l2.closeLocal()
	srv.routePayload(d, listenerMKey, 0, []byte("to-M-after-L2-closeLocal"))
	if f := popFrame(m); f == nil || f[0] != FrameDeliver {
		t.Fatalf("expected M to reclaim dead L2 slot after closeLocal, got %x", f)
	}
	srv.releaseLease(l2)
	srv.sessionWG.Done()

	// M can reply; meanwhile live M occupies the sole slot so N is rejected with 0x04.
	srv.routePayload(m, dialerKey, d.routeID, []byte("from-M"))
	if f := popFrame(d); f == nil || f[0] != FrameDeliver {
		t.Fatalf("expected M reply delivered to d, got %x", f)
	}
	srv.routePayload(d, listenerNKey, 0, []byte("blocked-by-live-M"))
	if f := popFrame(d); f == nil || f[0] != FrameUnavailable {
		t.Fatalf("expected 0x04 for N while M is live, got %x", f)
	}

	// Stale dialer callback after d closes must NOT write returnAuth or deliver to N.
	dClosed := makeSession([32]byte{0xD1}, roleDialer)
	dropSession(dClosed)
	srv.routePayload(dClosed, listenerNKey, 0, []byte("stale-dialer"))
	if f := popFrame(n); f != nil {
		t.Fatalf("stale dialer must not deliver to N, got %x", f)
	}
	if dClosed.isReturnAuthorized(listenerNKey, n.leaseID) {
		t.Fatalf("stale dialer must not record returnAuth after close")
	}
}

func TestRelayV2CrossVersionFrameSizeBoundary(t *testing.T) {
	v1PeerA := makeTestPeer(t, defaultCertOpts())
	v1PeerB := makeTestPeer(t, defaultCertOpts())
	v2Listener := makeTestPeer(t, defaultCertOpts())
	v2Over := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers:             [][32]byte{v1PeerA.key, v1PeerB.key, v2Listener.key, v2Over.key},
		MaxQueuedBytesPerPeer:    512 * 1024,
		MaxQueuedBytesTotal:      2 * 1024 * 1024,
		MaxEgressBytesPerSec:     100 * 1024 * 1024,
		MaxEgressBurstBytes:      10 * 1024 * 1024,
		UnavailablePerSecPerPeer: 100,
		UnavailableBurstPerPeer:  100,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	cV1A := dialAndRegister(t, wsURL, pool, v1PeerA)
	defer cV1A.CloseNow()
	cV1A.SetReadLimit(MaxFrameBytes)
	cV1B := dialAndRegister(t, wsURL, pool, v1PeerB)
	defer cV1B.CloseNow()
	cV1B.SetReadLimit(MaxFrameBytes)
	cV2, _ := dialAndRegisterV2(t, wsURL, pool, v2Listener, RoleListener)
	defer cV2.CloseNow()
	cV2.SetReadLimit(MaxFrameBytes)

	writeSendV1 := func(conn *websocket.Conn, dst [32]byte, payload []byte) {
		t.Helper()
		frame := make([]byte, 1+PeerKeyBytes+len(payload))
		frame[0] = FrameSend
		copy(frame[1:1+PeerKeyBytes], dst[:])
		copy(frame[1+PeerKeyBytes:], payload)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageBinary, frame); err != nil {
			t.Fatalf("write v1 send (payload=%d): %v", len(payload), err)
		}
	}
	readV1 := func(conn *websocket.Conn) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		typ, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read v1: %v", err)
		}
		if typ != websocket.MessageBinary {
			t.Fatalf("expected binary frame, got %v", typ)
		}
		return data
	}

	// 1. draft1 -> draft2: 65495 B (exact 65536 B draft2 0x03 frame) MUST succeed intact.
	p65495 := bytes.Repeat([]byte{0x5A}, MaxPayloadBytesV2)
	writeSendV1(cV1A, v2Listener.key, p65495)
	sk, sr, got := readDeliverV2(t, cV2)
	if sk != v1PeerA.key || sr != 0 || len(got) != MaxPayloadBytesV2 || !bytes.Equal(got, p65495) {
		t.Fatalf("draft1->draft2 65495B mismatch: sr=%d len=%d", sr, len(got))
	}

	// 2. draft1 -> draft2: 65496 B and 65503 B would produce 65537 B / 65544 B > MaxFrameBytes.
	//    MUST fail cleanly with draft1 0x04 to sender, NOT truncate, and NOT disconnect either peer!
	for _, size := range []int{MaxPayloadBytesV2 + 1, MaxPayloadBytes} {
		oversize := bytes.Repeat([]byte{0x6B}, size)
		writeSendV1(cV1A, v2Listener.key, oversize)
		unav := readV1(cV1A)
		if len(unav) != 1+PeerKeyBytes || unav[0] != FrameUnavailable || !bytes.Equal(unav[1:], v2Listener.key[:]) {
			t.Fatalf("draft1->draft2 payload=%d: expected v1 0x04, got %x", size, unav)
		}
	}

	// Confirm NEITHER cV1A NOR cV2 was kicked and no truncated packet arrived at cV2!
	writeSendV1(cV1A, v2Listener.key, []byte("after-oversize-ok"))
	sk, sr, got = readDeliverV2(t, cV2)
	if sk != v1PeerA.key || sr != 0 || !bytes.Equal(got, []byte("after-oversize-ok")) {
		t.Fatalf("expected clean delivery after oversize rejection, got sr=%d payload=%q", sr, got)
	}

	// 3. draft2 -> draft1: 65495 B (max draft2 payload) MUST succeed intact (65528 B draft1 0x03).
	writeSendV2(t, cV2, v1PeerA.key, 0, p65495)
	d1 := readV1(cV1A)
	if len(d1) != 1+PeerKeyBytes+MaxPayloadBytesV2 || d1[0] != FrameDeliver || !bytes.Equal(d1[1+PeerKeyBytes:], p65495) {
		t.Fatalf("draft2->draft1 65495B mismatch: len=%d type=%x", len(d1), d1[0])
	}

	// 4. draft1 -> draft1: 65495 B, 65496 B, and 65503 B all fit in 65536 B and MUST succeed intact.
	for _, size := range []int{MaxPayloadBytesV2, MaxPayloadBytesV2 + 1, MaxPayloadBytes} {
		pl := bytes.Repeat([]byte{0x7C}, size)
		writeSendV1(cV1A, v1PeerB.key, pl)
		deliv := readV1(cV1B)
		if len(deliv) != 1+PeerKeyBytes+size || deliv[0] != FrameDeliver || !bytes.Equal(deliv[1+PeerKeyBytes:], pl) {
			t.Fatalf("draft1->draft1 payload=%d mismatch: len=%d", size, len(deliv))
		}
	}

	// 5. draft2 -> draft1: raw 65496 B and 65503 B draft2 0x02 frames exceed MaxFrameBytes (65536)
	//    on ingress (41 + 65496 = 65537, 41 + 65503 = 65544); server rejects the oversized sender
	//    frame without delivering truncated bytes or kicking v1PeerB.
	for _, size := range []int{MaxPayloadBytesV2 + 1, MaxPayloadBytes} {
		cBad, _ := dialAndRegisterV2(t, wsURL, pool, v2Over, RoleListener)
		raw := make([]byte, 1+PeerKeyBytes+RouteIDBytes+size)
		raw[0] = FrameSend
		copy(raw[1:1+PeerKeyBytes], v1PeerB.key[:])
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = cBad.Write(ctx, websocket.MessageBinary, raw)
		_, _, readErr := cBad.Read(ctx)
		cancel()
		_ = cBad.CloseNow()
		if readErr == nil {
			t.Fatalf("expected oversized draft2 0x02 (payload=%d) to be rejected by read limit", size)
		}
		// Wait briefly for v2Over lease to clear before next iteration.
		for i := 0; i < 40; i++ {
			srv.mu.RLock()
			_, still := srv.listeners[v2Over.key]
			srv.mu.RUnlock()
			if !still {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	// Verify v1PeerB is completely unaffected and receives a clean follow-up frame.
	writeSendV2(t, cV2, v1PeerB.key, 0, []byte("v1B-unharmed"))
	dB := readV1(cV1B)
	if len(dB) != 1+PeerKeyBytes+len("v1B-unharmed") || dB[0] != FrameDeliver || !bytes.Equal(dB[1+PeerKeyBytes:], []byte("v1B-unharmed")) {
		t.Fatalf("expected v1PeerB unharmed after v2 oversize ingress, got %x", dB)
	}
}
