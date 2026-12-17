package relay

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func writeSendV1(t *testing.T, conn *websocket.Conn, dstKey [32]byte, dstRouteID uint64, payload []byte) {
	t.Helper()
	frame, err := EncodeSend(dstKey, dstRouteID, payload)
	if err != nil {
		t.Fatalf("EncodeSend: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("writeSendV1: %v", err)
	}
}

func readDeliverV1(t *testing.T, conn *websocket.Conn) ([32]byte, uint64, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("readDeliverV1: %v", err)
	}
	if typ != websocket.MessageBinary {
		t.Fatalf("expected binary 0x03 deliver, got typ=%v", typ)
	}
	srcKey, srcRouteID, payload, err := DecodeDeliver(data)
	if err != nil {
		t.Fatalf("DecodeDeliver failed: %v (len=%d)", err, len(data))
	}
	return srcKey, srcRouteID, append([]byte(nil), payload...)
}

func readUnavailableV1(t *testing.T, conn *websocket.Conn) ([32]byte, uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("readUnavailableV1: %v", err)
	}
	if typ != websocket.MessageBinary {
		t.Fatalf("expected binary 0x04 unavailable, got typ=%v", typ)
	}
	dstKey, dstRouteID, err := DecodeUnavailable(data)
	if err != nil {
		t.Fatalf("DecodeUnavailable failed: %v (len=%d)", err, len(data))
	}
	return dstKey, dstRouteID
}

// TestRelayV1CanonicalGoldenVectors locks the Go codec against the exact fixed
// byte vectors published in RFC-0004 (K = 00..1f, R = 01 02 03 04 05 06 07 08),
// plus zero route IDs, 65,495-byte max payload, empty/oversized payloads,
// malformed lengths (including legacy draft1 lengths), and wrong directions.
func TestRelayV1CanonicalGoldenVectors(t *testing.T) {
	var k [32]byte
	for i := range k {
		k[i] = byte(i)
	}
	const r uint64 = 0x0102030405060708
	mustHex := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("hex %q: %v", s, err)
		}
		return b
	}

	const kHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	const rHex = "0102030405060708"
	const zeroRouteHex = "0000000000000000"

	// 1. Listener registered (9 bytes): 01 00 00 00 00 00 00 00 00
	wantListenerReg := mustHex("01" + zeroRouteHex)
	gotListenerReg := EncodeRegistered(0)
	if len(gotListenerReg) != 9 || !bytes.Equal(gotListenerReg, wantListenerReg) {
		t.Fatalf("listener registered mismatch: got=%x want=%x", gotListenerReg, wantListenerReg)
	}
	if rid, err := DecodeRegistered(wantListenerReg); err != nil || rid != 0 {
		t.Fatalf("DecodeRegistered(0): rid=%d err=%v", rid, err)
	}

	// 2. Dialer registered (9 bytes): 01 R
	wantDialerReg := mustHex("01" + rHex)
	gotDialerReg := EncodeRegistered(r)
	if len(gotDialerReg) != 9 || !bytes.Equal(gotDialerReg, wantDialerReg) {
		t.Fatalf("dialer registered mismatch: got=%x want=%x", gotDialerReg, wantDialerReg)
	}
	if rid, err := DecodeRegistered(wantDialerReg); err != nil || rid != r {
		t.Fatalf("DecodeRegistered(R): rid=%x err=%v", rid, err)
	}

	// 3. Send to temporary route (42 bytes): 02 K R ff
	wantSend := mustHex("02" + kHex + rHex + "ff")
	gotSend, err := EncodeSend(k, r, []byte{0xff})
	if err != nil || len(gotSend) != 42 || !bytes.Equal(gotSend, wantSend) {
		t.Fatalf("send golden mismatch: err=%v len=%d got=%x want=%x", err, len(gotSend), gotSend, wantSend)
	}
	if dk, dr, pl, err := DecodeSend(wantSend); err != nil || dk != k || dr != r || !bytes.Equal(pl, []byte{0xff}) {
		t.Fatalf("DecodeSend golden mismatch: err=%v dr=%x pl=%x", err, dr, pl)
	}

	// 3b. Send to stable listener (route_id = 0, 42 bytes): 02 K 00..00 ff
	wantSendZero := mustHex("02" + kHex + zeroRouteHex + "ff")
	gotSendZero, err := EncodeSend(k, 0, []byte{0xff})
	if err != nil || !bytes.Equal(gotSendZero, wantSendZero) {
		t.Fatalf("send zero route mismatch: err=%v got=%x want=%x", err, gotSendZero, wantSendZero)
	}
	if dk, dr, pl, err := DecodeSend(wantSendZero); err != nil || dk != k || dr != 0 || !bytes.Equal(pl, []byte{0xff}) {
		t.Fatalf("DecodeSend zero route mismatch: err=%v dr=%d pl=%x", err, dr, pl)
	}

	// 4. Deliver from temporary route (42 bytes): 03 K R ff
	wantDeliver := mustHex("03" + kHex + rHex + "ff")
	gotDeliver, err := EncodeDeliver(k, r, []byte{0xff})
	if err != nil || len(gotDeliver) != 42 || !bytes.Equal(gotDeliver, wantDeliver) {
		t.Fatalf("deliver golden mismatch: err=%v len=%d got=%x want=%x", err, len(gotDeliver), gotDeliver, wantDeliver)
	}
	if sk, sr, pl, err := DecodeDeliver(wantDeliver); err != nil || sk != k || sr != r || !bytes.Equal(pl, []byte{0xff}) {
		t.Fatalf("DecodeDeliver golden mismatch: err=%v sr=%x pl=%x", err, sr, pl)
	}

	// 4b. Deliver from stable listener (route_id = 0, 42 bytes): 03 K 00..00 ff
	wantDeliverZero := mustHex("03" + kHex + zeroRouteHex + "ff")
	gotDeliverZero, err := EncodeDeliver(k, 0, []byte{0xff})
	if err != nil || !bytes.Equal(gotDeliverZero, wantDeliverZero) {
		t.Fatalf("deliver zero route mismatch: err=%v got=%x want=%x", err, gotDeliverZero, wantDeliverZero)
	}
	if sk, sr, pl, err := DecodeDeliver(wantDeliverZero); err != nil || sk != k || sr != 0 || !bytes.Equal(pl, []byte{0xff}) {
		t.Fatalf("DecodeDeliver zero route mismatch: err=%v sr=%d pl=%x", err, sr, pl)
	}

	// 5. Unavailable (41 bytes): 04 K R and zero route 04 K 00..00
	wantUnav := mustHex("04" + kHex + rHex)
	gotUnav := EncodeUnavailable(k, r)
	if len(gotUnav) != 41 || !bytes.Equal(gotUnav, wantUnav) {
		t.Fatalf("unavailable golden mismatch: len=%d got=%x want=%x", len(gotUnav), gotUnav, wantUnav)
	}
	if uk, ur, err := DecodeUnavailable(wantUnav); err != nil || uk != k || ur != r {
		t.Fatalf("DecodeUnavailable golden mismatch: err=%v ur=%x", err, ur)
	}
	wantUnavZero := mustHex("04" + kHex + zeroRouteHex)
	gotUnavZero := EncodeUnavailable(k, 0)
	if !bytes.Equal(gotUnavZero, wantUnavZero) {
		t.Fatalf("unavailable zero route mismatch: got=%x want=%x", gotUnavZero, wantUnavZero)
	}
	if uk, ur, err := DecodeUnavailable(wantUnavZero); err != nil || uk != k || ur != 0 {
		t.Fatalf("DecodeUnavailable zero route mismatch: err=%v ur=%d", err, ur)
	}

	// 6. Exact 65,495-byte max payload succeeds; empty and 65,496-byte oversized fail.
	maxPl := bytes.Repeat([]byte{0xA5}, MaxPayloadBytes)
	maxSend, err := EncodeSend(k, r, maxPl)
	if err != nil || len(maxSend) != MaxFrameBytes {
		t.Fatalf("max send failed: err=%v len=%d", err, len(maxSend))
	}
	if _, dr, pl, err := DecodeSend(maxSend); err != nil || dr != r || len(pl) != MaxPayloadBytes {
		t.Fatalf("DecodeSend max failed: err=%v dr=%x len=%d", err, dr, len(pl))
	}
	maxDeliv, err := EncodeDeliver(k, r, maxPl)
	if err != nil || len(maxDeliv) != MaxFrameBytes {
		t.Fatalf("max deliver failed: err=%v len=%d", err, len(maxDeliv))
	}
	if _, sr, pl, err := DecodeDeliver(maxDeliv); err != nil || sr != r || len(pl) != MaxPayloadBytes {
		t.Fatalf("DecodeDeliver max failed: err=%v sr=%x len=%d", err, sr, len(pl))
	}

	if _, err := EncodeSend(k, r, nil); err == nil {
		t.Fatalf("EncodeSend must reject empty payload")
	}
	if _, err := EncodeDeliver(k, r, nil); err == nil {
		t.Fatalf("EncodeDeliver must reject empty payload")
	}
	oversizePl := make([]byte, MaxPayloadBytes+1)
	if _, err := EncodeSend(k, r, oversizePl); err == nil {
		t.Fatalf("EncodeSend must reject 65,496-byte payload")
	}
	if _, err := EncodeDeliver(k, r, oversizePl); err == nil {
		t.Fatalf("EncodeDeliver must reject 65,496-byte payload")
	}

	// 7. Malformed lengths (including old draft1 lengths) and wrong directions must fail.
	overSendRaw := append([]byte{FrameSend}, make([]byte, MaxFrameBytes)...)
	overDelivRaw := append([]byte{FrameDeliver}, make([]byte, MaxFrameBytes)...)
	for _, bad := range [][]byte{
		nil,
		{FrameSend},
		mustHex("02" + kHex + rHex),       // empty payload (41 bytes)
		mustHex("02" + kHex + "ff"),       // legacy draft1 send (34 bytes)
		overSendRaw,                       // 65,537 bytes
		wantListenerReg,                   // wrong direction (0x01)
		wantDeliver,                       // wrong direction (0x03)
		wantUnav,                          // wrong direction (0x04)
		mustHex("05" + kHex + rHex + "ff"), // unknown type
	} {
		if _, _, _, err := DecodeSend(bad); err == nil {
			t.Fatalf("DecodeSend accepted invalid frame len=%d", len(bad))
		}
	}
	for _, bad := range [][]byte{
		nil,
		{FrameRegistered},                                // legacy draft1 1-byte registered
		mustHex("0100000000000000"),                      // 8 bytes (short)
		mustHex("01000000000000000000"),                  // 10 bytes (long)
		wantSend,                                         // wrong direction (0x02)
	} {
		if _, err := DecodeRegistered(bad); err == nil {
			t.Fatalf("DecodeRegistered accepted invalid frame len=%d", len(bad))
		}
	}
	for _, bad := range [][]byte{
		nil,
		mustHex("03" + kHex + rHex), // empty payload (41 bytes)
		mustHex("03" + kHex + "ff"), // legacy draft1 deliver (34 bytes)
		overDelivRaw,                // 65,537 bytes
		wantSend,                    // wrong direction (0x02)
		wantUnav,                    // wrong type (0x04)
	} {
		if _, _, _, err := DecodeDeliver(bad); err == nil {
			t.Fatalf("DecodeDeliver accepted invalid frame len=%d", len(bad))
		}
	}
	for _, bad := range [][]byte{
		nil,
		mustHex("04" + kHex),               // legacy draft1 unavailable (33 bytes)
		mustHex("04" + kHex + "01020304"),  // 37 bytes (short)
		mustHex("04" + kHex + rHex + "ff"), // 42 bytes (long)
		wantSend,                           // wrong direction (0x02)
	} {
		if _, _, err := DecodeUnavailable(bad); err == nil {
			t.Fatalf("DecodeUnavailable accepted invalid frame len=%d", len(bad))
		}
	}
}

// TestRelayV1NegotiationMatrix verifies strict unambiguous negotiation of `octoii-relay.v1`:
// missing, empty, draft1, draft2, unknown, mixed, duplicate subprotocols, and missing/duplicate/invalid
// roles are all rejected with 400 Bad Request without fallback or lease creation.
func TestRelayV1NegotiationMatrix(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	srv, err := NewWithConfig(Config{AllowedPeers: [][32]byte{peerA.key}})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	roleHdr := func(vals ...string) http.Header {
		h := http.Header{}
		for _, v := range vals {
			h.Add(RoleHeader, v)
		}
		return h
	}

	cases := []struct {
		name      string
		subprotos []string
		extraHdr  http.Header
	}{
		{"missing_subprotocol", nil, roleHdr(RoleListener)},
		{"empty_subprotocol", []string{""}, roleHdr(RoleListener)},
		{"draft1_no_role", []string{"octoii-relay.draft1"}, nil},
		{"draft1_with_listener_role", []string{"octoii-relay.draft1"}, roleHdr(RoleListener)},
		{"draft2_with_listener_role", []string{"octoii-relay.draft2"}, roleHdr(RoleListener)},
		{"draft2_with_dialer_role", []string{"octoii-relay.draft2"}, roleHdr(RoleDialer)},
		{"unknown_subprotocol", []string{"octoii-relay.v2"}, roleHdr(RoleListener)},
		{"mixed_v1_and_draft1", []string{Subprotocol, "octoii-relay.draft1"}, roleHdr(RoleListener)},
		{"mixed_v1_and_draft2", []string{Subprotocol, "octoii-relay.draft2"}, roleHdr(RoleDialer)},
		{"mixed_draft2_and_v1", []string{"octoii-relay.draft2", Subprotocol}, roleHdr(RoleListener)},
		{"mixed_v1_and_unknown", []string{Subprotocol, "other.v1"}, roleHdr(RoleListener)},
		{"duplicate_v1_subprotocol", []string{Subprotocol, Subprotocol}, roleHdr(RoleListener)},
		{"missing_role", []string{Subprotocol}, nil},
		{"empty_role", []string{Subprotocol}, roleHdr("")},
		{"invalid_role", []string{Subprotocol}, roleHdr("proxy")},
		{"duplicate_role_headers", []string{Subprotocol}, roleHdr(RoleListener, RoleDialer)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, resp, err := dialPeerWithHeaders(t, wsURL, pool, &peerA.cert, tc.subprotos, tc.extraHdr)
			if err == nil {
				c.CloseNow()
				t.Fatalf("expected 400 rejection for %s, but dial succeeded", tc.name)
			}
			if resp == nil || resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 Bad Request for %s, got resp=%v err=%v", tc.name, resp, err)
			}
		})
	}

	// Direct unit check on unified parseSoleSubprotocol for multi-line and trailing-comma edge cases.
	mkSubprotoHdr := func(vals ...string) http.Header {
		h := http.Header{}
		for _, v := range vals {
			h.Add("Sec-WebSocket-Protocol", v)
		}
		return h
	}
	for _, hdr := range []http.Header{
		mkSubprotoHdr(),
		mkSubprotoHdr(""),
		mkSubprotoHdr(Subprotocol + ","),
		mkSubprotoHdr(Subprotocol, Subprotocol),
		mkSubprotoHdr(Subprotocol, "octoii-relay.draft2"),
	} {
		if proto, ok := parseSoleSubprotocol(hdr); ok {
			t.Fatalf("parseSoleSubprotocol accepted invalid header %v -> %q", hdr, proto)
		}
	}
	if proto, ok := parseSoleSubprotocol(mkSubprotoHdr("octoii-relay.draft2")); !ok || proto == Subprotocol || proto == ControlSubprotocol {
		t.Fatalf("unexpected parseSoleSubprotocol result for draft2: %q %v", proto, ok)
	}
	if proto, ok := parseSoleSubprotocol(mkSubprotoHdr(Subprotocol)); !ok || proto != Subprotocol {
		t.Fatalf("parseSoleSubprotocol rejected valid sole v1 header: %q %v", proto, ok)
	}
	if proto, ok := parseSoleSubprotocol(mkSubprotoHdr(ControlSubprotocol)); !ok || proto != ControlSubprotocol {
		t.Fatalf("parseSoleSubprotocol rejected valid sole control v1 header: %q %v", proto, ok)
	}

	if srv.LivePeers() != 0 || srv.LiveSessions() != 0 {
		t.Fatalf("rejected upgrades leaked sessions: peers=%d sessions=%d", srv.LivePeers(), srv.LiveSessions())
	}
}

func TestRelayV1SharedIdentityCoexistenceAndListenerUniqueness(t *testing.T) {
	device := makeTestPeer(t, defaultCertOpts())
	target := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers: [][32]byte{device.key, target.key},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	// Target server registers stable listener (route_id=0).
	srvConn, srvRoute := dialAndRegisterRole(t, wsURL, pool, target, RoleListener)
	defer srvConn.CloseNow()
	if srvRoute != 0 {
		t.Fatalf("expected srvRoute=0")
	}

	// Two independent dialers with the SAME device PeerId register simultaneously.
	cliA, routeA := dialAndRegisterRole(t, wsURL, pool, device, RoleDialer)
	defer cliA.CloseNow()
	cliB, routeB := dialAndRegisterRole(t, wsURL, pool, device, RoleDialer)
	defer cliB.CloseNow()
	if routeA == 0 || routeB == 0 || routeA == routeB {
		t.Fatalf("expected distinct non-zero route IDs, got A=%d B=%d", routeA, routeB)
	}

	// Starting a stable listener with the SAME device PeerId succeeds and MUST NOT evict cliA or cliB.
	devListen, devListenRoute := dialAndRegisterRole(t, wsURL, pool, device, RoleListener)
	defer devListen.CloseNow()
	if devListenRoute != 0 {
		t.Fatalf("expected devListenRoute=0")
	}
	if srv.LivePeers() != 2 || srv.LiveSessions() != 4 {
		t.Fatalf("expected 2 live peers and 4 live sessions, got peers=%d sessions=%d", srv.LivePeers(), srv.LiveSessions())
	}

	// A second stable listener for device PeerId MUST be rejected with 409
	// without disturbing devListen, cliA, or cliB.
	lHdr := http.Header{}
	lHdr.Set(RoleHeader, RoleListener)
	if c, resp, err := dialPeerWithHeaders(t, wsURL, pool, &device.cert, []string{Subprotocol}, lHdr); err == nil {
		c.CloseNow()
		t.Fatalf("expected 409 for duplicate v1 listener")
	} else if resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409, got resp=%v err=%v", resp, err)
	}

	// Both cliA and cliB exchange bidirectional traffic with target server independently.
	writeSendV1(t, cliA, target.key, 0, []byte("from-A"))
	k, r, p := readDeliverV1(t, srvConn)
	if k != device.key || r != routeA || !bytes.Equal(p, []byte("from-A")) {
		t.Fatalf("unexpected deliver from A: route=%d payload=%q", r, p)
	}
	writeSendV1(t, cliB, target.key, 0, []byte("from-B"))
	k, r, p = readDeliverV1(t, srvConn)
	if k != device.key || r != routeB || !bytes.Equal(p, []byte("from-B")) {
		t.Fatalf("unexpected deliver from B: route=%d payload=%q", r, p)
	}

	writeSendV1(t, srvConn, device.key, routeA, []byte("reply-A"))
	k, r, p = readDeliverV1(t, cliA)
	if k != target.key || r != 0 || !bytes.Equal(p, []byte("reply-A")) {
		t.Fatalf("unexpected reply to A: route=%d payload=%q", r, p)
	}
	writeSendV1(t, srvConn, device.key, routeB, []byte("reply-B"))
	k, r, p = readDeliverV1(t, cliB)
	if k != target.key || r != 0 || !bytes.Equal(p, []byte("reply-B")) {
		t.Fatalf("unexpected reply to B: route=%d payload=%q", r, p)
	}

	// Closing cliA makes ONLY routeA unavailable; cliB and devListen remain completely healthy.
	_ = cliA.Close(websocket.StatusNormalClosure, "bye")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.LiveSessions() > 3 {
		time.Sleep(5 * time.Millisecond)
	}

	writeSendV1(t, srvConn, device.key, routeA, []byte("after-close-A"))
	uk, ur := readUnavailableV1(t, srvConn)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 for (device, %d), got (%x, %d)", routeA, uk[:4], ur)
	}

	// cliB still works bidirectionally!
	writeSendV1(t, srvConn, device.key, routeB, []byte("still-alive-B"))
	k, r, p = readDeliverV1(t, cliB)
	if k != target.key || r != 0 || !bytes.Equal(p, []byte("still-alive-B")) {
		t.Fatalf("cliB affected by cliA close: route=%d payload=%q", r, p)
	}

	// Reconnecting cliA gets a brand-new route_id; stale sends to old routeA do NOT cross-talk into routeA2.
	cliA2, routeA2 := dialAndRegisterRole(t, wsURL, pool, device, RoleDialer)
	defer cliA2.CloseNow()
	if routeA2 <= routeB || routeA2 == routeA {
		t.Fatalf("expected monotonic fresh routeA2 > %d, got %d", routeB, routeA2)
	}
	writeSendV1(t, srvConn, device.key, routeA, []byte("stale-to-old-A"))
	uk, ur = readUnavailableV1(t, srvConn)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 for stale routeA=%d, got %d", routeA, ur)
	}
}

func TestRelayV1ReturnRouteAuthorizationAndLeaseIsolation(t *testing.T) {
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
	defer srv.Close()
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	sConn, _ := dialAndRegisterRole(t, wsURL, pool, serverS, RoleListener)
	uConn, _ := dialAndRegisterRole(t, wsURL, pool, unrelatedU, RoleListener)
	defer uConn.CloseNow()

	cliA, routeA := dialAndRegisterRole(t, wsURL, pool, device, RoleDialer)
	defer cliA.CloseNow()
	cliB, routeB := dialAndRegisterRole(t, wsURL, pool, device, RoleDialer)
	defer cliB.CloseNow()

	// 1. Before cliA contacts serverS, serverS CANNOT send to (device, routeA) even if it knows routeA!
	writeSendV1(t, sConn, device.key, routeA, []byte("unsolicited-from-S"))
	uk, ur := readUnavailableV1(t, sConn)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 before dialer contacted S, got (%x, %d)", uk[:4], ur)
	}

	// 2. cliA contacts serverS -> authorizes ONLY (serverS, sConn.leaseID).
	writeSendV1(t, cliA, serverS.key, 0, []byte("hello-S"))
	k, r, p := readDeliverV1(t, sConn)
	if k != device.key || r != routeA || !bytes.Equal(p, []byte("hello-S")) {
		t.Fatalf("unexpected deliver: %x %d %q", k[:4], r, p)
	}

	// 3. Unrelated registered listener U guessing (device, routeA) MUST be rejected with 0x04!
	writeSendV1(t, uConn, device.key, routeA, []byte("spoof-from-U"))
	uk, ur = readUnavailableV1(t, uConn)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 for unrelated listener U, got (%x, %d)", uk[:4], ur)
	}

	// 4. Another dialer cliB guessing (device, routeA) MUST be rejected with 0x04!
	writeSendV1(t, cliB, device.key, routeA, []byte("spoof-from-dialer-B"))
	uk, ur = readUnavailableV1(t, cliB)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04 for dialer B guessing routeA, got (%x, %d)", uk[:4], ur)
	}
	_ = routeB

	// 5. Wrong PeerId paired with valid routeA MUST be rejected with 0x04!
	writeSendV1(t, sConn, unrelatedU.key, routeA, []byte("wrong-peer-for-routeA"))
	uk, ur = readUnavailableV1(t, sConn)
	if uk != unrelatedU.key || ur != routeA {
		t.Fatalf("expected 0x04 for mismatched (peer, route_id), got (%x, %d)", uk[:4], ur)
	}

	// 6. Authorized sConn CAN reply to (device, routeA).
	writeSendV1(t, sConn, device.key, routeA, []byte("ok-from-S"))
	k, r, p = readDeliverV1(t, cliA)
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
	sConn2, _ := dialAndRegisterRole(t, wsURL, pool, serverS, RoleListener)
	defer sConn2.CloseNow()

	writeSendV1(t, sConn2, device.key, routeA, []byte("inherited-from-old-lease?"))
	uk, ur = readUnavailableV1(t, sConn2)
	if uk != device.key || ur != routeA {
		t.Fatalf("expected 0x04: replacement listener must not inherit old lease return auth, got (%x, %d)", uk[:4], ur)
	}

	// Once cliA actively sends to sConn2, return path works again.
	writeSendV1(t, cliA, serverS.key, 0, []byte("recontact-S2"))
	_, _, _ = readDeliverV1(t, sConn2)
	writeSendV1(t, sConn2, device.key, routeA, []byte("ok-from-S2"))
	_, _, p = readDeliverV1(t, cliA)
	if !bytes.Equal(p, []byte("ok-from-S2")) {
		t.Fatalf("expected ok-from-S2, got %q", p)
	}
}

func TestRelayV1AggregatePeerQuotasAndFrameSizeBoundary(t *testing.T) {
	device := makeTestPeer(t, defaultCertOpts())
	listenerA := makeTestPeer(t, defaultCertOpts())
	listenerB := makeTestPeer(t, defaultCertOpts())
	overSender := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers:             [][32]byte{device.key, listenerA.key, listenerB.key, overSender.key},
		MaxSessionsPerPeer:       2,
		MaxQueuedBytesPerPeer:    256 * 1024,
		MaxQueuedBytesTotal:      2 * 1024 * 1024,
		MaxEgressBytesPerSec:     100 * 1024 * 1024,
		MaxEgressBurstBytes:      10 * 1024 * 1024,
		UnavailablePerSecPerPeer: 100,
		UnavailableBurstPerPeer:  100,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()
	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	// MaxSessionsPerPeer=2 allows 2 sessions for device, rejects 3rd with 503 while keeping existing 2 alive.
	d1, r1 := dialAndRegisterRole(t, wsURL, pool, device, RoleDialer)
	defer d1.CloseNow()
	d2, _ := dialAndRegisterRole(t, wsURL, pool, device, RoleDialer)
	defer d2.CloseNow()

	dHdr := http.Header{}
	dHdr.Set(RoleHeader, RoleDialer)
	if c3, resp, err := dialPeerWithHeaders(t, wsURL, pool, &device.cert, []string{Subprotocol}, dHdr); err == nil {
		c3.CloseNow()
		t.Fatalf("expected MaxSessionsPerPeer=2 to reject 3rd session")
	} else if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for MaxSessionsPerPeer cap, got resp=%v err=%v", resp, err)
	}

	lA, _ := dialAndRegisterRole(t, wsURL, pool, listenerA, RoleListener)
	defer lA.CloseNow()
	lB, _ := dialAndRegisterRole(t, wsURL, pool, listenerB, RoleListener)
	defer lB.CloseNow()

	// Verify aggregate queued bytes quota is shared across d1 and d2 (same PeerId).
	srv.mu.RLock()
	sess1 := srv.ephemeral[r1]
	q := srv.quotas[device.key]
	srv.mu.RUnlock()
	if sess1 == nil || q == nil {
		t.Fatalf("missing session/quota")
	}
	if !q.tryReserveQueuedBytes(200*1024, srv.cfg.MaxQueuedBytesPerPeer) {
		t.Fatalf("expected 200 KiB <= 256 KiB to reserve")
	}
	if q.tryReserveQueuedBytes(100*1024, srv.cfg.MaxQueuedBytesPerPeer) {
		t.Fatalf("expected aggregate 300 KiB > 256 KiB to be denied across shared peerQuota")
	}
	q.releaseQueuedBytes(200 * 1024)

	// Confirm d1 is still alive after 503 rejection of 3rd session and delivers exact 65,495-byte max payload.
	p65495 := bytes.Repeat([]byte{0x5A}, MaxPayloadBytes)
	writeSendV1(t, d1, listenerA.key, 0, p65495)
	sk, sr, got := readDeliverV1(t, lA)
	if sk != device.key || sr != r1 || len(got) != MaxPayloadBytes || !bytes.Equal(got, p65495) {
		t.Fatalf("v1 65495B max payload mismatch: sr=%d len=%d", sr, len(got))
	}

	// Oversized 65,496 B and legacy 65,503 B payloads exceed MaxFrameBytes (65,536) on ingress
	// (41 + 65496 = 65537, 41 + 65503 = 65544); server rejects offending sender without
	// delivering truncated bytes or harming sibling listenerB.
	for _, size := range []int{MaxPayloadBytes + 1, 65503} {
		cBad, _ := dialAndRegisterRole(t, wsURL, pool, overSender, RoleListener)
		raw := make([]byte, 1+PeerKeyBytes+RouteIDBytes+size)
		raw[0] = FrameSend
		copy(raw[1:1+PeerKeyBytes], listenerB.key[:])
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = cBad.Write(ctx, websocket.MessageBinary, raw)
		_, _, readErr := cBad.Read(ctx)
		cancel()
		_ = cBad.CloseNow()
		if readErr == nil {
			t.Fatalf("expected oversized v1 0x02 (payload=%d) to be rejected by read limit", size)
		}
		for i := 0; i < 40; i++ {
			srv.mu.RLock()
			_, still := srv.listeners[overSender.key]
			srv.mu.RUnlock()
			if !still {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	writeSendV1(t, lA, listenerB.key, 0, []byte("sibling-unharmed"))
	sk, sr, got = readDeliverV1(t, lB)
	if sk != listenerA.key || sr != 0 || !bytes.Equal(got, []byte("sibling-unharmed")) {
		t.Fatalf("expected listenerB unharmed after oversize ingress, got sr=%d payload=%q", sr, got)
	}
}

func TestRelayV1ReturnRouteSlotReclaimAndStaleSrcFence(t *testing.T) {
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
		s := newPeerSession(srv, key, role, ctx, cancel)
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
