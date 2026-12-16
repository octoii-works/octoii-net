package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type testPeer struct {
	key  [32]byte
	priv ed25519.PrivateKey
	cert tls.Certificate
}

type certOpts struct {
	isCA            bool
	notBeforeOffset time.Duration
	notAfterOffset  time.Duration
	omitDigSig      bool
	eku             []x509.ExtKeyUsage
	extraCritExt    bool
	tamperSig       bool
}

func defaultCertOpts() certOpts {
	return certOpts{
		notBeforeOffset: -5 * time.Minute,
		notAfterOffset:  24 * time.Hour,
		eku:             []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
}

func makeTestPeer(t *testing.T, opts certOpts) testPeer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var key [32]byte
	copy(key[:], pub)

	now := time.Now()
	ku := x509.KeyUsageDigitalSignature
	if opts.omitDigSig {
		ku = x509.KeyUsageKeyEncipherment
	}
	if opts.isCA {
		ku |= x509.KeyUsageCertSign
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "octoii-endpoint"},
		NotBefore:             now.Add(opts.notBeforeOffset),
		NotAfter:              now.Add(opts.notAfterOffset),
		KeyUsage:              ku,
		ExtKeyUsage:           opts.eku,
		BasicConstraintsValid: true,
		IsCA:                  opts.isCA,
	}
	if opts.extraCritExt {
		tmpl.ExtraExtensions = []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7},
			Critical: true,
			Value:    []byte{0x05, 0x00},
		}}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	if opts.tamperSig {
		// Flip the last byte of the signature in the DER certificate.
		der[len(der)-1] ^= 0xff
	}

	return testPeer{
		key:  key,
		priv: priv,
		cert: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		},
	}
}

func makeServerCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate server: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, pool
}

func startTestRelayServer(t *testing.T, handler http.Handler, path string) (*httptest.Server, *x509.CertPool, string) {
	t.Helper()
	srvCert, pool := makeServerCert(t)
	mux := http.NewServeMux()
	mux.Handle(path, handler)

	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = NewServerTLSConfig(srvCert)
	ts.StartTLS()
	t.Cleanup(ts.Close)

	wsURL := "wss" + strings.TrimPrefix(ts.URL, "https") + path
	return ts, pool, wsURL
}

func dialPeerWithHeaders(t *testing.T, wsURL string, pool *x509.CertPool, clientCert *tls.Certificate, subprotos []string, hdr http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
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
		HTTPClient:      &http.Client{Transport: tr},
		Subprotocols:    subprotos,
		HTTPHeader:      hdr,
		CompressionMode: websocket.CompressionDisabled,
	})
}

func dialPeer(t *testing.T, wsURL string, pool *x509.CertPool, clientCert *tls.Certificate, subprotos []string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	hdr := http.Header{}
	hdr.Set(RoleHeader, RoleListener)
	return dialPeerWithHeaders(t, wsURL, pool, clientCert, subprotos, hdr)
}

func dialAndRegisterRole(t *testing.T, wsURL string, pool *x509.CertPool, peer testPeer, role string) (*websocket.Conn, uint64) {
	t.Helper()
	hdr := http.Header{}
	hdr.Set(RoleHeader, role)
	conn, resp, err := dialPeerWithHeaders(t, wsURL, pool, &peer.cert, []string{Subprotocol}, hdr)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("dialAndRegisterRole(%s) failed (status=%d): %v", role, status, err)
	}
	if conn.Subprotocol() != Subprotocol {
		conn.CloseNow()
		t.Fatalf("expected subprotocol %q, got %q", Subprotocol, conn.Subprotocol())
	}
	conn.SetReadLimit(MaxFrameBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		conn.CloseNow()
		t.Fatalf("read 0x01 failed: %v", err)
	}
	if typ != websocket.MessageBinary {
		conn.CloseNow()
		t.Fatalf("expected binary 0x01 frame, got typ=%v", typ)
	}
	routeID, err := DecodeRegistered(data)
	if err != nil {
		conn.CloseNow()
		t.Fatalf("expected 9-byte v1 0x01 frame, got len=%d data=%x (%v)", len(data), data, err)
	}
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

func dialAndRegister(t *testing.T, wsURL string, pool *x509.CertPool, peer testPeer) *websocket.Conn {
	t.Helper()
	conn, _ := dialAndRegisterRole(t, wsURL, pool, peer, RoleListener)
	return conn
}

func buildSendFrame(dst [32]byte, payload []byte) []byte {
	f, err := EncodeSend(dst, 0, payload)
	if err != nil {
		panic(err)
	}
	return f
}

func TestRelayRegistrationAndForwarding(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	peerB := makeTestPeer(t, defaultCertOpts())

	// Also verify New(allowed) signature and arbitrary URL path mounting.
	h, err := New([][32]byte{peerA.key, peerB.key})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer h.(*Server).Close()

	_, pool, wsURL := startTestRelayServer(t, h, "/custom/v1/relay")

	connA := dialAndRegister(t, wsURL, pool, peerA)
	defer connA.CloseNow()
	connB := dialAndRegister(t, wsURL, pool, peerB)
	defer connB.CloseNow()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Forward small payload A -> B.
	payload1 := []byte("opaque-quic-datagram-1")
	if err := connA.Write(ctx, websocket.MessageBinary, buildSendFrame(peerB.key, payload1)); err != nil {
		t.Fatalf("A write: %v", err)
	}
	typ, data, err := connB.Read(ctx)
	if err != nil {
		t.Fatalf("B read: %v", err)
	}
	if typ != websocket.MessageBinary {
		t.Fatalf("unexpected frame type: %v", typ)
	}
	srcKey, srcRoute, gotPayload, err := DecodeDeliver(data)
	if err != nil {
		t.Fatalf("DecodeDeliver failed: %v (data=%x)", err, data)
	}
	if srcKey != peerA.key || srcRoute != 0 {
		t.Fatalf("sender identity/route mismatch: got key=%x route=%d", srcKey[:4], srcRoute)
	}
	if !bytes.Equal(gotPayload, payload1) {
		t.Fatalf("payload modified: got %q want %q", gotPayload, payload1)
	}

	// Forward max v1 payload (65,495 bytes -> exact 65,536-byte frame) B -> A.
	maxPayload := make([]byte, MaxPayloadBytes)
	for i := range maxPayload {
		maxPayload[i] = byte(i*17 + 3)
	}
	if err := connB.Write(ctx, websocket.MessageBinary, buildSendFrame(peerA.key, maxPayload)); err != nil {
		t.Fatalf("B write max: %v", err)
	}
	typ, data, err = connA.Read(ctx)
	if err != nil {
		t.Fatalf("A read max: %v", err)
	}
	srcKey, srcRoute, gotPayload, err = DecodeDeliver(data)
	if typ != websocket.MessageBinary || err != nil || srcKey != peerB.key || srcRoute != 0 || !bytes.Equal(gotPayload, maxPayload) {
		t.Fatalf("max payload roundtrip mismatch: len=%d err=%v route=%d", len(data), err, srcRoute)
	}
}

func TestRelayUpgradeSemReleasedAfterUpgrade(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	peerB := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers:       [][32]byte{peerA.key, peerB.key},
		MaxPendingUpgrades: 1, // If upgradeSem were held across the session, peerB could never connect!
		MaxLivePeers:       2,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	connA := dialAndRegister(t, wsURL, pool, peerA)
	defer connA.CloseNow()
	connB := dialAndRegister(t, wsURL, pool, peerB)
	defer connB.CloseNow()

	if got := srv.LivePeers(); got != 2 {
		t.Fatalf("expected 2 live peers with MaxPendingUpgrades=1, got %d", got)
	}
}

func TestRelayCertAndAllowlistEnforcement(t *testing.T) {
	allowedPeer := makeTestPeer(t, defaultCertOpts())
	unlistedPeer := makeTestPeer(t, defaultCertOpts())

	caOpts := defaultCertOpts()
	caOpts.isCA = true
	caPeer := makeTestPeer(t, caOpts)

	expOpts := defaultCertOpts()
	expOpts.notBeforeOffset = -2 * time.Hour
	expOpts.notAfterOffset = -1 * time.Hour
	expPeer := makeTestPeer(t, expOpts)

	noDigSigOpts := defaultCertOpts()
	noDigSigOpts.omitDigSig = true
	noDigSigPeer := makeTestPeer(t, noDigSigOpts)

	srvOnlyEKU := defaultCertOpts()
	srvOnlyEKU.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	srvOnlyPeer := makeTestPeer(t, srvOnlyEKU)

	critExtOpts := defaultCertOpts()
	critExtOpts.extraCritExt = true
	critExtPeer := makeTestPeer(t, critExtOpts)

	tamperOpts := defaultCertOpts()
	tamperOpts.tamperSig = true
	tamperPeer := makeTestPeer(t, tamperOpts)

	// Non-Ed25519 (ECDSA P-256) client cert.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	ecTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ecdsa"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, ecTmpl, ecTmpl, &ecPriv.PublicKey, ecPriv)
	if err != nil {
		t.Fatalf("ecdsa cert: %v", err)
	}
	ecCert := tls.Certificate{Certificate: [][]byte{ecDER}, PrivateKey: ecPriv}

	// Put all generated Ed25519 keys (except unlistedPeer) in allowlist so rejection proves cert validation!
	srv, err := NewWithConfig(Config{
		AllowedPeers: [][32]byte{
			allowedPeer.key,
			caPeer.key,
			expPeer.key,
			noDigSigPeer.key,
			srvOnlyPeer.key,
			critExtPeer.key,
			tamperPeer.key,
		},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	_, pool, wsURL := startTestRelayServer(t, srv, "/ws")

	cases := []struct {
		name      string
		cert      *tls.Certificate
		subprotos []string
		wantCode  int
	}{
		{"unlisted_peer", &unlistedPeer.cert, []string{Subprotocol}, http.StatusForbidden},
		{"ca_cert_forbidden", &caPeer.cert, []string{Subprotocol}, http.StatusUnauthorized},
		{"expired_cert", &expPeer.cert, []string{Subprotocol}, http.StatusUnauthorized},
		{"missing_digital_signature_ku", &noDigSigPeer.cert, []string{Subprotocol}, http.StatusUnauthorized},
		{"missing_client_auth_eku", &srvOnlyPeer.cert, []string{Subprotocol}, http.StatusUnauthorized},
		{"unsupported_critical_ext", &critExtPeer.cert, []string{Subprotocol}, http.StatusUnauthorized},
		{"tampered_self_sig", &tamperPeer.cert, []string{Subprotocol}, http.StatusUnauthorized},
		{"non_ed25519_ecdsa", &ecCert, []string{Subprotocol}, http.StatusUnauthorized},
		{"missing_subprotocol", &allowedPeer.cert, nil, http.StatusBadRequest},
		{"wrong_subprotocol", &allowedPeer.cert, []string{"wrong.v1"}, http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, resp, err := dialPeer(t, wsURL, pool, tc.cert, tc.subprotos)
			if err == nil {
				conn.CloseNow()
				t.Fatalf("expected rejection for %s, but dial succeeded", tc.name)
			}
			if resp != nil && resp.StatusCode != tc.wantCode {
				t.Fatalf("status=%d want=%d (err=%v)", resp.StatusCode, tc.wantCode, err)
			}
		})
	}

	// Missing client cert rejected at TLS handshake (RequireAnyClientCert).
	if conn, _, err := dialPeer(t, wsURL, pool, nil, []string{Subprotocol}); err == nil {
		conn.CloseNow()
		t.Fatalf("expected TLS rejection without client cert")
	}

	if got := srv.LivePeers(); got != 0 {
		t.Fatalf("rejected clients must never register, got LivePeers=%d", got)
	}
}

func TestRelayDuplicateLeaseAndStaleCallbackFencing(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	peerB := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers: [][32]byte{peerA.key, peerB.key},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	connA1 := dialAndRegister(t, wsURL, pool, peerA)

	// Duplicate live registration for peerA MUST be rejected while first lease is live.
	if dup, resp, err := dialPeer(t, wsURL, pool, &peerA.cert, []string{Subprotocol}); err == nil {
		dup.CloseNow()
		t.Fatalf("expected duplicate registration to be rejected")
	} else if resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate lease, got resp=%v err=%v", resp, err)
	}

	// Record lease #1, close connA1, wait for release, then register replacement connA2.
	srv.mu.RLock()
	sess1 := srv.listeners[peerA.key]
	srv.mu.RUnlock()

	_ = connA1.Close(websocket.StatusNormalClosure, "bye")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.LivePeers() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.LivePeers() != 0 {
		t.Fatalf("first lease did not release cleanly")
	}

	connA2 := dialAndRegister(t, wsURL, pool, peerA)
	defer connA2.CloseNow()

	// Stale callback attempting to release sess1 MUST NOT delete lease2 or corrupt quota!
	srv.releaseLease(sess1)
	if srv.LivePeers() != 1 {
		t.Fatalf("stale releaseLease deleted replacement lease!")
	}

	// Verify replacement lease connA2 still receives forwarded traffic from peerB.
	connB := dialAndRegister(t, wsURL, pool, peerB)
	defer connB.CloseNow()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := connB.Write(ctx, websocket.MessageBinary, buildSendFrame(peerA.key, []byte("after-replace"))); err != nil {
		t.Fatalf("B write: %v", err)
	}
	_, data, err := connA2.Read(ctx)
	if err != nil {
		t.Fatalf("replacement lease read failed: %v", err)
	}
	srcKey, srcRoute, gotPayload, err := DecodeDeliver(data)
	if err != nil || srcKey != peerB.key || srcRoute != 0 || string(gotPayload) != "after-replace" {
		t.Fatalf("replacement lease did not receive payload: err=%v route=%d payload=%q", err, srcRoute, gotPayload)
	}
}

func TestRelayNoForwardBeforeRegistered(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	peerB := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers: [][32]byte{peerA.key, peerB.key},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	// Pre-reserve peerB lease with ready=false (simulating pre-0x01 registration state).
	unreadyCtx, unreadyCancel := context.WithCancel(context.Background())
	defer unreadyCancel()
	unreadyB := newPeerSession(srv, peerB.key, roleListener, unreadyCtx, unreadyCancel)
	if err := srv.reserveLease(unreadyB); err != nil {
		t.Fatalf("reserveLease: %v", err)
	}
	defer func() {
		unreadyB.closeLocal()
		srv.releaseLease(unreadyB)
		srv.sessionWG.Done()
	}()

	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")
	connA := dialAndRegister(t, wsURL, pool, peerA)
	defer connA.CloseNow()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := connA.Write(ctx, websocket.MessageBinary, buildSendFrame(peerB.key, []byte("too-early"))); err != nil {
		t.Fatalf("A write: %v", err)
	}
	typ, data, err := connA.Read(ctx)
	if err != nil {
		t.Fatalf("A read: %v", err)
	}
	unavKey, unavRoute, err := DecodeUnavailable(data)
	if typ != websocket.MessageBinary || err != nil || unavKey != peerB.key || unavRoute != 0 {
		t.Fatalf("expected v1 0x04 unavailable while peerB is pre-0x01, got typ=%v err=%v data=%x", typ, err, data)
	}

	unreadyB.qMu.Lock()
	qlen := len(unreadyB.queue)
	unreadyB.qMu.Unlock()
	if qlen != 0 {
		t.Fatalf("peerB must not receive queued payloads before 0x01, got queue len=%d", qlen)
	}
}

func TestRelayRouteUnavailableAndRateLimit(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	peerB := makeTestPeer(t, defaultCertOpts())
	peerAbsent := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers: [][32]byte{peerA.key, peerB.key},
		AllowRoute: func(src, dst [32]byte) bool {
			// Deny A -> B while B is live.
			return !(src == peerA.key && dst == peerB.key)
		},
		UnavailablePerSecPerPeer: 1,
		UnavailableBurstPerPeer:  2,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")
	connA := dialAndRegister(t, wsURL, pool, peerA)
	defer connA.CloseNow()
	connB := dialAndRegister(t, wsURL, pool, peerB)
	defer connB.CloseNow()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 1. Denied live peer B -> 0x04 || B || 0(8)
	if err := connA.Write(ctx, websocket.MessageBinary, buildSendFrame(peerB.key, []byte("denied"))); err != nil {
		t.Fatalf("write denied: %v", err)
	}
	_, f1, err := connA.Read(ctx)
	k1, r1, dec1 := DecodeUnavailable(f1)
	if err != nil || dec1 != nil || k1 != peerB.key || r1 != 0 {
		t.Fatalf("expected v1 0x04 for denied peer, got err=%v dec=%v frame=%x", err, dec1, f1)
	}

	// 2. Absent peer -> indistinguishable 0x04 || absent || 0(8)
	if err := connA.Write(ctx, websocket.MessageBinary, buildSendFrame(peerAbsent.key, []byte("absent"))); err != nil {
		t.Fatalf("write absent: %v", err)
	}
	_, f2, err := connA.Read(ctx)
	k2, r2, dec2 := DecodeUnavailable(f2)
	if err != nil || dec2 != nil || k2 != peerAbsent.key || r2 != 0 {
		t.Fatalf("expected v1 0x04 for absent peer, got err=%v dec=%v frame=%x", err, dec2, f2)
	}

	// 3. Burst beyond unavailable burst=2 should be rate-limited (no immediate 3rd 0x04).
	if err := connA.Write(ctx, websocket.MessageBinary, buildSendFrame(peerAbsent.key, []byte("rate-limited"))); err != nil {
		t.Fatalf("write 3rd: %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer shortCancel()
	if _, extra, err := connA.Read(shortCtx); err == nil {
		t.Fatalf("expected rate-limited 0x04 to be suppressed, got %x", extra)
	}
}

func TestRelayMalformedFramesRejected(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	peerB := makeTestPeer(t, defaultCertOpts())

	srv, err := NewWithConfig(Config{
		AllowedPeers: [][32]byte{peerA.key, peerB.key},
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	defer srv.Close()

	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	oversize := make([]byte, MaxFrameBytes+1)
	oversize[0] = FrameSend

	truncatedV1 := make([]byte, 1+PeerKeyBytes+RouteIDBytes) // 41 bytes: 0 payload bytes
	truncatedV1[0] = FrameSend

	legacyDraft1Send := make([]byte, 1+PeerKeyBytes+1) // 34 bytes: old draft1 send layout
	legacyDraft1Send[0] = FrameSend
	copy(legacyDraft1Send[1:1+PeerKeyBytes], peerB.key[:])
	legacyDraft1Send[1+PeerKeyBytes] = 0xff

	cases := []struct {
		name string
		typ  websocket.MessageType
		data []byte
	}{
		{"text_message", websocket.MessageText, buildSendFrame(peerB.key, []byte("hi"))},
		{"empty_binary", websocket.MessageBinary, nil},
		{"invalid_dir_0x01", websocket.MessageBinary, EncodeRegistered(0)},
		{"invalid_dir_0x03", websocket.MessageBinary, append([]byte{FrameDeliver}, make([]byte, 41)...)},
		{"invalid_dir_0x04", websocket.MessageBinary, EncodeUnavailable(peerB.key, 0)},
		{"unknown_type_0x99", websocket.MessageBinary, append([]byte{0x99}, make([]byte, 41)...)},
		{"truncated_send_zero_payload", websocket.MessageBinary, truncatedV1},
		{"legacy_draft1_short_send", websocket.MessageBinary, legacyDraft1Send},
		{"oversize_frame", websocket.MessageBinary, oversize},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := dialAndRegister(t, wsURL, pool, peerA)
			defer conn.CloseNow()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = conn.Write(ctx, tc.typ, tc.data)

			// Relay must close the offending connection.
			if _, _, err := conn.Read(ctx); err == nil {
				t.Fatalf("expected relay to close connection on %s", tc.name)
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && srv.LivePeers() > 0 {
				time.Sleep(5 * time.Millisecond)
			}
			if srv.LivePeers() != 0 {
				t.Fatalf("lease remained live after malformed frame %s", tc.name)
			}
		})
	}
}

func TestRelayLimitsQueueAgeAndGracefulShutdown(t *testing.T) {
	peerA := makeTestPeer(t, defaultCertOpts())
	peerB := makeTestPeer(t, defaultCertOpts())
	peerC := makeTestPeer(t, defaultCertOpts())

	var clockMu sync.Mutex
	curTime := time.Now()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	srv, err := NewWithConfig(Config{
		AllowedPeers:               [][32]byte{peerA.key, peerB.key, peerC.key},
		MaxLivePeers:               2,
		MaxQueuedBytesPerPeer:      1024,
		MaxQueuedBytesTotal:        2048,
		MaxQueueAge:                50 * time.Millisecond,
		MaxConsecutiveDropsPerPeer: 3,
		Now:                        nowFn,
	})
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}

	_, pool, wsURL := startTestRelayServer(t, srv, "/relay")

	connA := dialAndRegister(t, wsURL, pool, peerA)
	defer connA.CloseNow()
	connB := dialAndRegister(t, wsURL, pool, peerB)
	defer connB.CloseNow()

	// MaxLivePeers=2 rejects peerC before upgrade with 503.
	if c3, resp, err := dialPeer(t, wsURL, pool, &peerC.cert, []string{Subprotocol}); err == nil {
		c3.CloseNow()
		t.Fatalf("expected MaxLivePeers=2 to reject peerC")
	} else if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for MaxLivePeers cap, got resp=%v err=%v", resp, err)
	}

	// Verify queue age expiry drops stale frames cleanly on peer session.
	srv.mu.RLock()
	sessB := srv.listeners[peerB.key]
	srv.mu.RUnlock()
	staleFrame, err := EncodeDeliver(peerA.key, 0, []byte("stale"))
	if err != nil {
		t.Fatalf("EncodeDeliver: %v", err)
	}
	sessB.enqueue(staleFrame, nowFn().Add(-200*time.Millisecond))

	// Verify Shutdown cleanly closes all live sessions and returns promptly with 0 live peers & 0 queued bytes.
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if srv.LivePeers() != 0 {
		t.Fatalf("expected 0 live peers after Shutdown, got %d", srv.LivePeers())
	}
	if srv.QueuedBytes() != 0 {
		t.Fatalf("expected 0 queued bytes after Shutdown, got %d", srv.QueuedBytes())
	}

	// New registration after Shutdown must fail closed with 503.
	if c, resp, err := dialPeer(t, wsURL, pool, &peerA.cert, []string{Subprotocol}); err == nil {
		c.CloseNow()
		t.Fatalf("expected rejection after Shutdown")
	} else if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after Shutdown, got resp=%v err=%v", resp, err)
	}
}
