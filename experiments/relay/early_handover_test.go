package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var earlyHandoverBin = flag.String("early-handover-bin", "", "compiled Zig exp-early-handover binary")

// udpBlackholeProxy forwards loopback UDP datagrams bidirectionally between a single
// client Direct endpoint and the Host Direct port while keeping both OS UDP sockets open.
// Toggling `blackhole` drops 100% of datagrams in BOTH directions without closing sockets.
type udpBlackholeProxy struct {
	front      *net.UDPConn
	back       *net.UDPConn
	hostAddr   *net.UDPAddr
	blackhole  atomic.Bool
	s2cDelayMs atomic.Int64
	c2sFwd     atomic.Uint64
	s2cFwd     atomic.Uint64
	c2sDropped atomic.Uint64
	s2cDropped atomic.Uint64

	mu         sync.Mutex
	clientAddr *net.UDPAddr
	wg         sync.WaitGroup
}

func startUDPBlackholeProxy(t *testing.T, hostPort int) *udpBlackholeProxy {
	t.Helper()
	hostAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: hostPort}
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("proxy front listen: %v", err)
	}
	back, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = front.Close()
		t.Fatalf("proxy back listen: %v", err)
	}
	p := &udpBlackholeProxy{
		front:    front,
		back:     back,
		hostAddr: hostAddr,
	}
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		buf := make([]byte, 4096)
		for {
			n, from, err := p.front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p.mu.Lock()
			p.clientAddr = from
			p.mu.Unlock()
			if p.blackhole.Load() {
				p.c2sDropped.Add(1)
				continue
			}
			if _, err := p.back.WriteToUDP(buf[:n], p.hostAddr); err == nil {
				p.c2sFwd.Add(1)
			}
		}
	}()
	go func() {
		defer p.wg.Done()
		buf := make([]byte, 4096)
		for {
			n, _, err := p.back.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if p.blackhole.Load() {
				p.s2cDropped.Add(1)
				continue
			}
			p.mu.Lock()
			cli := p.clientAddr
			p.mu.Unlock()
			if cli == nil {
				continue
			}
			if dms := p.s2cDelayMs.Load(); dms > 0 {
				pktCopy := append([]byte(nil), buf[:n]...)
				target := cli
				time.AfterFunc(time.Duration(dms)*time.Millisecond, func() {
					if p.blackhole.Load() {
						p.s2cDropped.Add(1)
						return
					}
					if _, err := p.front.WriteToUDP(pktCopy, target); err == nil {
						p.s2cFwd.Add(1)
					}
				})
				continue
			}
			if _, err := p.front.WriteToUDP(buf[:n], cli); err == nil {
				p.s2cFwd.Add(1)
			}
		}
	}()
	t.Cleanup(func() {
		_ = p.front.Close()
		_ = p.back.Close()
		p.wg.Wait()
	})
	return p
}

func (p *udpBlackholeProxy) addr() string {
	return p.front.LocalAddr().String()
}

func (p *udpBlackholeProxy) setBlackhole(on bool) {
	p.blackhole.Store(on)
}

func (p *udpBlackholeProxy) setS2CDelayMs(ms int64) {
	p.s2cDelayMs.Store(ms)
}

func TestEarlyHandoverTwoProcessStandalone(t *testing.T) {
	if *earlyHandoverBin == "" {
		t.Skip("-early-handover-bin not set (run via `zig build exp-early-handover`)")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	dir := t.TempDir()
	relayExe := filepath.Join(dir, "octoii-relay")
	build := exec.CommandContext(ctx, "go", "build", "-o", relayExe, "github.com/octoii-works/octoii-net/relay/cmd/octoii-relay")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build octoii-relay: %v: %s", err, out)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	crtPath := filepath.Join(dir, "relay.crt")
	keyPath := filepath.Join(dir, "relay.key")
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}

	// Deterministic identities matching `early_handover.zig`: host=0x91, client=0x92, sibling=0x93
	hostHex := pubHexFromSeed(0x91)
	relayPort := freeLocalPort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)

	relayCmd, err := startManagedRelayCLI(ctx, relayExe, relayAddr, crtPath, keyPath,
		"-managed-host", hostHex,
		"-max-managed-contacts-per-host", "8",
		"-max-sessions-per-peer", "4",
		"-max-return-routes-per-dialer", "4",
	)
	if err != nil {
		t.Fatalf("start managed octoii-relay: %v", err)
	}
	defer func() { _ = stopRelayCleanly(relayCmd) }()

	// Process 1: Host (single stable Endpoint: Direct UDP + Managed Relay Host).
	hostProc := startPeerProc(t, ctx, "host", *earlyHandoverBin, "host", relayAddr, crtPath)
	readyLine := hostProc.expectLine(t, 10*time.Second)
	t.Logf("[host] %s", readyLine)
	if !strings.HasPrefix(readyLine, "READY ") {
		t.Fatalf("unexpected host READY line: %q", readyLine)
	}
	hostDirectPort := int(parseKVUint64(t, readyLine, "direct_port"))
	hostRealDirectAddr := fmt.Sprintf("127.0.0.1:%d", hostDirectPort)

	// In-process bidirectional UDP blackhole proxy sitting ONLY in front of `client`'s Direct endpoint.
	proxy := startUDPBlackholeProxy(t, hostDirectPort)

	// Process 2: Client (single OS event loop owning fixed Direct-only + fixed Relay-only same-identity endpoints + sibling).
	cliProc := startPeerProc(t, ctx, "client", *earlyHandoverBin, "client", proxy.addr(), hostRealDirectAddr, relayAddr, crtPath)
	cliProc.expectExact(t, "CLIENT_READY", 10*time.Second)

	// Step 1: Establish live Direct connection + live Sibling connection (Relay still cold/unattached).
	cliProc.send(t, "CONNECT_INITIAL")
	initLine := cliProc.expectLine(t, 10*time.Second)
	t.Logf("[client] %s", initLine)
	if !strings.HasPrefix(initLine, "INITIAL_OK ") || parseKVUint64(t, initLine, "relay_attached") != 0 {
		t.Fatalf("unexpected INITIAL_OK: %q", initLine)
	}

	// Step 2: Cold start Relay standby measurement + parallel quota check (keep Direct live!).
	cliProc.send(t, "COLD_CANDIDATE")
	coldLine := cliProc.expectLine(t, 10*time.Second)
	t.Logf("[client] %s", coldLine)
	if !strings.HasPrefix(coldLine, "COLD_OK ") {
		t.Fatalf("unexpected COLD_OK: %q", coldLine)
	}
	if parseKVUint64(t, coldLine, "direct_conns") != 1 ||
		parseKVUint64(t, coldLine, "relay_conns_during") != 1 ||
		parseKVUint64(t, coldLine, "relay_conns_after") != 0 {
		t.Fatalf("unexpected quota counts in COLD_OK: %q", coldLine)
	}

	// Step 3: Warm standby jitter recovery -> cancelOp + close late-arriving successful loser!
	cliProc.send(t, "WARM_JITTER_CANCEL")
	jitterLine := cliProc.expectLine(t, 10*time.Second)
	t.Logf("[client] %s", jitterLine)
	if !strings.HasPrefix(jitterLine, "JITTER_CANCEL_OK ") ||
		parseKVUint64(t, jitterLine, "relay_conns_after") != 0 {
		t.Fatalf("unexpected JITTER_CANCEL_OK: %q", jitterLine)
	}

	// Step 4: Pre-blackhole mutating input (`MUTATE:1`) so server state is non-trivial (`mut_count == 1`).
	cliProc.send(t, "PRE_BLACKHOLE_MUTATE")
	cliProc.expectExact(t, "PRE_BH_OK last_mut_seq=1", 10*time.Second)

	// Step 5: Engage bidirectional Direct UDP blackhole WITHOUT closing sockets!
	c2sDropBefore := proxy.c2sDropped.Load()
	s2cDropBefore := proxy.s2cDropped.Load()
	proxy.setBlackhole(true)

	// Trigger a server->client datagram on the Direct connection during blackhole so BOTH
	// directions (c2s AND s2c) are demonstrably blackholed with sockets left open!
	hostProc.send(t, "PUSH_S2C")
	pushLine := hostProc.expectLine(t, 5*time.Second)
	t.Logf("[host] %s", pushLine)
	if pushLine != "PUSH_S2C_SENT ok=1" {
		t.Fatalf("unexpected PUSH_S2C reply: %q", pushLine)
	}

	cliProc.send(t, "BLACKHOLE_HANDOVER")
	handoverLine := cliProc.expectLine(t, 10*time.Second)
	t.Logf("[client] %s", handoverLine)
	if !strings.HasPrefix(handoverLine, "HANDOVER_OK ") {
		t.Fatalf("unexpected HANDOVER_OK: %q", handoverLine)
	}
	if parseKVUint64(t, handoverLine, "active_gen") != 2 ||
		parseKVUint64(t, handoverLine, "dup_rejected") != 1 ||
		parseKVUint64(t, handoverLine, "orig_still_open") != 1 ||
		parseKVUint64(t, handoverLine, "replayed_bytes") != 0 ||
		parseKVUint64(t, handoverLine, "mut_count") != 2 {
		t.Fatalf("unexpected HANDOVER_OK invariants: %q", handoverLine)
	}
	c2sDropDuring := proxy.c2sDropped.Load() - c2sDropBefore
	s2cDropDuring := proxy.s2cDropped.Load() - s2cDropBefore
	t.Logf("[proxy] during_blackhole c2s_dropped=%d s2c_dropped=%d c2s_fwd=%d s2c_fwd=%d",
		c2sDropDuring, s2cDropDuring, proxy.c2sFwd.Load(), proxy.s2cFwd.Load())
	if c2sDropDuring == 0 || s2cDropDuring == 0 {
		t.Fatalf("expected bidirectional UDP drops during blackhole, got c2s=%d s2c=%d", c2sDropDuring, s2cDropDuring)
	}

	// Step 6: Lift bidirectional UDP blackhole while original Direct is STILL open ->
	// late original response arrives and MUST be rejected by application generation guard!
	proxy.setBlackhole(false)
	cliProc.send(t, "VERIFY_LATE_ORIGINAL")
	lateLine := cliProc.expectLine(t, 12*time.Second)
	t.Logf("[client] %s", lateLine)
	if !strings.HasPrefix(lateLine, "LATE_ORIG_OK ") ||
		parseKVUint64(t, lateLine, "late_rejected") != 1 ||
		parseKVUint64(t, lateLine, "active_gen") != 2 ||
		parseKVUint64(t, lateLine, "direct_conns") != 0 ||
		parseKVUint64(t, lateLine, "relay_conns") != 1 {
		t.Fatalf("unexpected LATE_ORIG_OK: %q", lateLine)
	}

	// Verify Host-side stats before revocation: exact mut_count=2, last_mut_seq=3 (zero replay of seq=2!).
	hostProc.send(t, "STATS")
	statsPreRev := hostProc.expectLine(t, 5*time.Second)
	t.Logf("[host] %s", statsPreRev)
	if parseKVUint64(t, statsPreRev, "mut_count") != 2 ||
		parseKVUint64(t, statsPreRev, "last_mut_seq") != 3 ||
		parseKVUint64(t, statsPreRev, "verify_count") < 4 ||
		parseKVUint64(t, statsPreRev, "resume_count") != 1 {
		t.Fatalf("unexpected HOST_STATS pre-revoke: %q", statsPreRev)
	}

	// Step 7: Open a second live Direct connection alongside live Relay, then engage blackhole
	// so a pending dial is in-flight when `submitRevokePeer` fires on BOTH fixed client endpoints!
	cliProc.send(t, "OPEN_D2_FOR_REVOKE")
	d2Line := cliProc.expectLine(t, 10*time.Second)
	t.Logf("[client] %s", d2Line)
	if !strings.HasPrefix(d2Line, "D2_READY ") {
		t.Fatalf("unexpected D2_READY: %q", d2Line)
	}
	proxy.setBlackhole(true)
	cliProc.send(t, "REVOKE_BOTH_CLIENT_ENDPOINTS")
	cliRevLine := cliProc.expectLine(t, 10*time.Second)
	t.Logf("[client] %s", cliRevLine)
	if cliRevLine != "CLIENT_REVOKE_OK direct_revoked=1 relay_revoked=1 pending_invalidated=1 both_dial_blocked=1 sibling_ok=1" {
		t.Fatalf("unexpected CLIENT_REVOKE_OK: %q", cliRevLine)
	}
	proxy.setBlackhole(false)

	// Step 8: Revoke `client_peer` on Host + remove from managed Relay contacts, verify both Direct & Relay denied, sibling survives!
	hostProc.send(t, "REVOKE_CLIENT")
	hostRevLine := hostProc.expectLine(t, 10*time.Second)
	t.Logf("[host] %s", hostRevLine)
	if !strings.HasPrefix(hostRevLine, "HOST_REVOKED_OK ") {
		t.Fatalf("unexpected HOST_REVOKED_OK: %q", hostRevLine)
	}

	cliProc.send(t, "VERIFY_HOST_REVOCATION")
	verifyRevLine := cliProc.expectLine(t, 10*time.Second)
	t.Logf("[client] %s", verifyRevLine)
	if verifyRevLine != "HOST_REVOKE_VERIFIED direct_denied=1 relay_denied=1 sibling_ok=1" {
		t.Fatalf("unexpected HOST_REVOKE_VERIFIED: %q", verifyRevLine)
	}

	// Step 9: Clean zero-leak teardown of both processes.
	cliProc.send(t, "QUIT")
	cliExit := cliProc.expectLine(t, 10*time.Second)
	t.Logf("[client] %s", cliExit)
	if !strings.HasPrefix(cliExit, "CLIENT_CLEAN_EXIT ") {
		t.Fatalf("unexpected client clean exit: %q", cliExit)
	}
	cliProc.waitExit(t, 5*time.Second)

	hostProc.send(t, "STATS")
	statsEnd := hostProc.expectLine(t, 5*time.Second)
	t.Logf("[host] %s", statsEnd)

	hostProc.send(t, "QUIT")
	hostProc.expectExact(t, "HOST_CLEAN_EXIT", 10*time.Second)
	hostProc.waitExit(t, 5*time.Second)

	// Subtest 2: Experimental 0.6.2 Direct-only coalesced probe driving two-process early handover
	// (reusing the exact standalone Go Relay + two-process fixture!).
	t.Run("DirectProbeTriggered_UpgradedPair", func(t *testing.T) {
		hp := startPeerProc(t, ctx, "host-exp", *earlyHandoverBin, "host", relayAddr, crtPath, "--exp-direct-probe")
		rdy := hp.expectLine(t, 10*time.Second)
		t.Logf("[host-exp] %s", rdy)
		hPort := int(parseKVUint64(t, rdy, "direct_port"))
		hReal := fmt.Sprintf("127.0.0.1:%d", hPort)
		px := startUDPBlackholeProxy(t, hPort)

		cp := startPeerProc(t, ctx, "client-exp", *earlyHandoverBin, "client", px.addr(), hReal, relayAddr, crtPath, "--exp-direct-probe")
		cp.expectExact(t, "CLIENT_READY", 10*time.Second)

		cp.send(t, "CONNECT_INITIAL")
		t.Logf("[client-exp] %s", cp.expectLine(t, 10*time.Second))

		// Warm up Relay standby lease.
		cp.send(t, "COLD_CANDIDATE")
		t.Logf("[client-exp] %s", cp.expectLine(t, 10*time.Second))

		// 32 concurrent views on healthy Direct + conflicting budget rejection!
		cp.send(t, "PROBE_DIRECT_32_HEALTHY")
		p32 := cp.expectLine(t, 10*time.Second)
		t.Logf("[client-exp] %s", p32)
		if p32 != "PROBE_32_OK challenges=1 coalesced=31 conflicts=1 peer_supported=1" {
			t.Fatalf("unexpected PROBE_32_OK: %q", p32)
		}

		cp.send(t, "PRE_BLACKHOLE_MUTATE")
		cp.expectExact(t, "PRE_BH_OK last_mut_seq=1", 10*time.Second)

		// Engage bidirectional UDP blackhole (sockets left open) -> 32 views detect `.suspect` early ->
		// trigger warm Relay handover while original Direct stays open!
		px.setBlackhole(true)
		hp.send(t, "PUSH_S2C")
		hp.expectExact(t, "PUSH_S2C_SENT ok=1", 5*time.Second)

		cp.send(t, "PROBE_DIRECT_BLACKHOLE_32")
		bhSus := cp.expectLine(t, 10*time.Second)
		t.Logf("[client-exp] %s", bhSus)
		if !strings.HasPrefix(bhSus, "PROBE_BH_SUSPECT_OK views=32 ") {
			t.Fatalf("unexpected PROBE_BH_SUSPECT_OK: %q", bhSus)
		}

		cp.send(t, "BLACKHOLE_HANDOVER")
		ho := cp.expectLine(t, 10*time.Second)
		t.Logf("[client-exp] %s", ho)
		if !strings.HasPrefix(ho, "HANDOVER_OK ") || parseKVUint64(t, ho, "replayed_bytes") != 0 {
			t.Fatalf("unexpected HANDOVER_OK: %q", ho)
		}

		// Relay-only connection MUST explicitly report `.unsupported_or_unknown` (0 Direct UDP probes!).
		cp.send(t, "PROBE_RELAY_UNSUPPORTED")
		cp.expectExact(t, "PROBE_RELAY_UNSUPPORTED_OK outcome=unsupported_or_unknown", 5*time.Second)

		// Lift blackhole, add 140ms s2c delay to exercise late probe reply rejection (`stale_ignored >= 1`)
		// followed by `.recovered`!
		px.setBlackhole(false)
		px.setS2CDelayMs(140)
		cp.send(t, "PROBE_LATE_REPLY_AND_RECOVER")
		lateRec := cp.expectLine(t, 10*time.Second)
		t.Logf("[client-exp] %s", lateRec)
		if !strings.HasPrefix(lateRec, "PROBE_LATE_RECOVER_OK ") || parseKVUint64(t, lateRec, "stale_ignored") < 1 {
			t.Fatalf("unexpected PROBE_LATE_RECOVER_OK: %q", lateRec)
		}
		px.setS2CDelayMs(0)

		cp.send(t, "VERIFY_LATE_ORIGINAL")
		t.Logf("[client-exp] %s", cp.expectLine(t, 12*time.Second))

		cp.send(t, "QUIT")
		t.Logf("[client-exp] %s", cp.expectLine(t, 10*time.Second))
		cp.waitExit(t, 5*time.Second)
		hp.send(t, "QUIT")
		hp.expectExact(t, "HOST_CLEAN_EXIT", 10*time.Second)
		hp.waitExit(t, 5*time.Second)
	})

	// Subtest 3: Upgraded 0.6.2 Client vs Unmodified Default 0.6.1 Host (no `--exp-direct-probe` on Host).
	// Verifies explicit TLS negotiation prevents unconfirmed probing: `.unsupported_or_unknown`, 0 probes, NEVER `.suspect`!
	t.Run("DirectProbe_UpgradedClient_Vs_Default061Host", func(t *testing.T) {
		hp := startPeerProc(t, ctx, "host-061", *earlyHandoverBin, "host", relayAddr, crtPath)
		rdy := hp.expectLine(t, 10*time.Second)
		hPort := int(parseKVUint64(t, rdy, "direct_port"))
		hReal := fmt.Sprintf("127.0.0.1:%d", hPort)
		px := startUDPBlackholeProxy(t, hPort)

		cp := startPeerProc(t, ctx, "client-exp2", *earlyHandoverBin, "client", px.addr(), hReal, relayAddr, crtPath, "--exp-direct-probe")
		cp.expectExact(t, "CLIENT_READY", 10*time.Second)

		cp.send(t, "CONNECT_INITIAL")
		t.Logf("[client-exp2] %s", cp.expectLine(t, 10*time.Second))

		cp.send(t, "PROBE_DIRECT_UNSUPPORTED")
		uLine := cp.expectLine(t, 10*time.Second)
		t.Logf("[client-exp2] %s", uLine)
		if uLine != "PROBE_UNSUPPORTED_OK outcome=unsupported_or_unknown challenges=0 peer_supported=0" {
			t.Fatalf("unexpected PROBE_UNSUPPORTED_OK: %q", uLine)
		}

		cp.send(t, "QUIT")
		t.Logf("[client-exp2] %s", cp.expectLine(t, 10*time.Second))
		cp.waitExit(t, 5*time.Second)
		hp.send(t, "QUIT")
		hp.expectExact(t, "HOST_CLEAN_EXIT", 10*time.Second)
		hp.waitExit(t, 5*time.Second)
	})
}
