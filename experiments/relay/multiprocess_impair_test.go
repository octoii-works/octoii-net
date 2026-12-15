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
	"strconv"
	"strings"
	"testing"
	"time"
)

var impairPeerExe = flag.String("impair-peer", "", "compiled Zig multi-process impairment & stress peer executable")

type proxyStats struct {
	c2sQuic  uint64
	s2cQuic  uint64
	c2sProbe uint64
	s2cProbe uint64
	c2sStun  uint64
	s2cStun  uint64
	sendErr  uint64
	loss     uint64
	qdrop    uint64
	mtuDrop  uint64
	bhDrop   uint64
	paced    uint64
	delayed  uint64
}

func (a proxyStats) delta(b proxyStats) proxyStats {
	return proxyStats{
		c2sQuic:  a.c2sQuic - b.c2sQuic,
		s2cQuic:  a.s2cQuic - b.s2cQuic,
		c2sProbe: a.c2sProbe - b.c2sProbe,
		s2cProbe: a.s2cProbe - b.s2cProbe,
		c2sStun:  a.c2sStun - b.c2sStun,
		s2cStun:  a.s2cStun - b.s2cStun,
		sendErr:  a.sendErr - b.sendErr,
		loss:     a.loss - b.loss,
		qdrop:    a.qdrop - b.qdrop,
		mtuDrop:  a.mtuDrop - b.mtuDrop,
		bhDrop:   a.bhDrop - b.bhDrop,
		paced:    a.paced - b.paced,
		delayed:  a.delayed - b.delayed,
	}
}

func parseKVUint64(t *testing.T, line, key string) uint64 {
	t.Helper()
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, key+"=") {
			v, err := strconv.ParseUint(strings.TrimPrefix(f, key+"="), 10, 64)
			if err != nil {
				t.Fatalf("parse %s in %q: %v", key, line, err)
			}
			return v
		}
	}
	t.Fatalf("missing key %s in %q", key, line)
	return 0
}

func queryProxyStats(t *testing.T, proxy *managedProc) proxyStats {
	t.Helper()
	proxy.send(t, "STATS")
	line := proxy.expectLine(t, 5*time.Second)
	if !strings.HasPrefix(line, "PROXY_STATS ") {
		t.Fatalf("unexpected PROXY_STATS line: %q", line)
	}
	return proxyStats{
		c2sQuic:  parseKVUint64(t, line, "c2s_quic"),
		s2cQuic:  parseKVUint64(t, line, "s2c_quic"),
		c2sProbe: parseKVUint64(t, line, "c2s_probe"),
		s2cProbe: parseKVUint64(t, line, "s2c_probe"),
		c2sStun:  parseKVUint64(t, line, "c2s_stun"),
		s2cStun:  parseKVUint64(t, line, "s2c_stun"),
		sendErr:  parseKVUint64(t, line, "send_err"),
		loss:     parseKVUint64(t, line, "loss"),
		qdrop:    parseKVUint64(t, line, "qdrop"),
		mtuDrop:  parseKVUint64(t, line, "mtu_drop"),
		bhDrop:   parseKVUint64(t, line, "bh_drop"),
		paced:    parseKVUint64(t, line, "paced"),
		delayed:  parseKVUint64(t, line, "delayed"),
	}
}

func startStandaloneRelayCustom(ctx context.Context, exe, addr, crt, keyfile, allowed string, maxSessionsPerPeer int) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, exe,
		"-listen", addr,
		"-tls-cert", crt,
		"-tls-key", keyfile,
		"-allow-file", allowed,
		"-max-pending-upgrades", "16",
		"-max-live-peers", "16",
		"-max-sessions-per-peer", strconv.Itoa(maxSessionsPerPeer),
		"-max-return-routes-per-dialer", "8",
	)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if conn, err := net.DialTimeout("tcp4", addr, 100*time.Millisecond); err == nil {
			conn.Close()
			return cmd, nil
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil, fmt.Errorf("relay did not start on %s", addr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func buildImpairRelayFixture(t *testing.T, ctx context.Context) (relayBin, addr, port, crt, keyfile, allowed string) {
	t.Helper()
	dir := t.TempDir()
	relayBin = filepath.Join(dir, "octoii-relay")
	build := exec.CommandContext(ctx, "go", "build", "-o", relayBin, "github.com/octoii-works/octoii-net/relay/cmd/octoii-relay")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build octoii-relay: %v\n%s", err, out)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	writeFile := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	crt = writeFile("tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyfile = writeFile("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	var peers []byte
	for _, seed := range []byte{0x41, 0x42, 0x43} {
		_, id, err := identity(seed)
		if err != nil {
			t.Fatal(err)
		}
		peers = fmt.Appendf(peers, "%x\n", id)
	}
	allowed = writeFile("peers", peers)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr = ln.Addr().String()
	ln.Close()
	_, port, err = net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func checkBothPathStable(t *testing.T, proc *managedProc, wantActive string, wantCliSw, wantSrvSw uint64) {
	t.Helper()
	proc.send(t, "CLI_PATH")
	cliLine := proc.expectLine(t, 5*time.Second)
	cliFields := strings.Fields(cliLine)
	if len(cliFields) != 4 || cliFields[0] != "CLI_PATH" || cliFields[1] != wantActive {
		t.Fatalf("%s unexpected CLI_PATH: %q (want %s)", proc.name, cliLine, wantActive)
	}
	gotCliSw, _ := strconv.ParseUint(cliFields[3], 10, 64)
	if gotCliSw != wantCliSw {
		t.Fatalf("%s CLI switches drifted: got %d want %d (%q)", proc.name, gotCliSw, wantCliSw, cliLine)
	}

	proc.send(t, "SRV_PATH")
	srvLine := proc.expectLine(t, 5*time.Second)
	srvFields := strings.Fields(srvLine)
	if len(srvFields) != 4 || srvFields[0] != "SRV_PATH" || srvFields[1] != wantActive {
		t.Fatalf("%s unexpected SRV_PATH: %q (want %s)", proc.name, srvLine, wantActive)
	}
	gotSrvSw, _ := strconv.ParseUint(srvFields[3], 10, 64)
	if gotSrvSw != wantSrvSw {
		t.Fatalf("%s SRV switches drifted: got %d want %d (%q)", proc.name, gotSrvSw, wantSrvSw, srvLine)
	}
}

func TestMultiProcessImpairmentAndStress(t *testing.T) {
	if *impairPeerExe == "" {
		t.Skip("pass -impair-peer <compiled multi_process_impair exe> (run via zig build exp-multi-process-impair -Dlibjuice-prefix=...)")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	// Skip cleanly if compiled without -Dlibjuice-prefix=...
	probe := startPeerProc(t, ctx, "ice-probe", *impairPeerExe, "ice-probe")
	probeLine := probe.expectLine(t, 5*time.Second)
	probe.waitExit(t, 5*time.Second)
	if probeLine == "ICE_DISABLED" {
		t.Skip("ICE disabled in this build (pass -Dlibjuice-prefix=...)")
	}
	if probeLine != "ICE_ENABLED" {
		t.Fatalf("unexpected ice-probe output: %q", probeLine)
	}

	// =========================================================================
	// Subtest 1: Targeted Weak-Network Impairment on Client A ONLY while
	// same-PeerId same-ALPN Client B, stable Listener L, and Unrelated U stay unaffected.
	// =========================================================================
	t.Run("PerInstanceImpairment_A_Only_B_Unaffected", func(t *testing.T) {
		relayBin, addr, port, crt, keyfile, allowed := buildImpairRelayFixture(t, ctx)
		relayCmd, err := startStandaloneRelayCustom(ctx, relayBin, addr, crt, keyfile, allowed, 8)
		if err != nil {
			t.Fatal(err)
		}
		stopRelay := func() {
			t.Helper()
			if relayCmd != nil && relayCmd.ProcessState == nil {
				_ = relayCmd.Process.Signal(os.Interrupt)
				_ = relayCmd.Wait()
				relayCmd = nil
			}
		}
		defer stopRelay()

		// Start standalone loopback STUN + Stage 4C ImpairmentCore UDP proxy.
		proxy := startPeerProc(t, ctx, "ice-proxy", *impairPeerExe, "ice-proxy")
		pReady := proxy.expectLine(t, 5*time.Second)
		pFields := strings.Fields(pReady)
		if len(pFields) != 3 || pFields[0] != "PROXY_READY" {
			t.Fatalf("unexpected proxy ready line: %q", pReady)
		}
		stunPortA, stunPortB := pFields[1], pFields[2]

		// Start Server S (bound to stunPortB), stable Device listener L (route_id=0),
		// Client B (pure loopback host, stun=0), Client A (proxy srflx, stunPortA), Unrelated U (relay).
		srv := startPeerProc(t, ctx, "imp-server", *impairPeerExe, "relay-server-impair", "0x41", port, crt, "ark/v1", "0x42", "0x43", stunPortB)
		srv.expectExact(t, "READY", 8*time.Second)

		devL := startPeerProc(t, ctx, "imp-dev-listener", *impairPeerExe, "relay-listener-hold", "0x42", "0x41", port, crt)
		devL.expectExact(t, "LISTENER_READY", 8*time.Second)

		cliB := startPeerProc(t, ctx, "imp-B", *impairPeerExe, "relay-dialer-impair", "0x42", "0x41", port, crt, "ark/v1", "B", "0")
		cliA := startPeerProc(t, ctx, "imp-A", *impairPeerExe, "relay-dialer-impair", "0x42", "0x41", port, crt, "ark/v1", "A", stunPortA)
		cliU := startPeerProc(t, ctx, "imp-U", *impairPeerExe, "relay-dialer-impair", "0x43", "0x41", port, crt, "ark/v1", "U", "0")
		cliB.expectExact(t, "CONNECTED", 8*time.Second)
		cliA.expectExact(t, "CONNECTED", 8*time.Second)
		cliU.expectExact(t, "CONNECTED", 8*time.Second)
		cliU.send(t, "ECHO u-init")
		cliU.expectExact(t, "ECHO_OK u-init", 5*time.Second)

		// Upgrade B FIRST (pure loopback typ host, zero proxy!), then A through host-stripped proxy!
		cliB.send(t, "NEGOTIATE_DIRECT")
		cliB.expectExact(t, "ICE_DIRECT 1", 8*time.Second)
		cliB.send(t, "WAIT_BOTH_PATH direct 6000")
		bInit := cliB.expectLine(t, 8*time.Second)
		if !strings.HasPrefix(bInit, "BOTH_PATH direct ") {
			t.Fatalf("B failed direct convergence: %q", bInit)
		}

		cliA.send(t, "NEGOTIATE_PROXY")
		cliA.expectExact(t, "ICE_DIRECT 1", 8*time.Second)
		cliA.send(t, "WAIT_BOTH_PATH direct 6000")
		aInit := cliA.expectLine(t, 8*time.Second)
		if !strings.HasPrefix(aInit, "BOTH_PATH direct ") {
			t.Fatalf("A failed proxy direct convergence: %q", aInit)
		}
		t.Logf("initial direct convergence: A=[%s] B=[%s]", aInit, bInit)

		// Window 1: Clean direct baseline on BOTH A (proxy) and B (unimpaired host).
		p0 := queryProxyStats(t, proxy)
		cliA.send(t, "ECHO_RTT 20 2500")
		aBase := cliA.expectLine(t, 8*time.Second)
		cliB.send(t, "ECHO_RTT 20 2500")
		bBase := cliB.expectLine(t, 8*time.Second)
		p1 := queryProxyStats(t, proxy).delta(p0)
		if parseKVUint64(t, aBase, "to") != 0 || parseKVUint64(t, bBase, "to") != 0 {
			t.Fatalf("unexpected baseline timeouts: A=%q B=%q", aBase, bBase)
		}
		if p1.c2sQuic == 0 || p1.s2cQuic == 0 || p1.sendErr != 0 {
			t.Fatalf("A baseline did not transit proxy cleanly: %+v", p1)
		}
		checkBothPathStable(t, cliA, "direct", 1, 1)
		checkBothPathStable(t, cliB, "direct", 1, 1)
		t.Logf("[W1 baseline] A=(%s, quic=%d/%d probe=%d/%d) B=(%s)", aBase, p1.c2sQuic, p1.s2cQuic, p1.c2sProbe, p1.s2cProbe, bBase)

		// Window 2: Inject Delay (25ms OWD = 50ms base RTT) + Loss (5% = 50,000 ppm) on A ONLY!
		proxy.send(t, "SPEC 25 50000 0 1500 0")
		proxy.expectExact(t, "SPEC_OK", 5*time.Second)
		p2Before := queryProxyStats(t, proxy)
		cliA.send(t, "ECHO_RTT 20 3000")
		cliB.send(t, "ECHO_RTT 20 2000")
		aImp := cliA.expectLine(t, 12*time.Second)
		bImp := cliB.expectLine(t, 8*time.Second)
		p2 := queryProxyStats(t, proxy).delta(p2Before)
		aP50 := parseKVUint64(t, aImp, "p50")
		bP50 := parseKVUint64(t, bImp, "p50")
		if parseKVUint64(t, aImp, "to") != 0 || parseKVUint64(t, bImp, "to") != 0 {
			t.Fatalf("unexpected timeouts under delay+loss: A=%q B=%q", aImp, bImp)
		}
		if p2.c2sQuic == 0 || p2.s2cQuic == 0 || p2.delayed == 0 || p2.loss == 0 || p2.sendErr != 0 {
			t.Fatalf("expected impaired proxy transit, delay, and loss on A, got %+v", p2)
		}
		if aP50 < 40_000 {
			t.Fatalf("A p50 RTT (%d us) too low for 50ms base RTT impairment (bypassed proxy?)", aP50)
		}
		if bP50 >= 25_000 {
			t.Fatalf("B p50 RTT (%d us) unexpectedly affected by A's impairment!", bP50)
		}
		checkBothPathStable(t, cliA, "direct", 1, 1)
		checkBothPathStable(t, cliB, "direct", 1, 1)
		t.Logf("[W2 delay+loss A-only] A=(%s, quic=%d/%d delayed=%d loss=%d) B=(%s, switches=1/1)", aImp, p2.c2sQuic, p2.s2cQuic, p2.delayed, p2.loss, bImp)

		// Verify pacing independently of MTU fallback, including a full receiver acknowledgement.
		proxy.send(t, "SPEC 10 0 1500000 1500 0")
		proxy.expectExact(t, "SPEC_OK", 5*time.Second)
		rateBefore := queryProxyStats(t, proxy)
		cliA.send(t, "THROUGHPUT 262144")
		rateLine := cliA.expectLine(t, 15*time.Second)
		rate := queryProxyStats(t, proxy).delta(rateBefore)
		if !strings.HasPrefix(rateLine, "THRU_OK ") || parseKVUint64(t, rateLine, "bytes") != 262144 ||
			parseKVUint64(t, rateLine, "kbps") > 1500 || rate.paced == 0 || rate.sendErr != 0 ||
			rate.c2sQuic == 0 || rate.s2cQuic == 0 || rate.mtuDrop != 0 {
			t.Fatalf("invalid rate measurement: %s %+v", rateLine, rate)
		}
		checkBothPathStable(t, cliA, "direct", 1, 1)
		checkBothPathStable(t, cliB, "direct", 1, 1)
		t.Logf("[rate only] %s paced=%d quic=%d/%d", rateLine, rate.paced, rate.c2sQuic, rate.s2cQuic)

		// Window 3: Inject Rate (1.5 Mbps) + MTU (900 B < 1200 B probe) on A ONLY ->
		// A falls back to `.relay`, original stream continuous, B stays `.direct` (1/1) ->
		// Lift MTU to 1500 B -> A recovers to `.direct` (3/3)!
		p3Before := queryProxyStats(t, proxy)
		proxy.send(t, "SPEC 10 0 1500000 900 0")
		proxy.expectExact(t, "SPEC_OK", 5*time.Second)
		cliA.send(t, "WAIT_BOTH_PATH relay 6000")
		aMtuFb := cliA.expectLine(t, 8*time.Second)
		p3Fb := queryProxyStats(t, proxy).delta(p3Before)
		if p3Fb.mtuDrop == 0 {
			t.Fatalf("expected mtu_drop > 0 on A MTU=900 fallback, got %+v", p3Fb)
		}
		cliA.send(t, "ECHO a-during-mtu-relay")
		cliA.expectExact(t, "ECHO_OK a-during-mtu-relay", 5*time.Second)
		checkBothPathStable(t, cliA, "relay", 2, 2)
		checkBothPathStable(t, cliB, "direct", 1, 1)
		cliB.send(t, "ECHO b-unaffected-mtu")
		cliB.expectExact(t, "ECHO_OK b-unaffected-mtu", 5*time.Second)

		// Lift MTU -> A recovers back to `.direct`!
		proxy.send(t, "SPEC 0 0 0 1500 0")
		proxy.expectExact(t, "SPEC_OK", 5*time.Second)
		cliA.send(t, "WAIT_BOTH_PATH direct 6000")
		aMtuRec := cliA.expectLine(t, 8*time.Second)
		p3RecBefore := queryProxyStats(t, proxy)
		cliA.send(t, "ECHO a-after-mtu-recover")
		cliA.expectExact(t, "ECHO_OK a-after-mtu-recover", 5*time.Second)
		p3Rec := queryProxyStats(t, proxy).delta(p3RecBefore)
		if p3Rec.c2sQuic == 0 || p3Rec.s2cQuic == 0 {
			t.Fatalf("expected direct QUIC transit on A after MTU recovery, got %+v", p3Rec)
		}
		checkBothPathStable(t, cliA, "direct", 3, 3)
		checkBothPathStable(t, cliB, "direct", 1, 1)
		t.Logf("[W3 rate+mtu A-only] fallback=[%s mtu_drop=%d] recover=[%s quic=%d/%d] B=direct(1/1)", aMtuFb, p3Fb.mtuDrop, aMtuRec, p3Rec.c2sQuic, p3Rec.s2cQuic)

		// Window 4: Blackhole A ONLY (Relay UP) -> fallback `.relay` (0 proxy delivery during window!)
		// -> lift blackhole -> recover `.direct` (switches 5/5), while B stays `.direct` (1/1)!
		proxy.send(t, "SPEC 0 0 0 1500 1")
		proxy.expectExact(t, "SPEC_OK", 5*time.Second)
		cliA.send(t, "WAIT_BOTH_PATH relay 6000")
		aBhFb := cliA.expectLine(t, 8*time.Second)
		p4RelayBefore := queryProxyStats(t, proxy)
		cliA.send(t, "ECHO_RTT 10 2500")
		aBhRtt := cliA.expectLine(t, 8*time.Second)
		p4Relay := queryProxyStats(t, proxy).delta(p4RelayBefore)
		if parseKVUint64(t, aBhRtt, "to") != 0 {
			t.Fatalf("unexpected timeouts on A Relay fallback: %q", aBhRtt)
		}
		if p4Relay.c2sQuic != 0 || p4Relay.s2cQuic != 0 || p4Relay.c2sProbe != 0 || p4Relay.s2cProbe != 0 {
			t.Fatalf("expected zero proxy delivery during A blackhole Relay window, got %+v", p4Relay)
		}
		checkBothPathStable(t, cliA, "relay", 4, 4)
		checkBothPathStable(t, cliB, "direct", 1, 1)
		cliB.send(t, "ECHO b-unaffected-blackhole")
		cliB.expectExact(t, "ECHO_OK b-unaffected-blackhole", 5*time.Second)
		cliU.send(t, "ECHO u-unaffected-blackhole")
		cliU.expectExact(t, "ECHO_OK u-unaffected-blackhole", 5*time.Second)

		// Lift blackhole -> A recovers to `.direct`!
		proxy.send(t, "SPEC 0 0 0 1500 0")
		proxy.expectExact(t, "SPEC_OK", 5*time.Second)
		cliA.send(t, "WAIT_BOTH_PATH direct 6000")
		aBhRec := cliA.expectLine(t, 8*time.Second)
		p4RecBefore := queryProxyStats(t, proxy)
		cliA.send(t, "ECHO a-after-bh-recover")
		cliA.expectExact(t, "ECHO_OK a-after-bh-recover", 5*time.Second)
		p4Rec := queryProxyStats(t, proxy).delta(p4RecBefore)
		if p4Rec.c2sQuic == 0 || p4Rec.s2cQuic == 0 {
			t.Fatalf("expected direct QUIC transit after blackhole lift, got %+v", p4Rec)
		}
		checkBothPathStable(t, cliA, "direct", 5, 5)
		checkBothPathStable(t, cliB, "direct", 1, 1)
		t.Logf("[W4 blackhole A-only] fallback=[%s] relay_rtt=(%s) recover=[%s quic=%d/%d] B=direct(1/1)", aBhFb, aBhRtt, aBhRec, p4Rec.c2sQuic, p4Rec.s2cQuic)

		// Window 5: Stop Relay while A & B surviving `.direct`, then Blackhole A ONLY:
		// - U (`.relay`) closes immediately.
		// - A & B survive `.direct`.
		// - Blackhole A ONLY -> A explicitly hits `ConnectionLost` (zero replay!) and Server S reaps A,
		//   while B STILL exchanges echoes on its surviving `.direct` stream uninterrupted!
		stopRelay()
		cliU.send(t, "WAIT_CLOSED")
		cliU.expectExact(t, "OBSERVED_CLOSED", 5*time.Second)
		cliU.send(t, "QUIT")
		cliU.waitExit(t, 5*time.Second)
		devL.send(t, "QUIT")
		devL.waitExit(t, 5*time.Second)

		cliA.send(t, "ECHO a-relay-down-ok")
		cliB.send(t, "ECHO b-relay-down-ok")
		cliA.expectExact(t, "ECHO_OK a-relay-down-ok", 5*time.Second)
		cliB.expectExact(t, "ECHO_OK b-relay-down-ok", 5*time.Second)

		bhDownStart := time.Now()
		proxy.send(t, "SPEC 0 0 0 1500 1")
		proxy.expectExact(t, "SPEC_OK", 5*time.Second)
		cliA.send(t, "WAIT_CLOSED")
		deadline := time.After(10 * time.Second)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		echoes := 0
	waitClose:
		for {
			select {
			case result := <-cliA.lines:
				if result != "OBSERVED_CLOSED" {
					t.Fatalf("A closure: %q", result)
				}
				break waitClose
			case <-ticker.C:
				msg := fmt.Sprintf("b-while-a-down-%d", echoes)
				cliB.send(t, "ECHO "+msg)
				cliB.expectExact(t, "ECHO_OK "+msg, 2*time.Second)
				echoes++
			case <-deadline:
				t.Fatal("A did not close after losing both paths")
			}
		}
		if echoes == 0 {
			t.Fatal("B never echoed during A outage")
		}
		t.Logf("[W5] A observed closed after %v, B delivered %d echoes", time.Since(bhDownStart), echoes)
		checkBothPathStable(t, cliB, "direct", 1, 1)
		cliA.send(t, "ECHO a-must-be-lost")
		cliA.expectExact(t, "ECHO_ERR ConnectionLost", 5*time.Second)

		var srvReap string
		reapDl := time.Now().Add(10 * time.Second)
		for time.Now().Before(reapDl) {
			srv.send(t, "BUDGET_TIMERS")
			srvReap = srv.expectLine(t, 5*time.Second)
			if srvReap == "BUDGET_TIMERS conns=1 streams=1 queued=0 hs=0 timers=0" {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if srvReap != "BUDGET_TIMERS conns=1 streams=1 queued=0 hs=0 timers=0" {
			t.Fatalf("expected server to reap blackholed A leaving only surviving-direct B, got %q", srvReap)
		}
		t.Logf("[W5 relay-down + blackhole A] A ConnectionLost & reaped in %v (%s); verifying B survives", time.Since(bhDownStart).Round(time.Millisecond), srvReap)

		// B MUST still be 100% healthy on its surviving direct stream!
		cliB.send(t, "ECHO b-survives-a-blackhole-death")
		cliB.expectExact(t, "ECHO_OK b-survives-a-blackhole-death", 5*time.Second)

		cliA.send(t, "QUIT")
		cliA.waitExit(t, 5*time.Second)
		cliB.send(t, "CLOSE_BARRIER")
		cliB.expectExact(t, "CLOSED", 5*time.Second)
		cliB.waitExit(t, 5*time.Second)

		srv.send(t, "QUIT")
		finalBudget := srv.expectLine(t, 5*time.Second)
		if finalBudget != "FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0" {
			t.Fatalf("unexpected imp-server final budget: %q", finalBudget)
		}
		srv.waitExit(t, 5*time.Second)
		proxy.send(t, "QUIT")
		proxy.waitExit(t, 5*time.Second)
		t.Logf("imp-server %s", finalBudget)
	})

	// =========================================================================
	// Subtest 2: Concurrent Multi-Process Dials, Aggregate Per-PeerId Quota,
	// Primary + Active Bulk Overlap & Stalled-Read Backpressure, Repeated Exit/Reconnect
	// Churn, and Live Revocation Isolation.
	// =========================================================================
	t.Run("ConcurrentStress_BulkStall_Churn_Revoke_And_AggregateQuota", func(t *testing.T) {
		relayBin, addr, port, crt, keyfile, allowed := buildImpairRelayFixture(t, ctx)
		// Aggregate per-PeerId session quota = 4 (1 stable listener L + 3 dialers A/B/C = 4; 4th dialer D rejected!).
		relayCmd, err := startStandaloneRelayCustom(ctx, relayBin, addr, crt, keyfile, allowed, 4)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if relayCmd != nil && relayCmd.ProcessState == nil {
				_ = relayCmd.Process.Signal(os.Interrupt)
				_ = relayCmd.Wait()
			}
		}()

		srv := startPeerProc(t, ctx, "stress-server", *impairPeerExe, "relay-server-impair", "0x41", port, crt, "ark/v1", "0x42", "0x43", "0")
		srv.expectExact(t, "READY", 8*time.Second)

		devL := startPeerProc(t, ctx, "stress-L", *impairPeerExe, "relay-listener-hold", "0x42", "0x41", port, crt)
		devL.expectExact(t, "LISTENER_READY", 8*time.Second)
		cliU := startPeerProc(t, ctx, "stress-U", *impairPeerExe, "relay-dialer-impair", "0x43", "0x41", port, crt, "ark/v1", "U", "0")
		cliU.expectExact(t, "CONNECTED", 8*time.Second)

		// 1. Concurrent parallel dials: launch 3 same-PeerId (0x42) same-ALPN dialers A, B, C simultaneously!
		cliA := startPeerProc(t, ctx, "stress-A", *impairPeerExe, "relay-dialer-impair", "0x42", "0x41", port, crt, "ark/v1", "A", "0")
		cliB := startPeerProc(t, ctx, "stress-B", *impairPeerExe, "relay-dialer-impair", "0x42", "0x41", port, crt, "ark/v1", "B", "0")
		cliC := startPeerProc(t, ctx, "stress-C", *impairPeerExe, "relay-dialer-impair", "0x42", "0x41", port, crt, "ark/v1", "C", "0")
		cliA.expectExact(t, "CONNECTED", 8*time.Second)
		cliB.expectExact(t, "CONNECTED", 8*time.Second)
		cliC.expectExact(t, "CONNECTED", 8*time.Second)

		// 2. Per-PeerId aggregate quota negative: 5th session for 0x42 (L + A + B + C = 4) MUST fail
		//    cleanly without evicting L, A, B, or C!
		cliD := startPeerProc(t, ctx, "stress-D-quota", *impairPeerExe, "relay-dialer-impair", "0x42", "0x41", port, crt, "ark/v1", "D", "0", "expect-quota")
		qLine := cliD.expectLine(t, 8*time.Second)
		if qLine != "QUOTA_REJECTED RelayUnavailable" {
			t.Fatalf("expected aggregate quota rejection for 5th session, got %q", qLine)
		}
		cliD.waitExit(t, 5*time.Second)
		t.Logf("[quota 4/4] 5th same-PeerId session cleanly rejected: %s", qLine)

		// Release the stable lease, then retry the same fifth identity on the same relay.
		devL.send(t, "QUIT")
		devL.waitExit(t, 5*time.Second)
		cliD = startPeerProc(t, ctx, "stress-D-retry", *impairPeerExe, "relay-dialer-impair", "0x42", "0x41", port, crt, "ark/v1", "D", "0")
		cliD.expectExact(t, "CONNECTED", 8*time.Second)
		cliD.send(t, "ECHO quota-retry")
		cliD.expectExact(t, "ECHO_OK quota-retry", 5*time.Second)
		cliD.send(t, "CLOSE_BARRIER")
		cliD.expectExact(t, "CLOSED", 5*time.Second)
		cliD.waitExit(t, 5*time.Second)
		devL = startPeerProc(t, ctx, "stress-L-rebind", *impairPeerExe, "relay-listener-hold", "0x42", "0x41", port, crt)
		devL.expectExact(t, "LISTENER_READY", 8*time.Second)

		// Upgrade A and B to `.direct`, keep C on `.relay`.
		cliA.send(t, "NEGOTIATE_DIRECT")
		cliA.expectExact(t, "ICE_DIRECT 1", 8*time.Second)
		cliA.send(t, "WAIT_BOTH_PATH direct 6000")
		_ = cliA.expectLine(t, 8*time.Second)

		cliB.send(t, "NEGOTIATE_DIRECT")
		cliB.expectExact(t, "ICE_DIRECT 1", 8*time.Second)
		cliB.send(t, "WAIT_BOTH_PATH direct 6000")
		_ = cliB.expectLine(t, 8*time.Second)

		// 3. Active separate `.bulk` overlap + real primary RTT on A while B (.direct) and C (.relay) run concurrently!
		// Use a 32 MiB / 12s bounded continuous writer that stops once all 20 echo samples finish (min 256 KiB verified).
		cliA.send(t, "BULK_OVERLAP 20 33554432")
		cliB.send(t, "ECHO b-during-bulk-overlap")
		cliC.send(t, "ECHO c-during-bulk-overlap")
		cliB.expectExact(t, "ECHO_OK b-during-bulk-overlap", 5*time.Second)
		cliC.expectExact(t, "ECHO_OK c-during-bulk-overlap", 5*time.Second)
		ovLine := cliA.expectLine(t, 15*time.Second)
		if !strings.HasPrefix(ovLine, "BULK_OVERLAP_OK ") {
			t.Fatalf("unexpected BULK_OVERLAP output: %q", ovLine)
		}
		if parseKVUint64(t, ovLine, "to") != 0 || parseKVUint64(t, ovLine, "bulk_verified") < 256*1024 {
			t.Fatalf("bad BULK_OVERLAP metrics: %q", ovLine)
		}
		var ovHits, ovTotal uint64
		for _, f := range strings.Fields(ovLine) {
			if strings.HasPrefix(f, "overlap=") {
				parts := strings.Split(strings.TrimPrefix(f, "overlap="), "/")
				if len(parts) == 2 {
					ovHits, _ = strconv.ParseUint(parts[0], 10, 64)
					ovTotal, _ = strconv.ParseUint(parts[1], 10, 64)
				}
			}
		}
		if ovTotal != 20 || ovHits < 10 || parseKVUint64(t, ovLine, "srv_rx_start") == 0 || parseKVUint64(t, ovLine, "srv_rx_delta") == 0 || parseKVUint64(t, ovLine, "rx_adv") == 0 {
			t.Fatalf("expected active bulk overlap >= 10/20, got %d/%d (%q)", ovHits, ovTotal, ovLine)
		}
		t.Logf("[bulk active overlap] %s", ovLine)

		// 4. Stalled-read `.bulk` backpressure on A: primary echoes still deliver 10/10, then unstall & verify exact bytes!
		cliA.send(t, "BULK_STALL_TEST")
		cliB.send(t, "ECHO b-during-bulk-stall")
		cliC.send(t, "ECHO c-during-bulk-stall")
		cliB.expectExact(t, "ECHO_OK b-during-bulk-stall", 5*time.Second)
		cliC.expectExact(t, "ECHO_OK c-during-bulk-stall", 5*time.Second)
		stallLine := cliA.expectLine(t, 15*time.Second)
		if !strings.HasPrefix(stallLine, "BULK_STALL_OK ") || !strings.Contains(stallLine, "primary_ok=10/10 backpressure=1 post_ok=1") {
			t.Fatalf("unexpected BULK_STALL output: %q", stallLine)
		}
		t.Logf("[bulk stalled-read backpressure] %s", stallLine)
		checkBothPathStable(t, cliA, "direct", 1, 1)
		checkBothPathStable(t, cliB, "direct", 1, 1)

		// 5. Repeated exit (clean barrier + SIGKILL) & reconnect churn on C while A, B, U stay 100% healthy!
		for round := 0; round < 3; round++ {
			if round%2 == 0 {
				cliC.send(t, "CLOSE_BARRIER")
				cliC.expectExact(t, "CLOSED", 5*time.Second)
				cliC.waitExit(t, 5*time.Second)
			} else {
				cliC.forceStop()
			}
			cliA.send(t, fmt.Sprintf("ECHO a-churn-%d", round))
			cliB.send(t, fmt.Sprintf("ECHO b-churn-%d", round))
			cliU.send(t, fmt.Sprintf("ECHO u-churn-%d", round))
			cliA.expectExact(t, fmt.Sprintf("ECHO_OK a-churn-%d", round), 5*time.Second)
			cliB.expectExact(t, fmt.Sprintf("ECHO_OK b-churn-%d", round), 5*time.Second)
			cliU.expectExact(t, fmt.Sprintf("ECHO_OK u-churn-%d", round), 5*time.Second)

			// Wait briefly for relay to free C's slot on SIGKILL before dialing C_next.
			time.Sleep(100 * time.Millisecond)
			tag := fmt.Sprintf("C%d", round+1)
			cliC = startPeerProc(t, ctx, "stress-"+tag, *impairPeerExe, "relay-dialer-impair", "0x42", "0x41", port, crt, "ark/v1", tag, "0")
			cliC.expectExact(t, "CONNECTED", 8*time.Second)
			cliC.send(t, fmt.Sprintf("ECHO c-reconn-%d", round))
			cliC.expectExact(t, fmt.Sprintf("ECHO_OK c-reconn-%d", round), 5*time.Second)
		}
		t.Logf("[churn] 3 exit/SIGKILL + reconnect rounds completed with A(.direct), B(.direct), U(.relay) unaffected")

		// 6. Live revokePeer(device_id) tears down ALL same-PeerId instances (direct A & B + relay C)
		//    while keeping unrelated U 100% alive!
		srv.send(t, "REVOKE_DEVICE")
		srv.expectExact(t, "REVOKED", 5*time.Second)
		var postRev string
		revDl := time.Now().Add(4 * time.Second)
		for time.Now().Before(revDl) {
			srv.send(t, "BUDGET_TIMERS")
			postRev = srv.expectLine(t, 5*time.Second)
			if postRev == "BUDGET_TIMERS conns=1 streams=1 queued=1200 hs=0 timers=0" {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if postRev != "BUDGET_TIMERS conns=1 streams=1 queued=1200 hs=0 timers=0" {
			t.Fatalf("expected only unrelated U surviving after revokePeer, got %q", postRev)
		}
		t.Logf("[revoke] all direct+relay 0x42 instances torn down immediately: %s", postRev)

		cliU.send(t, "ECHO u-survives-stress-revoke")
		cliU.expectExact(t, "ECHO_OK u-survives-stress-revoke", 5*time.Second)

		cliA.send(t, "QUIT")
		cliB.send(t, "QUIT")
		cliC.send(t, "QUIT")
		devL.send(t, "QUIT")
		cliA.waitExit(t, 5*time.Second)
		cliB.waitExit(t, 5*time.Second)
		cliC.waitExit(t, 5*time.Second)
		devL.waitExit(t, 5*time.Second)

		cliU.send(t, "CLOSE_BARRIER")
		cliU.expectExact(t, "CLOSED", 5*time.Second)
		cliU.waitExit(t, 5*time.Second)

		srv.send(t, "QUIT")
		finalBudget := srv.expectLine(t, 5*time.Second)
		if finalBudget != "FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0" {
			t.Fatalf("unexpected stress-server final budget: %q", finalBudget)
		}
		srv.waitExit(t, 5*time.Second)
		t.Logf("stress-server %s", finalBudget)
	})
}
