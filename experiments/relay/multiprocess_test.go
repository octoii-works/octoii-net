package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var peerExe = flag.String("peer", "", "compiled Zig multi-process peer executable")

type managedProc struct {
	name   string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan string
	waitCh chan error
	mu     sync.Mutex
	closed bool
}

func startPeerProc(t *testing.T, ctx context.Context, name, exe string, args ...string) *managedProc {
	t.Helper()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("%s stdin pipe: %v", name, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("%s stdout pipe: %v", name, err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s start: %v", name, err)
	}
	p := &managedProc{
		name:   name,
		cmd:    cmd,
		stdin:  stdin,
		lines:  make(chan string, 64),
		waitCh: make(chan error, 1),
	}
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			p.lines <- sc.Text()
		}
		close(p.lines)
	}()
	go func() {
		p.waitCh <- cmd.Wait()
	}()
	t.Cleanup(func() {
		p.forceStop()
	})
	return p
}

func (p *managedProc) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(p.stdin, line+"\n"); err != nil {
		t.Fatalf("%s send %q: %v", p.name, line, err)
	}
}

func (p *managedProc) expectLine(t *testing.T, timeout time.Duration) string {
	t.Helper()
	select {
	case line, ok := <-p.lines:
		if !ok {
			t.Fatalf("%s exited before emitting expected line", p.name)
		}
		return line
	case <-time.After(timeout):
		t.Fatalf("%s timed out waiting for stdout line", p.name)
		return ""
	}
}

func (p *managedProc) expectExact(t *testing.T, want string, timeout time.Duration) {
	t.Helper()
	got := p.expectLine(t, timeout)
	if got != want {
		t.Fatalf("%s: expected %q, got %q", p.name, want, got)
	}
}

func (p *managedProc) waitExit(t *testing.T, timeout time.Duration) {
	t.Helper()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	select {
	case err := <-p.waitCh:
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		if err != nil {
			t.Fatalf("%s exited with error: %v", p.name, err)
		}
	case <-time.After(timeout):
		p.forceStop()
		t.Fatalf("%s timed out waiting for clean exit", p.name)
	}
}

func (p *managedProc) forceStop() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	_ = p.stdin.Close()
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	<-p.waitCh
}

func startStandaloneRelayV2(ctx context.Context, exe, addr, crt, keyfile, allowed string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, exe,
		"-listen", addr,
		"-tls-cert", crt,
		"-tls-key", keyfile,
		"-allow-file", allowed,
		"-max-pending-upgrades", "8",
		"-max-live-peers", "16",
		"-max-sessions-per-peer", "8",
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

func TestMultiProcessSharedIdentity(t *testing.T) {
	if *peerExe == "" {
		t.Skip("pass -peer <compiled multi_process exe> (run via zig build exp-multi-process)")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	// Part 1: Direct UDP multi-process (Server S + Client A + Client B sharing Device seed 0x42)
	// Verifies both application-level confirmation barrier (clean EOF) and no-barrier early close
	// (documenting early-close behavior on A while proving B stays 100% healthy).
	t.Run("DirectUDP_SamePeerSameALPN_BarrierAndNoBarrier", func(t *testing.T) {
		srv := startPeerProc(t, ctx, "direct-server", *peerExe, "direct-server", "0x41", "ark/v1", "0x42")
		ready := srv.expectLine(t, 5*time.Second)
		if !strings.HasPrefix(ready, "READY ") {
			t.Fatalf("unexpected direct-server ready line: %q", ready)
		}
		srvPort := strings.TrimPrefix(ready, "READY ")

		// Persistent Client B stays open across all A cycles (same Device PeerId 0x42, same ALPN).
		cliB := startPeerProc(t, ctx, "direct-B", *peerExe, "direct-client", "0x42", "0x41", srvPort, "ark/v1", "B")
		cliB.expectExact(t, "CONNECTED", 5*time.Second)
		cliB.send(t, "ECHO b-init")
		cliB.expectExact(t, "ECHO_OK b-init", 5*time.Second)

		// 1a. Barrier mode: A confirms server "BYE" before finishWrite + close -> server observes clean EOF.
		for round := 0; round < 3; round++ {
			tag := fmt.Sprintf("A-ack-%d", round)
			cliA := startPeerProc(t, ctx, tag, *peerExe, "direct-client", "0x42", "0x41", srvPort, "ark/v1", tag)
			cliA.expectExact(t, "CONNECTED", 5*time.Second)
			cliA.send(t, fmt.Sprintf("ECHO ping-%d", round))
			cliA.expectExact(t, fmt.Sprintf("ECHO_OK ping-%d", round), 5*time.Second)

			// Interleave B concurrently while A is active.
			cliB.send(t, fmt.Sprintf("ECHO b-during-ack-%d", round))
			cliB.expectExact(t, fmt.Sprintf("ECHO_OK b-during-ack-%d", round), 5*time.Second)

			cliA.send(t, "CLOSE_BARRIER")
			cliA.expectExact(t, "CLOSED", 5*time.Second)
			cliA.waitExit(t, 5*time.Second)

			// Verify B stays 100% alive after A exits.
			cliB.send(t, fmt.Sprintf("ECHO b-after-ack-%d", round))
			cliB.expectExact(t, fmt.Sprintf("ECHO_OK b-after-ack-%d", round), 5*time.Second)
		}

		// 1b. No-barrier mode: A calls finishWrite + immediate close/exit.
		// Server may observe EOF or ConnectionLost on A depending on rapid CONNECTION_CLOSE timing,
		// while B MUST remain 100% unaffected across every round!
		for round := 0; round < 4; round++ {
			tag := fmt.Sprintf("A-nobar-%d", round)
			cliA := startPeerProc(t, ctx, tag, *peerExe, "direct-client", "0x42", "0x41", srvPort, "ark/v1", tag)
			cliA.expectExact(t, "CONNECTED", 5*time.Second)
			cliA.send(t, "CLOSE_NOBARRIER")
			cliA.expectExact(t, "CLOSED", 5*time.Second)
			cliA.waitExit(t, 5*time.Second)

			cliB.send(t, fmt.Sprintf("ECHO b-after-nobar-%d", round))
			cliB.expectExact(t, fmt.Sprintf("ECHO_OK b-after-nobar-%d", round), 5*time.Second)
		}

		cliB.send(t, "CLOSE_BARRIER")
		cliB.expectExact(t, "CLOSED", 5*time.Second)
		cliB.waitExit(t, 5*time.Second)

		srv.send(t, "QUIT")
		// Drain server status lines until BUDGET line.
		barrierLost := 0
		nobarLost := 0
		nobarEof := 0
		sawBudget := false
		for !sawBudget {
			line := srv.expectLine(t, 5*time.Second)
			if strings.HasPrefix(line, "STREAM_END A-ack-") && strings.Contains(line, "ConnectionLost") {
				barrierLost++
			}
			if strings.HasPrefix(line, "STREAM_END A-nobar-") {
				if strings.Contains(line, "ConnectionLost") {
					nobarLost++
				} else if strings.Contains(line, "EOF") {
					nobarEof++
				}
			}
			if strings.HasPrefix(line, "BUDGET ") {
				sawBudget = true
				t.Logf("direct-server final %s (barrier_lost=%d nobarrier_eof=%d nobarrier_lost=%d)", line, barrierLost, nobarEof, nobarLost)
			}
		}
		if barrierLost != 0 {
			t.Fatalf("expected 0 ConnectionLost with application confirmation barrier, got %d", barrierLost)
		}
		srv.waitExit(t, 5*time.Second)
	})

	// Part 2: Same-Relay octoii-relay.draft2 multi-process E2E with real standalone octoii-relay binary.
	t.Run("SameRelay_Draft2_MultiProcess_FullLifecycle", func(t *testing.T) {
		dir := t.TempDir()
		relayBin := filepath.Join(dir, "octoii-relay")
		build := exec.CommandContext(ctx, "go", "build", "-o", relayBin, "github.com/octoii-works/octoii-net/relay/cmd/octoii-relay")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build octoii-relay: %v\n%s", err, out)
		}

		// Ephemeral loopback TLS cert/key for standalone relay.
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
		crt := writeFile("tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		keyfile := writeFile("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))

		// Allowlist: 0x41 (Server S), 0x42 (Device D: local-listener + CLI + GUI), 0x43 (Unrelated U).
		var peers []byte
		for _, seed := range []byte{0x41, 0x42, 0x43} {
			_, id, err := identity(seed)
			if err != nil {
				t.Fatal(err)
			}
			peers = fmt.Appendf(peers, "%x\n", id)
		}
		allowed := writeFile("peers", peers)

		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}

		relayCmd, err := startStandaloneRelayV2(ctx, relayBin, addr, crt, keyfile, allowed)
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

		// 1. Start Target Server S (seed 0x41, draft2 listener, allows 0x42 & 0x43).
		srv := startPeerProc(t, ctx, "relay-server", *peerExe, "relay-server", "0x41", port, crt, "ark/v1", "0x42", "0x43")
		srv.expectExact(t, "READY", 8*time.Second)

		// 2. Start Device-local stable listener L (seed 0x42, route_id = 0) AND verify duplicate listener L2 gets 409!
		devListener := startPeerProc(t, ctx, "device-listener", *peerExe, "relay-listener-probe", "0x42", "0x41", port, crt, "hold")
		devListener.expectExact(t, "LISTENER_READY", 8*time.Second)

		dupListener := startPeerProc(t, ctx, "device-listener-dup", *peerExe, "relay-listener-probe", "0x42", "0x41", port, crt, "expect-dup")
		dupListener.expectExact(t, "DUP_REJECTED", 8*time.Second)
		dupListener.waitExit(t, 5*time.Second)

		// 3. Start TWO independent dialer processes (CLI=A, GUI=B) sharing the EXACT SAME Device seed 0x42,
		//    plus Unrelated Client U (seed 0x43) — ALL coexisting with Device-local listener L without eviction!
		cliA := startPeerProc(t, ctx, "relay-A", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "A")
		cliB := startPeerProc(t, ctx, "relay-B", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "B")
		cliU := startPeerProc(t, ctx, "relay-U", *peerExe, "relay-dialer", "0x43", "0x41", port, crt, "ark/v1", "U")
		cliA.expectExact(t, "CONNECTED", 8*time.Second)
		cliB.expectExact(t, "CONNECTED", 8*time.Second)
		cliU.expectExact(t, "CONNECTED", 8*time.Second)

		// 4. Concurrent interleaved bidirectional stream traffic across A, B, and U (zero cross-talk).
		for i := 0; i < 4; i++ {
			cliA.send(t, fmt.Sprintf("ECHO a-msg-%d", i))
			cliB.send(t, fmt.Sprintf("ECHO b-msg-%d", i))
			cliU.send(t, fmt.Sprintf("ECHO u-msg-%d", i))
			cliA.expectExact(t, fmt.Sprintf("ECHO_OK a-msg-%d", i), 5*time.Second)
			cliB.expectExact(t, fmt.Sprintf("ECHO_OK b-msg-%d", i), 5*time.Second)
			cliU.expectExact(t, fmt.Sprintf("ECHO_OK u-msg-%d", i), 5*time.Second)
		}

		// 5. Single-side close of A (with barrier) leaves B & U 100% healthy; reconnect A2 gets fresh route_id!
		cliA.send(t, "CLOSE_BARRIER")
		cliA.expectExact(t, "CLOSED", 5*time.Second)
		cliA.waitExit(t, 5*time.Second)

		cliB.send(t, "ECHO b-survives-a-close")
		cliB.expectExact(t, "ECHO_OK b-survives-a-close", 5*time.Second)
		cliU.send(t, "ECHO u-survives-a-close")
		cliU.expectExact(t, "ECHO_OK u-survives-a-close", 5*time.Second)

		cliA2 := startPeerProc(t, ctx, "relay-A2", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "A2")
		cliA2.expectExact(t, "CONNECTED", 8*time.Second)
		cliA2.send(t, "ECHO a2-fresh-route")
		cliA2.expectExact(t, "ECHO_OK a2-fresh-route", 5*time.Second)
		cliB.send(t, "ECHO b-alongside-a2")
		cliB.expectExact(t, "ECHO_OK b-alongside-a2", 5*time.Second)

		// 6. Relay restart: clears old WSS generation; old dialer connections fail closed (no auto-replay);
		//    Server S reconnects to generation 2; fresh dialer processes connect cleanly!
		stopRelay()
		cliA2.send(t, "WAIT_CLOSED")
		cliB.send(t, "WAIT_CLOSED")
		cliU.send(t, "WAIT_CLOSED")
		cliA2.expectExact(t, "OBSERVED_CLOSED", 5*time.Second)
		cliB.expectExact(t, "OBSERVED_CLOSED", 5*time.Second)
		cliU.expectExact(t, "OBSERVED_CLOSED", 5*time.Second)
		cliA2.send(t, "QUIT")
		cliB.send(t, "QUIT")
		cliU.send(t, "QUIT")
		cliA2.waitExit(t, 5*time.Second)
		cliB.waitExit(t, 5*time.Second)
		cliU.waitExit(t, 5*time.Second)
		devListener.send(t, "QUIT")
		devListener.waitExit(t, 5*time.Second)

		time.Sleep(100 * time.Millisecond)
		relayCmd, err = startStandaloneRelayV2(ctx, relayBin, addr, crt, keyfile, allowed)
		if err != nil {
			t.Fatal(err)
		}
		srv.send(t, "WAIT_ONLINE 2")
		onlineLine := srv.expectLine(t, 10*time.Second)
		if !strings.HasPrefix(onlineLine, "ONLINE ") {
			t.Fatalf("expected ONLINE line after relay restart, got %q", onlineLine)
		}
		t.Logf("relay-server reconnected after restart: %s", onlineLine)

		// Fresh gen-2 processes A3, B3 (same Device 0x42) and U3 (unrelated 0x43).
		cliA3 := startPeerProc(t, ctx, "relay-A3", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "A3")
		cliB3 := startPeerProc(t, ctx, "relay-B3", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "B3")
		cliU3 := startPeerProc(t, ctx, "relay-U3", *peerExe, "relay-dialer", "0x43", "0x41", port, crt, "ark/v1", "U3")
		cliA3.expectExact(t, "CONNECTED", 8*time.Second)
		cliB3.expectExact(t, "CONNECTED", 8*time.Second)
		cliU3.expectExact(t, "CONNECTED", 8*time.Second)

		cliA3.send(t, "ECHO gen2-a3")
		cliB3.send(t, "ECHO gen2-b3")
		cliU3.send(t, "ECHO gen2-u3")
		cliA3.expectExact(t, "ECHO_OK gen2-a3", 5*time.Second)
		cliB3.expectExact(t, "ECHO_OK gen2-b3", 5*time.Second)
		cliU3.expectExact(t, "ECHO_OK gen2-u3", 5*time.Second)

		// 7. Revocation: Server S revokes Device 0x42 -> MUST tear down BOTH A3 and B3 immediately
		//    on Server S (leaving ONLY U3), reject traffic from A3/B3, reject new dials from 0x42,
		//    AND keep unrelated peer U3 100% alive!
		srv.send(t, "REVOKE_DEVICE")
		srv.expectExact(t, "REVOKED", 5*time.Second)

		// Verify Server S immediately tore down BOTH A3 and B3 (active_connections drops 3 -> 1,
		// queued drops to 1200 for the single surviving ephemeral route U3's pre-reserved control slot).
		var postRevokeBudget string
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			srv.send(t, "BUDGET")
			postRevokeBudget = srv.expectLine(t, 5*time.Second)
			if postRevokeBudget == "BUDGET conns=1 streams=1 queued=1200 hs=0" {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if postRevokeBudget != "BUDGET conns=1 streams=1 queued=1200 hs=0" {
			t.Fatalf("expected only unrelated peer U3 surviving after device revoke, got %q", postRevokeBudget)
		}
		t.Logf("after revokePeer(device_id), server reports %s", postRevokeBudget)

		// Neither A3 nor B3 can exchange any more data with Server S.
		cliA3.send(t, "ECHO_SHORT after-revoke-a3")
		cliB3.send(t, "ECHO_SHORT after-revoke-b3")
		if got := cliA3.expectLine(t, 5*time.Second); !strings.HasPrefix(got, "ECHO_ERR ") {
			t.Fatalf("expected A3 traffic rejected after revoke, got %q", got)
		}
		if got := cliB3.expectLine(t, 5*time.Second); !strings.HasPrefix(got, "ECHO_ERR ") {
			t.Fatalf("expected B3 traffic rejected after revoke, got %q", got)
		}
		cliA3.send(t, "QUIT")
		cliB3.send(t, "QUIT")
		cliA3.waitExit(t, 5*time.Second)
		cliB3.waitExit(t, 5*time.Second)

		// Unrelated peer U3 MUST stay alive!
		cliU3.send(t, "ECHO u3-survives-device-revoke")
		cliU3.expectExact(t, "ECHO_OK u3-survives-device-revoke", 5*time.Second)

		// Fresh dial from revoked Device 0x42 MUST be rejected!
		cliRev := startPeerProc(t, ctx, "relay-revoked", *peerExe, "relay-dialer-expect-rejected", "0x42", "0x41", port, crt, "ark/v1")
		cliRev.expectExact(t, "CONNECT_REJECTED", 8*time.Second)
		cliRev.waitExit(t, 5*time.Second)

		// 8. Explicit re-enrollment restores Device 0x42 on the same Relay without rebinding S!
		srv.send(t, "ENROLL_DEVICE")
		srv.expectExact(t, "ENROLLED", 5*time.Second)
		cliA4 := startPeerProc(t, ctx, "relay-A4", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "A4")
		cliA4.expectExact(t, "CONNECTED", 8*time.Second)
		cliA4.send(t, "ECHO reenrolled-a4")
		cliA4.expectExact(t, "ECHO_OK reenrolled-a4", 5*time.Second)
		cliA4.send(t, "CLOSE_BARRIER")
		cliA4.expectExact(t, "CLOSED", 5*time.Second)
		cliA4.waitExit(t, 5*time.Second)

		// Clean teardown & zero residual SDK budget assertion.
		cliU3.send(t, "CLOSE_BARRIER")
		cliU3.expectExact(t, "CLOSED", 5*time.Second)
		cliU3.waitExit(t, 5*time.Second)

		srv.send(t, "QUIT")
		budgetLine := srv.expectLine(t, 5*time.Second)
		if budgetLine != "FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0" {
			t.Fatalf("unexpected relay-server final budget: %q", budgetLine)
		}
		t.Logf("relay-server %s", budgetLine)
		srv.waitExit(t, 5*time.Second)
		stopRelay()
	})

	// Part 3: Real multi-process SIGKILL (silent exit without FIN/CONNECTION_CLOSE) +
	// healthy idle stream survival across multiple liveness probe intervals.
	t.Run("SameRelay_Draft2_SilentExitSigkillAndHealthyIdleStream", func(t *testing.T) {
		dir := t.TempDir()
		relayBin := filepath.Join(dir, "octoii-relay")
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
		crt := writeFile("tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		keyfile := writeFile("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))

		var peers []byte
		for _, seed := range []byte{0x41, 0x42, 0x43} {
			_, id, err := identity(seed)
			if err != nil {
				t.Fatal(err)
			}
			peers = fmt.Appendf(peers, "%x\n", id)
		}
		allowed := writeFile("peers", peers)

		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}

		relayCmd, err := startStandaloneRelayV2(ctx, relayBin, addr, crt, keyfile, allowed)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if relayCmd != nil && relayCmd.ProcessState == nil {
				_ = relayCmd.Process.Signal(os.Interrupt)
				_ = relayCmd.Wait()
			}
		}()

		// Server uses default production liveness cadence (5000ms quiet / 2500ms reply timeout,
		// decoupled from Limits.dial_timeout_ms). Wait 300ms for initial QUIC ACKs to settle,
		// then hard-kill cliKill with SIGKILL (no FIN, no CONNECTION_CLOSE).
		srv := startPeerProc(t, ctx, "relay-server-live", *peerExe, "relay-server", "0x41", port, crt, "ark/v1", "0x42", "0x43")
		srv.expectExact(t, "READY", 8*time.Second)

		cliKill := startPeerProc(t, ctx, "relay-sigkill", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "KILL")
		cliIdle := startPeerProc(t, ctx, "relay-idle", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "IDLE")
		cliKill.expectExact(t, "CONNECTED", 8*time.Second)
		cliIdle.expectExact(t, "CONNECTED", 8*time.Second)

		cliKill.send(t, "ECHO before-sigkill")
		cliIdle.send(t, "ECHO before-idle")
		cliKill.expectExact(t, "ECHO_OK before-sigkill", 5*time.Second)
		cliIdle.expectExact(t, "ECHO_OK before-idle", 5*time.Second)

		// Let QUIC ACKs settle AND saturate 100% of cliIdle's remaining local queue budget for
		// 8300ms (> 5000ms quiet + 2500ms reply timeout!) while hard-killing cliKill with SIGKILL.
		// Proves client pre-reserved control slot answers liveness probes under 100% data budget
		// pressure while cliKill is reclaimed in bounded time!
		cliIdle.send(t, "SATURATE_HOLD 8300")
		cliIdle.expectExact(t, "SATURATED", 5*time.Second)

		idleStart := time.Now()
		cliKill.forceStop()

		var reclaimedLine string
		reclaimDeadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(reclaimDeadline) {
			srv.send(t, "BUDGET")
			reclaimedLine = srv.expectLine(t, 5*time.Second)
			if reclaimedLine == "BUDGET conns=1 streams=1 queued=1200 hs=0" {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if reclaimedLine != "BUDGET conns=1 streams=1 queued=1200 hs=0" {
			t.Fatalf("expected SIGKILL client reclaimed leaving only cliIdle, got %q", reclaimedLine)
		}
		t.Logf("after SIGKILL (no FIN, post-ACK settle) reclaimed in %v: %s", time.Since(idleStart).Round(time.Millisecond), reclaimedLine)

		// Wait for full 8.3s client saturation to finish AND >= 8.7s total elapsed (past 5s + 2.5s timeout!).
		cliIdle.expectExact(t, "UNSATURATED", 12*time.Second)
		if rem := 8700*time.Millisecond - time.Since(idleStart); rem > 0 {
			time.Sleep(rem)
		}

		// Healthy idle stream MUST still be alive on server and exchange data cleanly!
		srv.send(t, "BUDGET")
		afterPressure := srv.expectLine(t, 5*time.Second)
		if afterPressure != "BUDGET conns=1 streams=1 queued=1200 hs=0" {
			t.Fatalf("expected cliIdle alive after 8.3s client budget saturation, got %q", afterPressure)
		}
		t.Logf("AFTER_PRESSURE: %s", afterPressure)
		cliIdle.send(t, "ECHO idle-survived")
		cliIdle.expectExact(t, "ECHO_OK idle-survived", 5*time.Second)

		cliIdle.send(t, "CLOSE_BARRIER")
		cliIdle.expectExact(t, "CLOSED", 5*time.Second)
		cliIdle.waitExit(t, 5*time.Second)

		srv.send(t, "QUIT")
		finalBudget := srv.expectLine(t, 5*time.Second)
		if finalBudget != "FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0" {
			t.Fatalf("unexpected final budget: %q", finalBudget)
		}
		t.Logf("relay-server-live %s", finalBudget)
		srv.waitExit(t, 5*time.Second)
	})

	// Helper to check whether the compiled multi_process peer binary has ICE (`libjuice`) linked.
	iceEnabled := func(t *testing.T) bool {
		t.Helper()
		probe := startPeerProc(t, ctx, "ice-probe", *peerExe, "ice-probe")
		line := probe.expectLine(t, 5*time.Second)
		probe.waitExit(t, 5*time.Second)
		switch line {
		case "ICE_ENABLED 1":
			return true
		case "ICE_ENABLED 0":
			return false
		default:
			t.Fatalf("unexpected ice-probe output: %q", line)
			return false
		}
	}

	// Helper to build standalone octoii-relay + ephemeral TLS cert/allowlist + pick loopback port.
	setupRelayFixture := func(t *testing.T) (relayBin, addr, port, crt, keyfile, allowed string) {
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

	// Part 4 (Stage 5F Batch 2): True multi-process IPv4 loopback ICE upgrade, independent
	// per-instance paths (A direct + B relay -> both direct + bulk conn sharing A's route),
	// single-side networkChanged fallback & renegotiation on original stream, Relay restart
	// survival of validated direct connections without gen-2 re-attachment, SIGKILL reclaim,
	// revokePeer tearing down both direct and relay same-PeerId instances while U survives,
	// and zero residual budget/timers.
	t.Run("SameRelay_Draft2_MultiProcess_ICE_IPv4_FullLifecycle", func(t *testing.T) {
		if !iceEnabled(t) {
			t.Skip("peer binary compiled without ICE (-Dlibjuice-prefix not set); IceUnavailable verified")
		}
		relayBin, addr, port, crt, keyfile, allowed := setupRelayFixture(t)
		relayCmd, err := startStandaloneRelayV2(ctx, relayBin, addr, crt, keyfile, allowed)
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

		// 1. Start Target Server S (IPv4 loopback ICE enabled), Device-local stable listener L (route_id=0),
		//    Client A (0x42), Client B (0x42), and Unrelated U (0x43) on the SAME ALPN `ark/v1`.
		srv := startPeerProc(t, ctx, "ice4-server", *peerExe, "relay-server", "0x41", port, crt, "ark/v1", "0x42", "0x43", "5000", "ip4")
		srv.expectExact(t, "READY", 8*time.Second)

		devListener := startPeerProc(t, ctx, "ice4-dev-listener", *peerExe, "relay-listener-probe", "0x42", "0x41", port, crt, "hold")
		devListener.expectExact(t, "LISTENER_READY", 8*time.Second)

		cliA := startPeerProc(t, ctx, "ice4-A", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "A", "ip4")
		cliB := startPeerProc(t, ctx, "ice4-B", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "B", "ip4")
		cliU := startPeerProc(t, ctx, "ice4-U", *peerExe, "relay-dialer", "0x43", "0x41", port, crt, "ark/v1", "U", "ip4")
		cliA.expectExact(t, "CONNECTED", 8*time.Second)
		cliB.expectExact(t, "CONNECTED", 8*time.Second)
		cliU.expectExact(t, "CONNECTED", 8*time.Second)

		// Initial relay echoes on all three instances.
		cliA.send(t, "ECHO a-relay-0")
		cliB.send(t, "ECHO b-relay-0")
		cliU.send(t, "ECHO u-relay-0")
		cliA.expectExact(t, "ECHO_OK a-relay-0", 5*time.Second)
		cliB.expectExact(t, "ECHO_OK b-relay-0", 5*time.Second)
		cliU.expectExact(t, "ECHO_OK u-relay-0", 5*time.Second)

		// 2. First verify canceled `negotiateIce` fails closed cleanly with `Canceled` while
		//    leaving Relay intact and `ice_negotiating` reset; then upgrade ONLY A to `.direct`!
		cliA.send(t, "CANCEL_ICE")
		cliA.expectExact(t, "ICE_CANCELED", 5*time.Second)
		cliA.send(t, "ECHO a-after-cancel-relay")
		cliA.expectExact(t, "ECHO_OK a-after-cancel-relay", 5*time.Second)

		// Upgrade ONLY A to `.direct`; verify BOTH ends of A are `.direct` while BOTH ends of B remain `.relay`!
		cliA.send(t, "NEGOTIATE_ICE")
		aIce := cliA.expectLine(t, 8*time.Second)
		if !strings.HasPrefix(aIce, "ICE_DIRECT ") {
			t.Fatalf("expected A ICE_DIRECT, got %q", aIce)
		}
		cliA.send(t, "WAIT_SRV_PATH direct")
		aSrvPath := cliA.expectLine(t, 8*time.Second)
		if !strings.HasPrefix(aSrvPath, "SRV_PATH direct direct_validated ") {
			t.Fatalf("expected server A direct_validated, got %q", aSrvPath)
		}
		cliB.send(t, "CLI_PATH")
		cliB.expectExact(t, "CLI_PATH relay initial 0", 5*time.Second)
		cliB.send(t, "SRV_PATH")
		cliB.expectExact(t, "SRV_PATH relay initial 0", 5*time.Second)
		t.Logf("A upgraded (%s / %s) while B remained relay", aIce, aSrvPath)

		// Interleaved echoes: A over direct ICE, B & U over Relay (original streams, zero cross-talk).
		for i := 0; i < 3; i++ {
			cliA.send(t, fmt.Sprintf("ECHO a-direct-%d", i))
			cliB.send(t, fmt.Sprintf("ECHO b-relay-%d", i))
			cliU.send(t, fmt.Sprintf("ECHO u-relay-%d", i))
			cliA.expectExact(t, fmt.Sprintf("ECHO_OK a-direct-%d", i), 5*time.Second)
			cliB.expectExact(t, fmt.Sprintf("ECHO_OK b-relay-%d", i), 5*time.Second)
			cliU.expectExact(t, fmt.Sprintf("ECHO_OK u-relay-%d", i), 5*time.Second)
		}

		// 3. Upgrade B to `.direct` too (independent libjuice agent & carrier!) + open bulk conn sharing A's direct route
		//    + verify mismatched ALPN on A is rejected with ProtocolMismatch!
		cliB.send(t, "NEGOTIATE_ICE")
		bIce := cliB.expectLine(t, 8*time.Second)
		if !strings.HasPrefix(bIce, "ICE_DIRECT ") {
			t.Fatalf("expected B ICE_DIRECT, got %q", bIce)
		}
		cliB.send(t, "WAIT_SRV_PATH direct")
		bSrvPath := cliB.expectLine(t, 8*time.Second)
		if !strings.HasPrefix(bSrvPath, "SRV_PATH direct direct_validated ") {
			t.Fatalf("expected server B direct_validated, got %q", bSrvPath)
		}

		cliA.send(t, "OPEN_BULK")
		cliA.expectExact(t, "BULK_OK", 8*time.Second)
		cliA.send(t, "DIAL_BAD_ALPN")
		cliA.expectExact(t, "BAD_ALPN_REJECTED", 5*time.Second)

		// 4. Single-side `networkChanged()` on A ONLY:
		//    - A falls back to `.relay` on BOTH ends (server observes `direct_timeout`), original stream stays continuous!
		//    - B stays `.direct` with switches=1 (completely uninterrupted!).
		//    - Fresh control stream on A renegotiates ICE back to `.direct` on BOTH ends!
		cliA.send(t, "NET_CHANGE")
		cliA.expectExact(t, "NET_CHANGED", 5*time.Second)
		cliA.send(t, "CLI_PATH")
		aCliFallback := cliA.expectLine(t, 5*time.Second)
		if !strings.HasPrefix(aCliFallback, "CLI_PATH relay address_changed 2") {
			t.Fatalf("expected A client relay address_changed 2, got %q", aCliFallback)
		}
		cliA.send(t, "WAIT_SRV_PATH relay")
		aSrvFallback := cliA.expectLine(t, 8*time.Second)
		if !strings.HasPrefix(aSrvFallback, "SRV_PATH relay direct_timeout 2") {
			t.Fatalf("expected A server relay direct_timeout 2, got %q", aSrvFallback)
		}

		// Original stream on A stays continuous over Relay while B stays direct (switches=1)!
		cliA.send(t, "ECHO a-after-netchange-relay")
		cliA.expectExact(t, "ECHO_OK a-after-netchange-relay", 5*time.Second)
		cliB.send(t, "CLI_PATH")
		cliB.expectExact(t, "CLI_PATH direct direct_validated 1", 5*time.Second)
		cliB.send(t, "SRV_PATH")
		cliB.expectExact(t, "SRV_PATH direct direct_validated 1", 5*time.Second)
		cliB.send(t, "ECHO b-unaffected-direct")
		cliB.expectExact(t, "ECHO_OK b-unaffected-direct", 5*time.Second)

		// Renegotiate ICE on A back to `.direct`!
		cliA.send(t, "NEGOTIATE_ICE")
		cliA.expectExact(t, "ICE_DIRECT 3", 8*time.Second)
		cliA.send(t, "WAIT_SRV_PATH direct")
		cliA.expectExact(t, "SRV_PATH direct direct_validated 3", 8*time.Second)
		cliA.send(t, "ECHO a-repromoted-direct")
		cliA.expectExact(t, "ECHO_OK a-repromoted-direct", 5*time.Second)
		t.Logf("single-side networkChanged fallback (%s / %s) and fresh ICE repromotion verified while B stayed direct", aCliFallback, aSrvFallback)

		// 5. Stop standalone Relay while A & B are validated `.direct` and U is `.relay`:
		//    - U (`.relay`) MUST terminate (`OBSERVED_CLOSED`).
		//    - A & B (validated `.direct`) MUST SURVIVE uninterrupted even while Relay is completely stopped!
		stopRelay()
		cliU.send(t, "WAIT_CLOSED")
		cliU.expectExact(t, "OBSERVED_CLOSED", 5*time.Second)
		cliU.send(t, "QUIT")
		cliU.waitExit(t, 5*time.Second)
		devListener.send(t, "QUIT")
		devListener.waitExit(t, 5*time.Second)

		for i := 0; i < 3; i++ {
			cliA.send(t, fmt.Sprintf("ECHO a-relay-down-%d", i))
			cliB.send(t, fmt.Sprintf("ECHO b-relay-down-%d", i))
			cliA.expectExact(t, fmt.Sprintf("ECHO_OK a-relay-down-%d", i), 5*time.Second)
			cliB.expectExact(t, fmt.Sprintf("ECHO_OK b-relay-down-%d", i), 5*time.Second)
		}

		// Restart Relay -> BOTH Server S AND the original dialer Endpoints A & B auto-reconnect
		// to generation 2 while keeping their surviving gen-1 `.direct` connections alive!
		time.Sleep(100 * time.Millisecond)
		relayCmd, err = startStandaloneRelayV2(ctx, relayBin, addr, crt, keyfile, allowed)
		if err != nil {
			t.Fatal(err)
		}
		srv.send(t, "WAIT_ONLINE 2")
		onlineLine := srv.expectLine(t, 10*time.Second)
		if !strings.HasPrefix(onlineLine, "ONLINE ") {
			t.Fatalf("expected server ONLINE after restart, got %q", onlineLine)
		}
		cliA.send(t, "WAIT_ONLINE 2")
		aOnline := cliA.expectLine(t, 10*time.Second)
		if !strings.HasPrefix(aOnline, "ONLINE ") {
			t.Fatalf("expected original dialer A ONLINE 2 after restart, got %q", aOnline)
		}
		cliB.send(t, "WAIT_ONLINE 2")
		bOnline := cliB.expectLine(t, 10*time.Second)
		if !strings.HasPrefix(bOnline, "ONLINE ") {
			t.Fatalf("expected original dialer B ONLINE 2 after restart, got %q", bOnline)
		}
		t.Logf("both-sides auto-reconnect verified: srv=%s cliA=%s cliB=%s", onlineLine, aOnline, bOnline)

		// Fresh gen-2 U2 connects cleanly while old A & B continue on surviving `.direct` ICE
		// without ever re-attaching to gen 2!
		cliU2 := startPeerProc(t, ctx, "ice4-U2", *peerExe, "relay-dialer", "0x43", "0x41", port, crt, "ark/v1", "U2", "ip4")
		cliU2.expectExact(t, "CONNECTED", 8*time.Second)
		cliU2.send(t, "ECHO u2-gen2-relay")
		cliU2.expectExact(t, "ECHO_OK u2-gen2-relay", 5*time.Second)

		cliA.send(t, "ECHO a-still-direct-after-both-gen2")
		cliB.send(t, "ECHO b-still-direct-after-both-gen2")
		cliA.expectExact(t, "ECHO_OK a-still-direct-after-both-gen2", 5*time.Second)
		cliB.expectExact(t, "ECHO_OK b-still-direct-after-both-gen2", 5*time.Second)

		// On the SAME dialer Endpoint A while its gen-1 surviving `.direct` connection is still active
		// (`direct_relay_lost == true`), a new `connect` MUST be explicitly rejected with `NoRoute`
		// (never silently mixing onto the orphaned gen-1 carrier or leaking onto gen-2 Relay)!
		cliA.send(t, "DIAL_EXPECT_NOROUTE")
		cliA.expectExact(t, "DIAL_REJECTED NoRoute", 5*time.Second)
		cliA.send(t, "ECHO a-still-direct-after-noroute")
		cliA.expectExact(t, "ECHO_OK a-still-direct-after-noroute", 5*time.Second)

		// Force A's surviving gen-1 direct ICE path to fail while BOTH Server S and Client A are ONLINE 2:
		// - A's old stream MUST explicitly return `ConnectionLost` (never falling back or replaying onto gen 2).
		// - Server S reaps A's gen-1 route on direct timeout (leaving B's surviving direct + U2's gen-2 relay).
		// - Sibling B stays 100% healthy on its surviving `.direct` stream!
		// - After closing the dead handle, the EXACT SAME Endpoint A cleanly redials on gen 2 and promotes `.direct`!
		failStart := time.Now()
		cliA.send(t, "FORCE_DIRECT_FAIL")
		cliA.expectExact(t, "DIRECT_FAILED", 5*time.Second)
		cliA.send(t, "ECHO a-old-stream-must-fail")
		cliA.expectExact(t, "ECHO_ERR ConnectionLost", 5*time.Second)

		// Wait for Server S to reap A's gen-1 surviving-direct route via direct_timeout (B + U2 remain: conns=2, queued=1200).
		var afterFailBudget string
		failDeadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(failDeadline) {
			srv.send(t, "BUDGET_TIMERS")
			afterFailBudget = srv.expectLine(t, 5*time.Second)
			if afterFailBudget == "BUDGET_TIMERS conns=2 streams=2 queued=1200 hs=0 timers=0" {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if afterFailBudget != "BUDGET_TIMERS conns=2 streams=2 queued=1200 hs=0 timers=0" {
			t.Fatalf("expected server to reap failed surviving-direct A leaving B+U2, got %q", afterFailBudget)
		}
		t.Logf("failed surviving-direct A reaped on server in %v: %s", time.Since(failStart).Round(time.Millisecond), afterFailBudget)

		// Sibling B stays 100% alive on its surviving direct path!
		cliB.send(t, "ECHO b-survives-a-direct-fail")
		cliB.expectExact(t, "ECHO_OK b-survives-a-direct-fail", 5*time.Second)

		// Same Endpoint A cleans up its dead gen-1 handle, redials cleanly on gen 2, and promotes `.direct`!
		cliA.send(t, "REDIAL")
		cliA.expectExact(t, "REDIALED", 8*time.Second)
		cliA.send(t, "ECHO a-same-ep-gen2-relay")
		cliA.expectExact(t, "ECHO_OK a-same-ep-gen2-relay", 5*time.Second)
		// Same Endpoint A keeps cumulative client switches (1->2->3->4->5), while Server S
		// created a brand-new gen-2 EphemeralRelayRoute (switches=1)!
		cliA.send(t, "NEGOTIATE_ICE")
		cliA.expectExact(t, "ICE_DIRECT 5", 8*time.Second)
		cliA.send(t, "WAIT_SRV_PATH direct")
		cliA.expectExact(t, "SRV_PATH direct direct_validated 1", 8*time.Second)
		cliA.send(t, "ECHO a-same-ep-gen2-direct")
		cliA.expectExact(t, "ECHO_OK a-same-ep-gen2-direct", 5*time.Second)

		// Cleanly close A (gen-2 direct), and hard-kill B (surviving gen-1 direct, SIGKILL, no FIN) ->
		// Server S MUST detect direct probe timeout and reclaim B cleanly, leaving ONLY U2!
		cliA.send(t, "CLOSE_BARRIER")
		cliA.expectExact(t, "CLOSED", 5*time.Second)
		cliA.waitExit(t, 5*time.Second)

		killStart := time.Now()
		cliB.forceStop()
		var afterKillBudget string
		killDeadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(killDeadline) {
			srv.send(t, "BUDGET_TIMERS")
			afterKillBudget = srv.expectLine(t, 5*time.Second)
			if afterKillBudget == "BUDGET_TIMERS conns=1 streams=1 queued=1200 hs=0 timers=0" {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if afterKillBudget != "BUDGET_TIMERS conns=1 streams=1 queued=1200 hs=0 timers=0" {
			t.Fatalf("expected SIGKILL surviving-direct B reclaimed leaving only U2, got %q", afterKillBudget)
		}
		t.Logf("surviving-direct SIGKILL B reclaimed in %v: %s", time.Since(killStart).Round(time.Millisecond), afterKillBudget)

		// 6. Fresh gen-2 A3 (`.direct`) + B3 (`.relay`) + U2 (`.relay`), then `revokePeer(0x42)`:
		//    MUST tear down BOTH A3 (direct) AND B3 (relay) while U2 stays alive!
		cliA3 := startPeerProc(t, ctx, "ice4-A3", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "A3", "ip4")
		cliB3 := startPeerProc(t, ctx, "ice4-B3", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "B3", "ip4")
		cliA3.expectExact(t, "CONNECTED", 8*time.Second)
		cliB3.expectExact(t, "CONNECTED", 8*time.Second)
		cliA3.send(t, "NEGOTIATE_ICE")
		cliA3.expectExact(t, "ICE_DIRECT 1", 8*time.Second)
		cliA3.send(t, "WAIT_SRV_PATH direct")
		cliA3.expectExact(t, "SRV_PATH direct direct_validated 1", 8*time.Second)

		srv.send(t, "REVOKE_DEVICE")
		srv.expectExact(t, "REVOKED", 5*time.Second)

		var postRevoke string
		revDeadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(revDeadline) {
			srv.send(t, "BUDGET_TIMERS")
			postRevoke = srv.expectLine(t, 5*time.Second)
			if postRevoke == "BUDGET_TIMERS conns=1 streams=1 queued=1200 hs=0 timers=0" {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if postRevoke != "BUDGET_TIMERS conns=1 streams=1 queued=1200 hs=0 timers=0" {
			t.Fatalf("expected revokePeer to tear down both direct A3 and relay B3 leaving only U2, got %q", postRevoke)
		}
		t.Logf("after revokePeer(device_id) across direct+relay instances: %s", postRevoke)

		cliA3.send(t, "ECHO_SHORT after-revoke-a3")
		cliB3.send(t, "ECHO_SHORT after-revoke-b3")
		if got := cliA3.expectLine(t, 5*time.Second); !strings.HasPrefix(got, "ECHO_ERR ") {
			t.Fatalf("expected A3 rejected after revoke, got %q", got)
		}
		if got := cliB3.expectLine(t, 5*time.Second); !strings.HasPrefix(got, "ECHO_ERR ") {
			t.Fatalf("expected B3 rejected after revoke, got %q", got)
		}
		cliA3.send(t, "QUIT")
		cliB3.send(t, "QUIT")
		cliA3.waitExit(t, 5*time.Second)
		cliB3.waitExit(t, 5*time.Second)

		// Unrelated U2 survives & fresh dial from revoked 0x42 is rejected.
		cliU2.send(t, "ECHO u2-survives-ice-revoke")
		cliU2.expectExact(t, "ECHO_OK u2-survives-ice-revoke", 5*time.Second)
		cliRev := startPeerProc(t, ctx, "ice4-revoked", *peerExe, "relay-dialer-expect-rejected", "0x42", "0x41", port, crt, "ark/v1")
		cliRev.expectExact(t, "CONNECT_REJECTED", 8*time.Second)
		cliRev.waitExit(t, 5*time.Second)

		cliU2.send(t, "CLOSE_BARRIER")
		cliU2.expectExact(t, "CLOSED", 5*time.Second)
		cliU2.waitExit(t, 5*time.Second)

		srv.send(t, "QUIT")
		finalBudget := srv.expectLine(t, 5*time.Second)
		if finalBudget != "FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0" {
			t.Fatalf("unexpected ice4-server final budget: %q", finalBudget)
		}
		t.Logf("ice4-server %s", finalBudget)
		srv.waitExit(t, 5*time.Second)
		stopRelay()
	})

	// Part 5 (Stage 5F Batch 2): True multi-process IPv6 loopback (`::1`) ICE upgrade,
	// independent A/B paths, single-side networkChanged fallback & renegotiation, zero leak.
	t.Run("SameRelay_Draft2_MultiProcess_ICE_IPv6_Loopback", func(t *testing.T) {
		if !iceEnabled(t) {
			t.Skip("peer binary compiled without ICE (-Dlibjuice-prefix not set); IceUnavailable verified")
		}
		relayBin, addr, port, crt, keyfile, allowed := setupRelayFixture(t)
		relayCmd, err := startStandaloneRelayV2(ctx, relayBin, addr, crt, keyfile, allowed)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if relayCmd != nil && relayCmd.ProcessState == nil {
				_ = relayCmd.Process.Signal(os.Interrupt)
				_ = relayCmd.Wait()
			}
		}()

		srv := startPeerProc(t, ctx, "ice6-server", *peerExe, "relay-server", "0x41", port, crt, "ark/v1", "0x42", "0x43", "5000", "ip6")
		srv.expectExact(t, "READY", 8*time.Second)

		cliA := startPeerProc(t, ctx, "ice6-A", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "A6", "ip6")
		cliB := startPeerProc(t, ctx, "ice6-B", *peerExe, "relay-dialer", "0x42", "0x41", port, crt, "ark/v1", "B6", "ip6")
		cliA.expectExact(t, "CONNECTED", 8*time.Second)
		cliB.expectExact(t, "CONNECTED", 8*time.Second)

		// Upgrade A to IPv6 loopback `.direct` while B remains `.relay`.
		cliA.send(t, "NEGOTIATE_ICE")
		cliA.expectExact(t, "ICE_DIRECT 1", 8*time.Second)
		cliA.send(t, "WAIT_SRV_PATH direct")
		cliA.expectExact(t, "SRV_PATH direct direct_validated 1", 8*time.Second)
		cliB.send(t, "CLI_PATH")
		cliB.expectExact(t, "CLI_PATH relay initial 0", 5*time.Second)
		cliB.send(t, "SRV_PATH")
		cliB.expectExact(t, "SRV_PATH relay initial 0", 5*time.Second)

		// Upgrade B to IPv6 loopback `.direct` concurrently.
		cliB.send(t, "NEGOTIATE_ICE")
		cliB.expectExact(t, "ICE_DIRECT 1", 8*time.Second)
		cliB.send(t, "WAIT_SRV_PATH direct")
		cliB.expectExact(t, "SRV_PATH direct direct_validated 1", 8*time.Second)

		cliA.send(t, "ECHO a6-direct")
		cliB.send(t, "ECHO b6-direct")
		cliA.expectExact(t, "ECHO_OK a6-direct", 5*time.Second)
		cliB.expectExact(t, "ECHO_OK b6-direct", 5*time.Second)

		// Single-side networkChanged on A -> fallback to relay -> fresh IPv6 ICE back to direct while B stays direct!
		cliA.send(t, "NET_CHANGE")
		cliA.expectExact(t, "NET_CHANGED", 5*time.Second)
		cliA.send(t, "WAIT_SRV_PATH relay")
		cliA.expectExact(t, "SRV_PATH relay direct_timeout 2", 8*time.Second)
		cliA.send(t, "ECHO a6-relay-mid")
		cliA.expectExact(t, "ECHO_OK a6-relay-mid", 5*time.Second)
		cliB.send(t, "SRV_PATH")
		cliB.expectExact(t, "SRV_PATH direct direct_validated 1", 5*time.Second)

		cliA.send(t, "NEGOTIATE_ICE")
		cliA.expectExact(t, "ICE_DIRECT 3", 8*time.Second)
		cliA.send(t, "WAIT_SRV_PATH direct")
		cliA.expectExact(t, "SRV_PATH direct direct_validated 3", 8*time.Second)
		cliA.send(t, "ECHO a6-repromoted")
		cliA.expectExact(t, "ECHO_OK a6-repromoted", 5*time.Second)

		cliA.send(t, "CLOSE_BARRIER")
		cliA.expectExact(t, "CLOSED", 5*time.Second)
		cliA.waitExit(t, 5*time.Second)
		cliB.send(t, "CLOSE_BARRIER")
		cliB.expectExact(t, "CLOSED", 5*time.Second)
		cliB.waitExit(t, 5*time.Second)

		srv.send(t, "QUIT")
		finalBudget := srv.expectLine(t, 5*time.Second)
		if finalBudget != "FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0" {
			t.Fatalf("unexpected ice6-server final budget: %q", finalBudget)
		}
		t.Logf("ice6-server %s", finalBudget)
		srv.waitExit(t, 5*time.Second)
	})
}
