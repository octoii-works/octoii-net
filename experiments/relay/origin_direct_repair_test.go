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
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var originRepairProbe = flag.String("origin-repair-probe", "", "compiled Zig exp-origin-repair probe binary")

func TestOriginAndDirectRepairStandalone(t *testing.T) {
	if *originRepairProbe == "" {
		t.Skip("-origin-repair-probe not set")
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

	// Deterministic identities shared with origin_direct_repair.zig:
	//   host=0x81, dual_peer=0x82, direct_peer=0x83, invite_peer=0x84, sibling=0x85
	hostHex := pubHexFromSeed(0x81)
	dualHex := pubHexFromSeed(0x82)

	managedPort := freeLocalPort(t)
	managedAddr := fmt.Sprintf("127.0.0.1:%d", managedPort)
	startManaged := func() (*exec.Cmd, error) {
		return startManagedRelayCLI(ctx, relayExe, managedAddr, crtPath, keyPath,
			"-managed-host", hostHex,
			"-max-managed-contacts-per-host", "8",
			"-max-open-invites-per-host", "4",
		)
	}
	managedCmd, err := startManaged()
	if err != nil {
		t.Fatalf("start managed relay: %v", err)
	}
	defer func() { _ = stopRelayCleanly(managedCmd) }()

	// Static dual-path Relay (used for Checkpoint 3 live Relay<->Direct AutoPath switch + immutable origin).
	staticPort := freeLocalPort(t)
	staticAddr := fmt.Sprintf("127.0.0.1:%d", staticPort)
	staticCmd, err := startManagedRelayCLI(ctx, relayExe, staticAddr, crtPath, keyPath,
		"-allow", hostHex,
		"-allow", dualHex,
	)
	if err != nil {
		t.Fatalf("start static relay: %v", err)
	}
	defer func() { _ = stopRelayCleanly(staticCmd) }()

	probe := exec.CommandContext(ctx, *originRepairProbe, managedAddr, staticAddr, crtPath)
	probeStdin, err := probe.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	probeStdout, err := probe.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	probe.Stderr = os.Stderr
	if err := probe.Start(); err != nil {
		t.Fatalf("start origin-repair probe: %v", err)
	}

	sc := bufio.NewScanner(probeStdout)
	sawDone := false
	for sc.Scan() {
		line := sc.Text()
		t.Logf("[zig] %s", line)
		switch strings.TrimSpace(line) {
		case "CMD:RESTART_MANAGED_RELAY":
			if err := stopRelayCleanly(managedCmd); err != nil {
				t.Fatalf("stop managed relay: %v", err)
			}
			managedCmd = nil
			managedCmd, err = startManaged()
			if err != nil {
				t.Fatalf("restart managed relay: %v", err)
			}
			if _, err := fmt.Fprintln(probeStdin, "OK:RESTARTED"); err != nil {
				t.Fatalf("reply restart ack: %v", err)
			}
		case "PASS_ALL_060_ORIGIN_REPAIR":
			sawDone = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan stdout: %v", err)
	}
	if err := probe.Wait(); err != nil {
		t.Fatalf("origin-repair probe exited non-zero: %v", err)
	}
	if !sawDone {
		t.Fatal("origin-repair probe exited 0 without printing PASS_ALL_060_ORIGIN_REPAIR")
	}
}
