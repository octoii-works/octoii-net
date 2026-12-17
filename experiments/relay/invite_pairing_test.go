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

var inviteProbe = flag.String("invite-probe", "", "compiled Zig exp-relay-invite probe binary")

func TestManagedInvitePairingAndRepairStandalone(t *testing.T) {
	if *inviteProbe == "" {
		t.Skip("-invite-probe not set")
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

	// Self-signed Ed25519 TLS 1.3 cert for localhost / 127.0.0.1.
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

	// Deterministic test identity seeds shared with `experiments/relay/invite_pairing.zig`:
	//   host1=0x61, host2=0x62, sibling=0x63, unknownU=0x64, bystander=0x65
	//   racers=0x71..0x74
	host1Hex := pubHexFromSeed(0x61)
	host2Hex := pubHexFromSeed(0x62)
	siblingHex := pubHexFromSeed(0x63)

	// 1. Static-only Relay (zero -managed-host): proves static-only rejects F2 invite claim with 501.
	staticAddr := fmt.Sprintf("127.0.0.1:%d", freeLocalPort(t))
	staticCmd, err := startManagedRelayCLI(ctx, relayExe, staticAddr, crtPath, keyPath,
		"-allow", host1Hex,
		"-allow", siblingHex,
	)
	if err != nil {
		t.Fatalf("start static relay: %v", err)
	}
	defer func() { _ = stopRelayCleanly(staticCmd) }()

	// 2. Managed Relay: operator provisions ONLY Host1 & Host2 once (-managed-host, ZERO client -allow!).
	//    MaxOpenInvitesPerHost=2 so quota enforcement is also tested end-to-end.
	managedPort := freeLocalPort(t)
	managedAddr := fmt.Sprintf("127.0.0.1:%d", managedPort)
	startManaged := func() (*exec.Cmd, error) {
		return startManagedRelayCLI(ctx, relayExe, managedAddr, crtPath, keyPath,
			"-managed-host", host1Hex,
			"-managed-host", host2Hex,
			"-max-managed-contacts-per-host", "4",
			"-max-open-invites-per-host", "2",
		)
	}
	managedCmd, err := startManaged()
	if err != nil {
		t.Fatalf("start managed relay: %v", err)
	}
	defer func() { _ = stopRelayCleanly(managedCmd) }()

	storePath := filepath.Join(dir, "host_approvals.db")
	probe := exec.CommandContext(ctx, *inviteProbe, staticAddr, managedAddr, crtPath, storePath)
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
		t.Fatalf("start invite probe: %v", err)
	}

	sc := bufio.NewScanner(probeStdout)
	sawDone := false
	for sc.Scan() {
		line := sc.Text()
		t.Logf("[zig] %s", line)
		switch strings.TrimSpace(line) {
		case "CMD:RESTART_MANAGED_RELAY":
			if err := stopRelayCleanly(managedCmd); err != nil {
				t.Fatalf("stop managed relay for restart: %v", err)
			}
			managedCmd = nil
			managedCmd, err = startManaged()
			if err != nil {
				t.Fatalf("restart managed relay: %v", err)
			}
			if _, err := fmt.Fprintln(probeStdin, "OK:RESTARTED"); err != nil {
				t.Fatalf("reply restart ack: %v", err)
			}
		case "PASS_ALL_F2_INVITE":
			sawDone = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan probe stdout: %v", err)
	}
	if err := probe.Wait(); err != nil {
		t.Fatalf("invite probe exited non-zero: %v", err)
	}
	if !sawDone {
		t.Fatal("invite probe exited 0 without printing PASS_ALL_F2_INVITE")
	}
}
