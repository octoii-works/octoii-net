package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var managedProbe = flag.String("managed-probe", "", "compiled Zig exp-relay-managed probe binary")

func startManagedRelayCLI(ctx context.Context, exe, addr, crt, keyfile string, extraArgs ...string) (*exec.Cmd, error) {
	args := []string{
		"-listen", addr,
		"-tls-cert", crt,
		"-tls-key", keyfile,
		"-max-live-peers", "16",
		"-max-sessions-per-peer", "8",
	}
	args = append(args, extraArgs...)
	cmd := exec.CommandContext(ctx, exe, args...)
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
			return nil, fmt.Errorf("relay did not listen on %s", addr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func stopRelayCleanly(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = cmd.Process.Signal(syscall.SIGINT)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		return fmt.Errorf("relay did not exit cleanly on SIGINT: %v", <-done)
	}
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func pubHexFromSeed(seed byte) string {
	var raw [32]byte
	for i := range raw {
		raw[i] = seed
	}
	priv := ed25519.NewKeyFromSeed(raw[:])
	pub := priv.Public().(ed25519.PublicKey)
	return hex.EncodeToString(pub)
}

func TestManagedContactsStandalone(t *testing.T) {
	if *managedProbe == "" {
		t.Skip("-managed-probe not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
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
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0600); err != nil {
		t.Fatal(err)
	}

	// Deterministic test identities matching managed_contacts.zig:
	//   0x51 = Host 1, 0x52 = Host 2, 0x61 = Client A, 0x62 = Client B, 0x63 = Client C, 0x71 = Static peer S
	h1Hex := pubHexFromSeed(0x51)
	h2Hex := pubHexFromSeed(0x52)
	aHex := pubHexFromSeed(0x61)
	bHex := pubHexFromSeed(0x62)
	sHex := pubHexFromSeed(0x71)

	staticAllowFile := filepath.Join(dir, "static_allow")
	if err := os.WriteFile(staticAllowFile, []byte(strings.Join([]string{h1Hex, h2Hex, aHex, bHex, sHex}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	managedHostsFile := filepath.Join(dir, "managed_hosts")
	if err := os.WriteFile(managedHostsFile, []byte(strings.Join([]string{h1Hex, h2Hex}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	managedStaticFile := filepath.Join(dir, "managed_static_peer")
	if err := os.WriteFile(managedStaticFile, []byte(sHex+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	staticPort := freeLocalPort(t)
	managedPort := freeLocalPort(t)
	staticAddr := fmt.Sprintf("127.0.0.1:%d", staticPort)
	managedAddr := fmt.Sprintf("127.0.0.1:%d", managedPort)

	staticCmd, err := startManagedRelayCLI(ctx, relayExe, staticAddr, crtPath, keyPath, "-allow-file", staticAllowFile)
	if err != nil {
		t.Fatalf("start static relay: %v", err)
	}
	defer func() { _ = stopRelayCleanly(staticCmd) }()

	managedCmd, err := startManagedRelayCLI(ctx, relayExe, managedAddr, crtPath, keyPath,
		"-managed-host-file", managedHostsFile,
		"-allow-file", managedStaticFile,
		"-max-managed-contacts-per-host", "2",
	)
	if err != nil {
		t.Fatalf("start managed relay: %v", err)
	}
	defer func() { _ = stopRelayCleanly(managedCmd) }()

	probeCmd := exec.CommandContext(ctx, *managedProbe,
		fmt.Sprintf("%d", staticPort),
		fmt.Sprintf("%d", managedPort),
		crtPath,
	)
	probeCmd.Stderr = os.Stderr
	stdin, err := probeCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := probeCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := probeCmd.Start(); err != nil {
		t.Fatalf("start managed probe: %v", err)
	}

	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		t.Logf("[zig] %s", line)
		if line == "CMD:RESTART_MANAGED_RELAY" {
			if err := stopRelayCleanly(managedCmd); err != nil {
				t.Fatalf("stop managed relay gen1: %v", err)
			}
			time.Sleep(120 * time.Millisecond)
			managedCmd, err = startManagedRelayCLI(ctx, relayExe, managedAddr, crtPath, keyPath,
				"-managed-host-file", managedHostsFile,
				"-allow-file", managedStaticFile,
				"-max-managed-contacts-per-host", "2",
			)
			if err != nil {
				t.Fatalf("restart managed relay gen2: %v", err)
			}
			if _, err := fmt.Fprintln(stdin, "RESTARTED"); err != nil {
				t.Fatalf("ack restart to zig: %v", err)
			}
		}
	}
	_ = stdin.Close()
	if err := probeCmd.Wait(); err != nil {
		t.Fatalf("exp-relay-managed failed: %v", err)
	}
}
