package main

import (
	"bytes"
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
	"testing"
	"time"
)

var elBench = flag.String("el-bench", "", "compiled Zig Stage 6B.5 scheduling baseline binary")
var elIce = flag.Bool("el-ice", false, "also measure Relay+ICE window")

func seedPeerHex(b byte) string {
	var seed [32]byte
	for i := range seed {
		seed[i] = b
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return hex.EncodeToString(pub)
}

func TestEventLoopRelayBaseline(t *testing.T) {
	if *elBench == "" {
		t.Skip("pass -el-bench=/path/to/exp-eventloop-baseline")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	dir := t.TempDir()
	relayExe := filepath.Join(dir, "octoii-relay")
	build := exec.CommandContext(ctx, "go", "build", "-o", relayExe, "github.com/octoii-works/octoii-net/relay/cmd/octoii-relay")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build relay: %v: %s", err, out)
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

	crtFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	allowFile := filepath.Join(dir, "allow.txt")
	if err := os.WriteFile(crtFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0600); err != nil {
		t.Fatal(err)
	}
	allowed := strings.Join([]string{seedPeerHex(0x51), seedPeerHex(0x52)}, "\n") + "\n"
	if err := os.WriteFile(allowFile, []byte(allowed), 0600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	_ = ln.Close()

	relayCmd, err := startStandaloneRelay(ctx, relayExe, addr, crtFile, keyFile, allowFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = relayCmd.Process.Kill()
		_ = relayCmd.Wait()
	}()

	runProbe := func(extra ...string) {
		args := append([]string{"--relay-port", fmt.Sprintf("%d", port), "--ca-file", crtFile}, extra...)
		cmd := exec.CommandContext(ctx, *elBench, args...)
		var buf bytes.Buffer
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		err := cmd.Run()
		t.Logf("\n%s", buf.String())
		if err != nil {
			t.Fatalf("bench %v failed: %v", args, err)
		}
	}

	// Cross-keepalive idle window (6000ms > 5000ms draft2 liveness quiet period) proves exact
	// liveness timer firing with zero empty polling turns and intact post-idle echo.
	runProbe("--idle-ms", "6000")
	if *elIce {
		runProbe("--ice", "--idle-ms", "2000")
	}
}
