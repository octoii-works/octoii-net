package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/octoii-works/octoii-net/relay"
)

var endpoints = flag.String("endpoints", "", "compiled Zig endpoint probe")

var checkLinks = flag.Bool("check-links", false, "require one relay transport for each of three endpoints")

var restartRelay = flag.Bool("restart-relay", false, "stop and restart the standalone relay CLI on the same address when signaled")

func startStandaloneRelay(ctx context.Context, exe, addr, crt, keyfile, allowed string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, exe, "-listen", addr, "-tls-cert", crt, "-tls-key", keyfile, "-allow-file", allowed, "-max-pending-upgrades", "1", "-max-live-peers", "3")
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

// Count TCP connections without terminating TLS or inspecting endpoint data.
// The CLI readiness check goes directly to the server and is not counted.
func countLinks(t *testing.T, target string) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	var tasks sync.WaitGroup
	tasks.Go(func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			tasks.Go(func() {
				defer client.Close()
				server, err := net.DialTimeout("tcp4", target, time.Second)
				if err != nil {
					return
				}
				defer server.Close()
				tasks.Go(func() {
					_, _ = io.Copy(server, client)
					server.Close()
				})
				_, _ = io.Copy(client, server)
			})
		}
	})
	t.Cleanup(func() { ln.Close(); tasks.Wait() })
	return ln.Addr().String(), &n
}

// Exercise the actual CLI with temporary credentials and an independent TLS client.
func TestStandalone(t *testing.T) {
	if testing.Short() {
		t.Skip("builds relay command")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	dir := t.TempDir()
	exe := filepath.Join(dir, "octoii-relay")
	build := exec.CommandContext(ctx, "go", "build", "-o", exe, "github.com/octoii-works/octoii-net/relay/cmd/octoii-relay")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	crt := write("tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyfile := write("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	var l link
	var certs [2]tls.Certificate
	for i := range certs {
		certs[i], l.id[i], err = identity(byte(0x41 + i))
		if err != nil {
			t.Fatal(err)
		}
	}
	var peers []byte
	for seed := byte(0x41); seed <= 0x46; seed++ {
		_, id, err := identity(seed)
		if err != nil {
			t.Fatal(err)
		}
		peers = fmt.Appendf(peers, "%x\n", id)
	}
	allowed := write("peers", peers)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	cmd, err := startStandaloneRelay(ctx, exe, addr, crt, keyfile, allowed)
	if err != nil {
		t.Fatal(err)
	}
	activeRelay := cmd
	defer func() {
		if activeRelay != nil && activeRelay.ProcessState == nil {
			cancel()
			_ = activeRelay.Wait()
		}
	}()
	defer l.close()
	stopRelay := func() {
		t.Helper()
		if err := activeRelay.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		if err := activeRelay.Wait(); err != nil {
			t.Fatal(err)
		}
		activeRelay = nil
	}
	if *endpoints != "" {
		var links *atomic.Int32
		if *checkLinks {
			addr, links = countLinks(t, addr)
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		cmdZig := exec.CommandContext(ctx, *endpoints, port, crt)
		ready, err := cmdZig.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		control, err := cmdZig.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		defer control.Close()
		cmdZig.Stderr = os.Stderr
		if err := cmdZig.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cmdZig.ProcessState == nil {
				cancel()
				_ = cmdZig.Wait()
			}
		}()
		expect := func(want byte) {
			t.Helper()
			var signal [1]byte
			if _, err := io.ReadFull(ready, signal[:]); err != nil || signal[0] != want {
				t.Fatalf("expected Zig signal %q, received %q (%v)", want, signal[0], err)
			}
		}
		expect('!')
		stopRelay()
		if *restartRelay {
			stoppedAt := time.Now()
			expect('R')
			if gap := 150*time.Millisecond - time.Since(stoppedAt); gap > 0 {
				time.Sleep(gap)
			}
			activeRelay, err = startStandaloneRelay(ctx, exe, addr, crt, keyfile, allowed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := control.Write([]byte{'R'}); err != nil {
				t.Fatal(err)
			}
			expect('!')
			stopRelay()
		}
		if err := cmdZig.Wait(); err != nil {
			t.Fatal(err)
		}
		if links != nil {
			if got := links.Load(); got != 3 {
				t.Fatalf("expected 3 relay TCP connections, got %d", got)
			}
			t.Log("observed exactly three relay TCP connections")
		}
		return
	} else {
		// Verify standalone binary strictly rejects draft1, draft2, mixed, unknown, and missing subprotocols.
		roots := x509.NewCertPool()
		roots.AddCert(root)
		for _, tc := range []struct {
			name      string
			subprotos []string
			role      string
		}{
			{"draft1", []string{"octoii-relay.draft1"}, relay.RoleListener},
			{"draft2", []string{"octoii-relay.draft2"}, relay.RoleListener},
			{"mixed_v1_draft2", []string{relay.Subprotocol, "octoii-relay.draft2"}, relay.RoleListener},
			{"unknown", []string{"octoii-relay.v2"}, relay.RoleListener},
			{"missing_subprotocol", nil, relay.RoleListener},
			{"missing_role", []string{relay.Subprotocol}, ""},
		} {
			tr := &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      roots,
				ServerName:   "localhost",
				Certificates: []tls.Certificate{certs[0]},
			}}
			hdr := http.Header{}
			if tc.role != "" {
				hdr.Set(relay.RoleHeader, tc.role)
			}
			conn, resp, err := websocket.Dial(ctx, "wss://"+addr+"/relay", &websocket.DialOptions{
				HTTPClient:      &http.Client{Transport: tr},
				Subprotocols:    tc.subprotos,
				HTTPHeader:      hdr,
				CompressionMode: websocket.CompressionDisabled,
			})
			tr.CloseIdleConnections()
			if err == nil {
				conn.CloseNow()
				t.Fatalf("standalone octoii-relay accepted disallowed negotiation %s", tc.name)
			}
			if resp == nil || resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("standalone octoii-relay %s: expected 400, got resp=%v err=%v", tc.name, resp, err)
			}
		}

		if err := l.connect(ctx, "wss://"+addr+"/relay", root, certs); err != nil {
			t.Fatal(err)
		}
		for i := range certs {
			if err := l.forward(ctx, i, []byte{0, 1, 2, 3}); err != nil {
				t.Fatal(err)
			}
		}
	}
	stopRelay()
}
