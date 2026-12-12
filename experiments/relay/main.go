// Loopback-only transport experiment. This is not a deployable relay.
// Fixed test identities mirror endpoints.zig. Never use them outside this test.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/octoii-works/octoii-net/relay"
)

const protocol = "octoii-relay.draft1"

type key [32]byte

func identity(seed byte) (tls.Certificate, key, error) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	pub := priv.Public().(ed25519.PublicKey)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(seed)), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, key(pub), err
}

type link struct {
	id     [2]key
	ws     [2]*websocket.Conn
	server *httptest.Server
}

func (l *link) close() {
	for _, ws := range l.ws {
		if ws != nil {
			ws.CloseNow()
		}
	}
	if l.server != nil {
		l.server.Close()
	}
}

func (l *link) start(ctx context.Context) error {
	var certs [2]tls.Certificate

	for i := range certs {
		cert, id, err := identity(byte(0x41 + i))
		if err != nil {
			return err
		}
		certs[i], l.id[i] = cert, id
	}
	handler, err := relay.New([][32]byte{l.id[0], l.id[1]})
	if err != nil {
		return err
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	l.server = srv
	return l.connect(ctx, "wss://"+srv.Listener.Addr().String(), srv.Certificate(), certs)
}

func (l *link) connect(ctx context.Context, url string, root *x509.Certificate, certs [2]tls.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(root)
	for i, cert := range certs {
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}}}
		ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{protocol}})
		if err != nil {
			return err
		}
		l.ws[i] = ws
		ws.SetReadLimit(65536)
		typ, msg, err := ws.Read(ctx)
		if err != nil || typ != websocket.MessageBinary || !bytes.Equal(msg, []byte{1}) || ws.Subprotocol() != protocol {
			return fmt.Errorf("registration failed: %v", err)
		}
	}
	return nil
}

func (l *link) forward(ctx context.Context, src int, p []byte) error {
	if bytes.Contains(p, []byte("octoii-probe-private-application-bytes")) {
		return fmt.Errorf("plaintext at relay boundary")
	}
	dst := 1 - src
	msg := make([]byte, 33+len(p))
	msg[0] = 2
	copy(msg[1:], l.id[dst][:])
	copy(msg[33:], p)
	if err := l.ws[src].Write(ctx, websocket.MessageBinary, msg); err != nil {
		return err
	}
	typ, got, err := l.ws[dst].Read(ctx)
	if err != nil {
		return err
	}
	if typ != websocket.MessageBinary || len(got) != len(msg) || got[0] != 3 || !bytes.Equal(got[1:33], l.id[src][:]) || !bytes.Equal(got[33:], p) {
		return fmt.Errorf("bad forwarded frame")
	}
	copy(p, got[33:])
	return nil
}

// Direct packets bypass Go entirely. Every datagram arriving at the local
// bridge must cross both WebSocket connections or be dropped.
func run(exe string, routes [3]bool, impair bool) (result error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	var l link
	defer l.close()
	if err := l.start(ctx); err != nil {
		return err
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4()})
	if err != nil {
		return err
	}
	defer sock.Close()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	var ports [2]uint16
	if err = binary.Read(output, binary.BigEndian, &ports); err != nil {
		return err
	}
	loopback := net.IPv4(127, 0, 0, 1).To4()
	client := &net.UDPAddr{IP: loopback, Port: int(ports[0])}
	server := &net.UDPAddr{IP: loopback, Port: int(ports[1])}
	var phase atomic.Int32
	var counts [3][2]atomic.Int32
	var dropped [3][2]atomic.Bool
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := sock.ReadFromUDP(buf)
			if err != nil {
				done <- err
				return
			}
			src, dst := 0, server
			if from.AddrPort() == server.AddrPort() {
				src, dst = 1, client
			} else if from.AddrPort() != client.AddrPort() {
				continue
			}
			idx := phase.Load()
			// Force QUIC to recover a data-sized packet in each direction
			// after a switch. Leave the handshake and small ACKs alone.
			if impair && idx > 0 && n > 512 && !dropped[idx][src].Swap(true) {
				continue
			}
			if !routes[idx] {
				continue
			}
			if err = l.forward(ctx, src, buf[:n]); err != nil {
				done <- err
				cancel()
				return
			}
			counts[idx][src].Add(1)
			if _, err = sock.WriteToUDP(buf[:n], dst); err != nil {
				done <- err
				cancel()
				return
			}
		}
	}()
	defer func() {
		sock.Close()
		select {
		case pumpErr := <-done:
			if !errors.Is(pumpErr, net.ErrClosed) {
				result = errors.Join(result, pumpErr)
			}
		case <-ctx.Done():
			result = errors.Join(result, ctx.Err(), <-done)
		}
	}()
	if err = binary.Write(input, binary.BigEndian, uint16(sock.LocalAddr().(*net.UDPAddr).Port)); err != nil {
		return err
	}
	for i := range routes {
		var active byte
		if routes[i] {
			active = 1
		}
		phase.Store(int32(i))
		if _, err = input.Write([]byte{active}); err != nil {
			return err
		}
		if i < 2 {
			var b [1]byte
			if _, err = io.ReadFull(output, b[:]); err != nil || b[0] != '!' {
				return fmt.Errorf("phase %d: %v", i, err)
			}
		} else if err = cmd.Wait(); err != nil {
			return err
		}
		a, b := counts[i][0].Load(), counts[i][1].Load()
		if routes[i] && (a == 0 || b == 0) {
			return fmt.Errorf("empty path at phase %d", i)
		}
		if routes[i] && impair && i > 0 && (!dropped[i][0].Load() || !dropped[i][1].Load()) {
			return fmt.Errorf("phase %d: loss not exercised", i)
		}
		path := "UDP"
		if routes[i] {
			path = "WSS"
		}
		fmt.Printf("%s relay packets %d/%d, verified 65536 bytes each way\n", path, a, b)
	}
	return nil
}
func main() {
	for _, impair := range []bool{false, true} {
		fmt.Printf("drop first data-sized packet each way on switching to WSS: %v\n", impair)
		for _, routes := range [][3]bool{{false, true, false}, {true, false, true}} {
			if err := run(os.Args[1], routes, impair); err != nil {
				log.Fatal(err)
			}
		}
	}
}
