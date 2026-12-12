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
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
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

// Only the two pinned test leaves can register. No application data, session
// keys or endpoint private keys are needed by the forwarding handler.
type relay struct {
	mu    sync.Mutex
	peers map[key]*websocket.Conn
}

func (r *relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	id := key(req.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey))
	conn, err := websocket.Accept(w, req, &websocket.AcceptOptions{Subprotocols: []string{protocol}})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != protocol {
		return
	}
	conn.SetReadLimit(65536)
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()
	r.mu.Lock()
	if r.peers[id] != nil {
		r.mu.Unlock()
		return
	}
	r.peers[id] = conn
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(r.peers, id); r.mu.Unlock() }()
	if conn.Write(ctx, websocket.MessageBinary, []byte{1}) != nil {
		return
	}
	for {
		typ, msg, err := conn.Read(ctx)
		if err != nil || typ != websocket.MessageBinary || len(msg) < 34 || len(msg) > 65536 || msg[0] != 2 {
			return
		}
		// A known-plaintext sentinel catches accidental raw forwarding.
		// Its absence alone cannot prove confidentiality.
		if bytes.Contains(msg[33:], []byte("octoii-probe-private-application-bytes")) {
			return
		}
		dst := key(msg[1:33])
		r.mu.Lock()
		target := r.peers[dst]
		r.mu.Unlock()
		if target == nil || dst == id {
			return
		}
		msg[0] = 3
		copy(msg[1:33], id[:])
		if target.Write(ctx, websocket.MessageBinary, msg) != nil {
			return
		}
	}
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
	pool := x509.NewCertPool()
	for i := range certs {
		cert, id, err := identity(byte(0x41 + i))
		if err != nil {
			return err
		}
		certs[i], l.id[i] = cert, id
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return err
		}
		pool.AddCert(leaf)
	}
	srv := httptest.NewUnstartedServer(&relay{peers: make(map[key]*websocket.Conn)})
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 1 {
			for _, cert := range certs {
				if bytes.Equal(cert.Certificate[0], s.PeerCertificates[0].Raw) {
					return nil
				}
			}
		}
		return fmt.Errorf("unexpected client leaf")
	}}
	srv.StartTLS()
	l.server = srv
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	for i, cert := range certs {
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{cert}}}
		ws, _, err := websocket.Dial(ctx, "wss://"+srv.Listener.Addr().String(), &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{protocol}})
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

// The socket is the stable address visible to both endpoints. There is no
// direct fallback during WSS phases. Every forwarded datagram is checked.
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
	var port uint16
	if err = binary.Read(output, binary.BigEndian, &port); err != nil {
		return err
	}
	server := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: int(port)}
	var phase atomic.Int32
	var counts [3][2]atomic.Int32
	var dropped [3][2]atomic.Bool
	done := make(chan error, 1)
	go func() {
		var client *net.UDPAddr
		buf := make([]byte, 65536)
		for {
			n, from, err := sock.ReadFromUDP(buf)
			if err != nil {
				done <- err
				return
			}
			if client == nil {
				client = from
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
			if routes[idx] {
				if err = l.forward(ctx, src, buf[:n]); err != nil {
					done <- err
					cancel()
					return
				}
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
		if i < 2 {
			var b [1]byte
			if _, err = io.ReadFull(output, b[:]); err != nil || b[0] != '!' {
				return fmt.Errorf("phase %d: %v", i, err)
			}
			phase.Add(1)
			if _, err = input.Write(b[:]); err != nil {
				return err
			}
		} else if err = cmd.Wait(); err != nil {
			return err
		}
		a, b := counts[i][0].Load(), counts[i][1].Load()
		if a == 0 || b == 0 {
			return fmt.Errorf("empty path at phase %d", i)
		}
		if impair && i > 0 && (!dropped[i][0].Load() || !dropped[i][1].Load()) {
			return fmt.Errorf("phase %d: loss not exercised", i)
		}
		path := "UDP"
		if routes[i] {
			path = "WSS"
		}
		fmt.Printf("%s packets %d/%d, verified 65536 bytes each way\n", path, a, b)
	}
	return nil
}
func main() {
	for _, impair := range []bool{false, true} {
		fmt.Printf("drop first data-sized packet each way after switching: %v\n", impair)
		for _, routes := range [][3]bool{{false, true, false}, {true, false, true}} {
			if err := run(os.Args[1], routes, impair); err != nil {
				log.Fatal(err)
			}
		}
	}
}
