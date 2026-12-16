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
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/coder/websocket"
	"github.com/octoii-works/octoii-net/relay"
)

const protocol = relay.Subprotocol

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
		hdr := http.Header{}
		hdr.Set(relay.RoleHeader, relay.RoleListener)
		ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{
			HTTPClient:      &http.Client{Transport: tr},
			Subprotocols:    []string{protocol},
			HTTPHeader:      hdr,
			CompressionMode: websocket.CompressionDisabled,
		})
		if err != nil {
			return err
		}
		l.ws[i] = ws
		ws.SetReadLimit(relay.MaxFrameBytes)
		typ, msg, err := ws.Read(ctx)
		if err != nil || typ != websocket.MessageBinary || ws.Subprotocol() != protocol {
			return fmt.Errorf("registration failed: %v", err)
		}
		rid, decErr := relay.DecodeRegistered(msg)
		if decErr != nil || rid != 0 {
			return fmt.Errorf("registration frame invalid: rid=%d err=%v", rid, decErr)
		}
	}
	return nil
}

func (l *link) forward(ctx context.Context, src int, p []byte) error {
	if bytes.Contains(p, []byte("octoii-probe-private-application-bytes")) {
		return fmt.Errorf("plaintext at relay boundary")
	}
	dst := 1 - src
	msg, err := relay.EncodeSend(l.id[dst], 0, p)
	if err != nil {
		return err
	}
	if err := l.ws[src].Write(ctx, websocket.MessageBinary, msg); err != nil {
		return err
	}
	typ, got, err := l.ws[dst].Read(ctx)
	if err != nil {
		return err
	}
	if typ != websocket.MessageBinary {
		return fmt.Errorf("bad forwarded frame type: %v", typ)
	}
	srcKey, srcRoute, gotPayload, err := relay.DecodeDeliver(got)
	if err != nil || srcKey != l.id[src] || srcRoute != 0 || !bytes.Equal(gotPayload, p) {
		return fmt.Errorf("bad forwarded frame: route=%d err=%v", srcRoute, err)
	}
	copy(p, gotPayload)
	return nil
}
