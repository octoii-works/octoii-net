package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestUnregisteredClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var l link
	defer l.close()
	if err := l.start(ctx); err != nil {
		t.Fatal(err)
	}
	other, _, err := identity(0x43)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(l.server.Certificate())
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &other, nil }}}}
	ws, _, err := websocket.Dial(ctx, "wss://"+l.server.Listener.Addr().String(), &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{protocol}})
	if err == nil {
		ws.CloseNow()
		t.Fatal("unregistered identity admitted")
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
}

func TestMalformedFrames(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  websocket.MessageType
		data []byte
	}{
		{"wrong direction", websocket.MessageBinary, append([]byte{3}, make([]byte, 33)...)},
		{"no payload", websocket.MessageBinary, append([]byte{2}, make([]byte, 32)...)},
		{"oversized", websocket.MessageBinary, append([]byte{2}, make([]byte, 65536)...)},
		{"text", websocket.MessageText, []byte("invalid")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var l link
			defer l.close()
			if err := l.start(ctx); err != nil {
				t.Fatal(err)
			}
			if len(tc.data) >= 33 {
				copy(tc.data[1:33], l.id[1][:])
			}
			if err := l.ws[0].Write(ctx, tc.typ, tc.data); err != nil {
				t.Fatal(err)
			}
			_, _, err := l.ws[0].Read(ctx)
			if err == nil || ctx.Err() != nil {
				t.Fatalf("expected immediate disconnect, got %v", err)
			}
		})
	}
}
