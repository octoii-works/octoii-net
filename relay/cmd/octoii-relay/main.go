package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/octoii-works/octoii-net/relay"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	var (
		listenAddr = flag.String("listen", ":8443", "TLS listen address")
		wsPath     = flag.String("path", "/relay", "HTTP URL path to mount the WebSocket relay handler")
		tlsCert    = flag.String("tls-cert", "", "Path to server TLS certificate PEM file (required)")
		tlsKey     = flag.String("tls-key", "", "Path to server TLS private key PEM file (required)")
		allowFile            = flag.String("allow-file", "", "Optional path to file containing allowed 64-hex Ed25519 peer keys (one per line)")
		allowKeys            multiFlag
		managedHostFile      = flag.String("managed-host-file", "", "Optional path to file containing operator-authorized managed Host 64-hex Ed25519 keys (one per line)")
		managedHostKeys      multiFlag
		maxManagedContacts   = flag.Int("max-managed-contacts-per-host", relay.DefaultMaxManagedContactsPerHost, "Maximum managed contacts permitted per Host")
		maxOpenInvites       = flag.Int("max-open-invites-per-host", relay.DefaultMaxOpenInvitesPerHost, "Maximum concurrent open invitations per Host")

		maxPendingUpgrades = flag.Int("max-pending-upgrades", 64, "Maximum concurrent pending WebSocket upgrades")
		maxLivePeers       = flag.Int("max-live-peers", 1024, "Maximum concurrent live sessions")
		maxSessionsPerPeer = flag.Int("max-sessions-per-peer", 16, "Maximum concurrent sessions per PeerId")
		maxReturnRoutes    = flag.Int("max-return-routes-per-dialer", 32, "Maximum authorized listener return routes per dialer session")
		maxQueuedPerPeer   = flag.Int("max-queued-bytes-per-peer", 256*1024, "Maximum queued egress bytes per peer")
		maxQueuedTotal     = flag.Int("max-queued-bytes-total", 16*1024*1024, "Maximum aggregate queued egress bytes")
		maxQueueAge        = flag.Duration("max-queue-age", 5*time.Second, "Maximum age of a queued relay payload")
		maxMsgRate         = flag.Float64("max-msg-rate", 2000, "Maximum incoming messages/sec per peer")
		maxEgressBps       = flag.Float64("max-egress-bps", 64*1024*1024, "Maximum aggregate egress bytes/sec")
		pingInterval       = flag.Duration("ping-interval", 15*time.Second, "WebSocket ping keepalive interval")
		pongTimeout        = flag.Duration("pong-timeout", 5*time.Second, "WebSocket pong timeout before expiring lease")
	)
	flag.Var(&allowKeys, "allow", "Allowed 64-hex Ed25519 peer public key (repeatable)")
	flag.Var(&managedHostKeys, "managed-host", "Operator-authorized managed Host 64-hex Ed25519 public key (repeatable)")
	flag.Parse()

	if *tlsCert == "" || *tlsKey == "" {
		fmt.Fprintln(os.Stderr, "error: -tls-cert and -tls-key are required")
		os.Exit(2)
	}

	allowed, err := loadAllowedPeers(allowKeys, *allowFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	managedHosts, err := loadAllowedPeers(managedHostKeys, *managedHostFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if len(allowed) == 0 && len(managedHosts) == 0 {
		fmt.Fprintln(os.Stderr, "error: at least one peer key must be configured via -allow/-allow-file or -managed-host/-managed-host-file")
		os.Exit(2)
	}

	cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: loading TLS keypair: %v\n", err)
		os.Exit(1)
	}

	srv, err := relay.NewWithConfig(relay.Config{
		AllowedPeers:              allowed,
		ManagedHosts:              managedHosts,
		MaxManagedContactsPerHost: *maxManagedContacts,
		MaxOpenInvitesPerHost:     *maxOpenInvites,
		MaxPendingUpgrades:        *maxPendingUpgrades,
		MaxLivePeers:              *maxLivePeers,
		MaxSessionsPerPeer:        *maxSessionsPerPeer,
		MaxReturnRoutesPerDialer:  *maxReturnRoutes,
		MaxQueuedBytesPerPeer:     *maxQueuedPerPeer,
		MaxQueuedBytesTotal:       *maxQueuedTotal,
		MaxQueueAge:               *maxQueueAge,
		MaxMessagesPerSecPerPeer:  *maxMsgRate,
		MaxEgressBytesPerSec:      *maxEgressBps,
		PingInterval:              *pingInterval,
		PongTimeout:               *pongTimeout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: initializing relay: %v\n", err)
		os.Exit(1)
	}

	if !strings.HasPrefix(*wsPath, "/") || strings.ContainsAny(*wsPath, "?#{} \t\n") {
		log.Fatal("invalid -path, expected a literal URL path")
	}
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != *wsPath {
			http.NotFound(w, r)
			return
		}
		srv.ServeHTTP(w, r)
	})

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		TLSConfig:         relay.NewServerTLSConfig(cert),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("octoii-relay listening on %s (path=%s subprotocol=%s allowed_peers=%d managed_hosts=%d)", *listenAddr, *wsPath, relay.Subprotocol, len(allowed), len(managedHosts))
		errCh <- httpSrv.ListenAndServeTLS("", "")
	}()

	select {
	case <-ctx.Done():
		log.Printf("octoii-relay shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		_ = srv.Shutdown(shutCtx)
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "error: server exited: %v\n", err)
			os.Exit(1)
		}
	}
}

func loadAllowedPeers(inline []string, path string) ([][32]byte, error) {
	seen := make(map[[32]byte]struct{})
	var out [][32]byte

	addHex := func(raw string) error {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil
		}
		b, err := hex.DecodeString(trimmed)
		if err != nil || len(b) != 32 {
			return fmt.Errorf("invalid 64-hex Ed25519 peer key")
		}
		var key [32]byte
		copy(key[:], b)
		if _, dup := seen[key]; !dup {
			seen[key] = struct{}{}
			out = append(out, key)
		}
		return nil
	}

	for _, k := range inline {
		if err := addHex(k); err != nil {
			return nil, err
		}
	}

	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("opening allow-file: %w", err)
		}
		defer f.Close()

		sc := bufio.NewScanner(f)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := addHex(line); err != nil {
				return nil, fmt.Errorf("allow-file line %d: %w", lineNo, err)
			}
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("reading allow-file: %w", err)
		}
	}

	return out, nil
}
