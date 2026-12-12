# Octoii Relay (`octoii-relay.draft1`)

Self-hostable Go 1.26+ WebSocket relay for the draft profile in [RFC 0002 §3–§4](../docs/rfcs/0002-paths-and-relay.md).

- **Wire subprotocol**: `octoii-relay.draft1` (binary WebSocket messages only, compression disabled, 65,536-byte cap)
- **Authentication**: TLS 1.3 mutual TLS (`tls.RequireAnyClientCert`) with RFC 0001 §3.1 self-signed Ed25519 X.509 leaf validation and local allowlist pinning
- **Privacy**: Endpoints encrypt application data before forwarding. The relay can see keys used for routing, client addresses, packet sizes and timing. It has no public peer listing.

## Build and Test

```bash
cd relay
go test -race ./...
go vet ./...
go build -o octoii-relay ./cmd/octoii-relay
```

## Run Standalone

Provide a TLS server certificate/key and one or more allowed 64-character hex Ed25519 peer public keys via `-allow` or `-allow-file`:

```bash
./octoii-relay \
  -listen :8443 \
  -path /relay \
  -tls-cert /path/to/server.crt \
  -tls-key /path/to/server.key \
  -allow "$PEER_A_HEX" \
  -allow "$PEER_B_HEX"
```

Or load peer keys from a file (one 64-hex key per line, `#` comments allowed):

```bash
./octoii-relay \
  -listen :8443 \
  -path /relay \
  -tls-cert /path/to/server.crt \
  -tls-key /path/to/server.key \
  -allow-file /path/to/allowed-peers.txt
```

Operational limit flags:
- `-max-pending-upgrades` (default `64`)
- `-max-live-peers` (default `1024`)
- `-max-queued-bytes-per-peer` (default `262144`)
- `-max-queued-bytes-total` (default `16777216`)
- `-max-queue-age` (default `5s`)
- `-max-msg-rate` (default `2000` msgs/sec per peer)
- `-max-egress-bps` (default `67108864` bytes/sec aggregate)
- `-ping-interval` (default `15s`)
- `-pong-timeout` (default `5s`)

## Embed as `http.Handler`

```go
h, err := relay.New(allowedPeers)
if err != nil {
    return err
}
mux := http.NewServeMux()
mux.Handle("/custom/relay/path", h)

srv := &http.Server{
    Addr:      ":8443",
    Handler:   mux,
    TLSConfig: relay.NewServerTLSConfig(serverCert),
}
```
