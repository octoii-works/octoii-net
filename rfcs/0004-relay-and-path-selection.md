# RFC-0004: Blind WSS Relay Protocol, Operations, and Path Selection

- **RFC**: 0004
- **Status**: Active (Standalone `octoii-relay` binary & wire profiles) / Experimental (SDK Relay attachment, authenticated direct probing, opt-in `libjuice` ICE)
- **Applies To**: `octoii-relay` server, `octoii-relay.v1` wire protocol, SDK path management & optional ICE

---

## Relay v1 transition for 0.3.0

**Implemented for 0.3.0 (breaking cutover from 0.2.0 drafts).** The sole wire profile is now `octoii-relay.v1`. It establishes the first numbered Relay wire baseline, retaining the 8-byte `route_id` framing and single-listener / multi-dialer role semantics under an explicitly negotiated WebSocket subprotocol. Draft protocol selection (`RelayProtocol` and `RelayConfig.protocol`) and all dual-protocol server/client branches have been removed. Both client and server strictly reject missing, ambiguous, mixed, duplicate, legacy draft (`octoii-relay.draft1` / `octoii-relay.draft2`), or unknown protocol selections without automatic fallback.

A registration has exactly one role (`listener` or `dialer`). Each identity may hold one stable listener (`route_id = 0`) and multiple temporary dialer leases (`route_id >= 1`). Authenticated sender stamping, exact lease-bound return-route authorization, shared per-identity quotas, and WSS session-generation fencing remain strictly enforced. A fresh listener registration never inherits an old return grant. Validated direct paths survive Relay outages, and operations are never automatically replayed across a Relay restart.

For independent codec tests, let `K` be the 32 bytes from `00` through `1f` in ascending order and `R` be the eight bytes `01 02 03 04 05 06 07 08`. Concatenation below is bytewise. These vectors exclude WebSocket framing and masking.

| Message | Bytes | Length |
| --- | --- | ---: |
| Listener registered | `01 00 00 00 00 00 00 00 00` | 9 |
| Dialer registered | `01 R` | 9 |
| Send to temporary route | `02 K R ff` | 42 |
| Deliver from temporary route | `03 K R ff` | 42 |
| Unavailable | `04 K R` | 41 |

Both the Go Relay and Zig SDK codecs are verified against these exact fixed bytes, including zero route IDs, the exact `65,495`-byte maximum payload (`65,536`-byte binary frame), empty and oversized (`65,496`-byte) payloads, malformed and legacy draft lengths, and incorrect directions (`0x02` rejected on client decode; `0x01`/`0x03`/`0x04` rejected on Relay ingest). Subprotocol negotiation is verified independently of payload decoding, because the identical framing layout cannot distinguish a negotiated version on its own.

**Coordinated upgrade, rollback, and independent versioning:**

- Upgrade the `octoii-relay` server and its SDK clients as a coordinated set. Legacy `0.1.0` / `0.2.0` draft clients cannot negotiate with an `octoii-relay.v1` server (rejected with HTTP `400 Bad Request`), and `0.3.0` `octoii-relay.v1` clients reject legacy draft servers (`error.UpgradeRejected`).
- For a staged migration across deployments, run the `octoii-relay.v1` Relay on a separate service address from the legacy draft cohort and cut clients over by cohort.
- To roll back, revert both the Relay binary and its client cohort together.
- Software releases (`0.1.0`, `0.2.0`, `0.3.0`) and wire protocol identifiers (`octoii-relay.v1`) are versioned independently: historical `0.1.0` and `0.2.0` releases retain their original draft identifiers, while `PeerAddress` tickets, ICE control messages, direct probe tags, TLS exporter labels, application ALPNs, and external standards keep their own independent owners and versions. Future incompatible Relay wire extensions require a distinct negotiated subprotocol identifier.

## 1. Blind Relay Design Principle

When direct UDP connectivity is blocked by NATs or restrictive firewalls, Octoii Net endpoints can exchange encrypted QUIC datagrams through a self-hosted WebSocket-over-TLS (`wss://`) Relay (`octoii-relay`).

The Relay is **cryptographically blind**:

- It terminates only the outer TLS 1.3 WebSocket transport and verifies each client's Ed25519 leaf certificate against an explicit peer allowlist.
- Every forwarded payload is an opaque QUIC datagram. The Relay never sees TLS-over-QUIC handshakes in plaintext, never inspects ALPNs or stream contents, and cannot forge or alter a `PeerId`.
- Relay authorization only governs who may use Relay bandwidth; end-to-end device trust and protocol admission still happen inside QUIC ([RFC-0001](0001-architecture-and-trust.md)).

---

## 2. Wire Protocol Specification

### 2.1 Transport Upgrade and Authentication

Clients connect over TLS 1.3 (`wss://`) to the configured HTTP URL path (default `/relay`) and present their self-signed Ed25519 leaf certificate. The Relay verifies the certificate's direct Ed25519 signature (`CheckSignature`), checks the 32-byte public key against `AllowedPeers`, and strictly negotiates the sole WebSocket subprotocol:

- `Sec-WebSocket-Protocol: octoii-relay.v1` — Multi-process shared-identity routing supporting one stable listener lease (`route_id = 0`) plus multiple ephemeral dialer routes (`route_id >= 1`) per `PeerId`, selected via HTTP request header `X-Octoii-Relay-Role: listener` or `X-Octoii-Relay-Role: dialer`. Missing, empty, duplicate, mixed, draft, or unknown subprotocol tokens are rejected with `400 Bad Request` without fallback; clients likewise reject any `101 Switching Protocols` response that does not echo the exact single `octoii-relay.v1` subprotocol with compression disabled.

HTTP rejection codes during upgrade:

| HTTP Status | Meaning |
| --- | --- |
| `400 Bad Request` | Missing, empty, duplicate, mixed, draft, or unsupported subprotocol; missing/duplicate/invalid `X-Octoii-Relay-Role`; or malformed WebSocket upgrade. |
| `401 Unauthorized` | Missing, invalid, or non-Ed25519 client certificate. |
| `403 Forbidden` | Valid Ed25519 client certificate whose `PeerId` is not in the Relay's allowlist. |
| `409 Conflict` | Duplicate active `listener` lease for the same `PeerId`. |
| `503 Service Unavailable` | Relay shutting down, pending upgrade cap exceeded, live peer cap exceeded, or per-peer session cap exceeded. |

### 2.2 Frame Formats and Size Limits

All WebSocket messages are binary frames with a maximum total size of **`65,536` bytes** (`MaxFrameBytes`) and a maximum opaque payload of **`65,495` bytes** (`MaxPayloadBytes`). Multi-byte integers are big-endian. Empty payloads (`0` bytes), oversized frames (`> 65,536` bytes), wrong-direction frame types, text frames, and malformed lengths are rejected immediately.

| Frame Type | Direction | Payload Layout |
| --- | --- | --- |
| `0x01` (`REGISTERED`) | Relay → Client | `assigned_route_id(8 BE)` (`0` for `listener`, monotonic `>= 1` for `dialer`). Confirms lease activation; no datagrams are forwarded before `0x01`. |
| `0x02` (`SEND`) | Client → Relay | `dest_peer_id(32) \|\| dst_route_id(8 BE) \|\| opaque_payload(1..65495)` |
| `0x03` (`DELIVER`) | Relay → Client | `src_peer_id(32) \|\| src_route_id(8 BE) \|\| opaque_payload(1..65495)` |
| `0x04` (`PEER_UNAVAILABLE`) | Relay → Client | `dest_peer_id(32) \|\| dst_route_id(8 BE)` (rate-limited notification that target is offline, route expired/unauthorized, or route disallowed) |

### 2.3 Return-Route Authorization and Generation Fencing

In `octoii-relay.v1`, `route_id` is a **locator**, never an authorization capability:

- **Stable discovery (`dst_route_id = 0`)**: Any allowed session may send to a peer's active `listener` lease (`route_id = 0`), subject to `AllowRoute(src, dst)`.
- **Contact-authorized return routes (`dst_route_id >= 1`)**: A non-zero `dialer` route accepts return datagrams **only** from the exact active `listener` lease that the dialer previously contacted, while both sessions remain live and permitted by `AllowRoute`. Unrelated allowed peers, other dialers guessing a `route_id`, closed listener leases, and newly registered replacement listeners cannot send to that dialer until the dialer initiates fresh contact.
- **Bounded return-route slots**: Each dialer holds at most `MaxReturnRoutesPerDialer` active return authorizations (default `32`). Closing a listener lease releases its return-route authorization promptly so a reconnected listener does not inherit stale slots or starve quota.
- **Process-local monotonic IDs & WSS generations**: `route_id` values are monotonic only within a single Relay process lifetime. On Relay restart or WSS reconnect, clients fence routes by WSS connection generation: old queued frames, late `0x04` notifications, and synthetic address mappings from a dead generation are discarded and never mixed into a new generation.

---

## 3. Self-Hosting and Operating `octoii-relay`

`octoii-relay` is a standalone, pure-Go (`CGO_ENABLED=0`) executable with zero external runtime dependencies.

### 3.1 Running the Standalone Binary

Build `octoii-relay` with Go `1.26+` (`CGO_ENABLED=0`), provision a TLS 1.3 server certificate/key pair and an allowlist of 64-character hex Ed25519 `PeerId` public keys (one per line in `-allow-file`, or repeatable `-allow`), and start the server:

```bash
octoii-relay \
  -listen :8443 \
  -path /relay \
  -tls-cert <server-cert-pem> \
  -tls-key <server-key-pem> \
  -allow-file <allowed-peers-file>
```

At least one allowed peer key is required; `-tls-cert` and `-tls-key` are mandatory. The server handles `SIGINT`/`SIGTERM` with a bounded graceful shutdown.

### 3.2 Complete CLI Flags and Defaults

| Flag | Default | Purpose |
| --- | --- | --- |
| `-listen` | `:8443` | TLS TCP listen address. |
| `-path` | `/relay` | HTTP URL path mounting the WebSocket Relay handler. |
| `-tls-cert` | *(required)* | Server TLS certificate PEM file. |
| `-tls-key` | *(required)* | Server TLS private key PEM file. |
| `-allow-file` | *(optional)* | File listing allowed 64-hex Ed25519 `PeerId` keys (one per line). |
| `-allow` | *(repeatable)* | Inline allowed 64-hex Ed25519 `PeerId` key. |
| `-max-pending-upgrades` | `64` | Concurrent pending WebSocket upgrade limit (released immediately after upgrade). |
| `-max-live-peers` | `1024` | Maximum concurrent live sessions across the Relay. |
| `-max-sessions-per-peer` | `16` | Maximum concurrent sessions per `PeerId`. |
| `-max-return-routes-per-dialer` | `32` | Maximum authorized listener return routes per dialer session. |
| `-max-queued-bytes-per-peer` | `256 KiB` | Maximum queued egress bytes per peer. |
| `-max-queued-bytes-total` | `16 MiB` | Aggregate queued egress byte cap across all peers. |
| `-max-queue-age` | `5s` | Maximum age of a queued datagram before expiration drop. |
| `-max-msg-rate` | `2000` | Maximum incoming messages/sec per peer. |
| `-max-egress-bps` | `64 MiB/s` | Aggregate egress throughput cap across the Relay. |
| `-ping-interval` | `15s` | WebSocket ping keepalive interval. |
| `-pong-timeout` | `5s` | WebSocket pong deadline before expiring an unresponsive lease. |

### 3.3 Embedding the Go `relay` Package

Go services can embed the Relay directly via `relay.NewWithConfig(relay.Config{ ... })`, configuring `AllowedPeers`, optional `AllowRoute(src, dst) bool`, rate/queue limits, and mounting the returned HTTP handler on a TLS 1.3 `http.Server` requesting client certificates (`tls.RequireAnyClientCert`, because the handler performs direct Ed25519 leaf verification rather than CA chain verification). Call `Shutdown(ctx)` to drain active sessions cleanly.

### 3.4 Operational Diagnostics

| Symptom | Likely Cause | Action |
| --- | --- | --- |
| HTTP `401` on connect | Client certificate missing, malformed, or not an Ed25519 self-signed leaf. | Verify client identity certificate generation and TLS 1.3 client auth config. |
| HTTP `403` on connect | Peer's 32-byte Ed25519 `PeerId` is not in `-allow` / `-allow-file`. | Add the exact 64-hex `PeerId` to the allowlist. |
| HTTP `409` on connect | Duplicate active `listener` lease for the same `PeerId`. | Use the `dialer` role for ephemeral processes or wait for prior lease expiry (`-ping-interval` + `-pong-timeout`). |
| HTTP `503` on connect | Relay at capacity (`-max-live-peers`, `-max-sessions-per-peer`, `-max-pending-upgrades`) or shutting down. | Inspect active session count or adjust bounded quotas. |
| Frame `0x04` (`PEER_UNAVAILABLE`) | Target peer offline, `route_id` expired/unauthorized, or `AllowRoute` denied forwarding. | Keep direct connections unaffected; retry Relay dial once target re-registers. |

---

## 4. Experimental SDK Path Selection and Probing

> **Stability Notice**: The SDK path-switching, Relay attachment, and ICE APIs described in Sections 4 and 5 are **experimental** and may evolve before stabilization.

### 4.1 Relay Attachment and Reconnect Generation Isolation

Endpoints attach to a Relay using `Endpoint.attachRelay(RelayConfig, RelayBinding)` (single paired route) or `Endpoint.attachRelayPeers(RelayConfig, []RelayPeer)` (multi-peer bidirectional routes) with an optional `ReconnectPolicy` and inspect state via `Endpoint.relayStatus()`.

- **WSS generation isolation**: When a Relay restarts and both endpoints reconnect onto WSS generation `N+1`, any **existing healthy direct UDP connection** continues uninterrupted. However, if that older direct connection later fails, it terminates honestly with `error.ConnectionLost` rather than silently replaying onto WSS generation `N+1`.
- **Bounded ephemeral liveness under queue pressure**: `octoii-relay.v1` ephemeral routes reserve bounded control capacity inside `Limits.max_queued_bytes` so liveness probes and replies make bounded progress even when normal application queues are saturated, without exceeding the endpoint's global memory or queue limits.
- **Role attachment boundaries**: `attachRelayPeers` and `attachRelay` with `.listener` register the peer's unique stable `listener` lease (`route_id = 0`) and support static direct UDP path switching (`selectPath` / `selectPeerPath` / `AutoPathConfig`). `attachRelay` with `.dialer` registers an ephemeral `dialer` lease (`route_id >= 1`) that starts on `.relay` and upgrades to direct UDP via explicit opt-in `IceConfig` rather than static UDP path switching.

### 4.2 Authenticated Direct Path Probes (`AutoPathConfig`)

Endpoints can switch between `.relay` and `.direct` paths manually (`selectPath`, `selectPeerPath`, `updateDirectAddress`, `networkChanged`) or automatically via `AutoPathConfig`:

- **Cryptographic binding**: Direct UDP probes are 1,200-byte padded STUN Binding messages authenticated with a key derived from the active QUIC TLS 1.3 session via TLS exporter label `EXPORTER-octoii-net-direct-check-v1`. Because probes are padded to 1,200 bytes, promotion also validates minimum QUIC MTU reachability.
- **Hysteresis**: Direct path promotion requires **3 consecutive** authenticated probe hits; demotion back to Relay triggers after **2 consecutive** probe misses or a local `networkChanged()` notification.
- **Zero-trust path checks**: Receiving an unauthenticated UDP packet or a candidate update never promotes a direct path or bypasses `PeerId` verification.
- Current path state and switch counts are inspectable via `Connection.pathStatus()`.

---

## 5. Experimental Opt-In ICE (`libjuice`)

Optional ICE negotiation (`Connection.negotiateIce`) is compiled **only** when `-Dlibjuice-prefix=<prefix>` is supplied (pinned `libjuice 1.7.6`).

### 5.1 Safe-by-Default Policy (`IceConfig`)

By default, `IceConfig{}` enforces a strict local-only policy:

- Binds **only** to IPv4 loopback (`127.0.0.1`), never a wildcard socket (`0.0.0.0` or `::`) in the public SDK.
- Permits **only** `typ host` candidates matching `127.0.0.1/32` (`allowed_prefixes` empty defaults to loopback-only).
- Disables STUN (`stun = null`, `allow_srflx = false`). No external probes or interface enumeration occur by default.

### 5.2 Explicit Opt-In Non-Loopback and STUN Policy

Applications that explicitly enable LAN or NAT-traversal ICE must configure:

- A single unicast `bind_address` (wildcards are rejected by the public SDK).
- Explicit `allowed_prefixes` CIDR allowlists (up to 8 `IcePrefix` entries).
- Optional numeric `IceStunConfig` (IPv4/IPv6 address and port, zero DNS lookups, no public STUN defaults) paired with `allow_srflx = true` and matching address family.

### 5.3 Fail-Closed Verification and Known Boundaries

- **Selected-pair verification**: Before installing a direct UDP route, the SDK verifies that the actual selected local and remote candidate addresses, ports, and candidate types conform to `allowed_prefixes`, negotiated candidates, and `allow_srflx`. Any mismatch fails closed and preserves the authenticated Relay path.
- **`prflx` compatibility exception**: Peer-reflexive (`typ prflx`) selected candidates are rejected unless their normalized IP and port **exact-match** an already-negotiated, policy-allowed `srflx` candidate (a project-specific compatibility rule for NAT hairpins/symmetric observations, not a blanket `prflx` allowance).
- **Upstream `libjuice` caveat**: While the SDK filters SDP exchange and fails closed before installing data paths, `libjuice` performs its own internal STUN connectivity checks on the bound socket during negotiation. Callers must therefore bind only to explicitly authorized interfaces and pass only explicitly authorized STUN targets.
- **Protocol opt-out**: Any protocol registered with `ProtocolConfig.allow_direct_ice = false` is excluded from ICE direct routes even if the remote peer has an ICE-enabled route.
- **VPN and multi-homed hosts**: Strict OS-level interface pinning and VPN-route-aware automatic interface selection are not yet shipped ([RFC-0005](0005-verification-and-roadmap.md#4-evolution-roadmap-and-acceptance-gates)).
