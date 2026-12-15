# RFC-0001: Architecture, Trust Model, and Isolation Boundaries

- **RFC**: 0001
- **Status**: Active (Core)
- **Applies To**: `octoii_net` Zig SDK, `octoii-relay`, and future Octoii Net integration modes

---

## 1. Motivation and Product Direction

Interactive cross-device applications—such as remote terminal multiplexers, live development previews, and mobile-to-desktop companions like Ark—impose constraints that generic TCP tunnels and opaque VPN overlays handle poorly:

- **Device-level trust without infrastructure coupling.** Users pair specific devices; authentication must not depend on DNS, public CAs, or trusting a relay operator.
- **Responsive interactive traffic under heavy background load.** Keystrokes, control signals, and cancellations must not stall silently behind bulk file or log transfers.
- **Explicit failure reporting.** Replaying a non-idempotent command after a silent transport reconnect can corrupt application state; the networking layer must surface loss cleanly and leave retry policy to the application.
- **Bounded failure domains.** A misbehaving peer, revoked device, saturated transfer, or unavailable relay must stay contained within strict resource and authorization boundaries.

Octoii Net is structured as a modular networking substrate rather than a single monolithic runtime. Today, applications integrate through the embeddable Zig SDK (`octoii_net`) and the standalone Go Relay (`octoii-relay`). Future integration surfaces—such as a dedicated local forwarder/daemon process or an optional self-hosted Control Plane—reuse the exact trust, framing, and isolation boundaries defined in this specification.

---

## 2. Cryptographic Identity and Transport Security

### 2.1 Device Identity (`PeerId`)

Every Octoii Net endpoint owns an Ed25519 keypair (`Identity`):

- `Identity.generate(io)` derives a fresh keypair from the runtime CSPRNG.
- `Identity.fromSeed(seed)` deterministically reconstructs a keypair from a 32-byte seed (for persistent device identities stored in application-managed secure storage).
- `Identity.peerId()` returns a `PeerId` containing the raw 32-byte Ed25519 public key.
- `Identity` is a plain value containing `seed: [32]u8` and `peer_id: PeerId`; callers managing long-lived secrets in memory should scrub `seed` explicitly when no longer needed.

`PeerId` is the sole authoritative device identifier across direct QUIC, Relay forwarding, protocol admission, and revocation.

### 2.2 TLS 1.3 over QUIC with Direct Leaf Pinning

All peer-to-peer traffic runs over QUIC v1 with TLS 1.3 mutual authentication:

- Each endpoint generates a self-signed X.509 leaf certificate binding its Ed25519 public key (`Config.cert_spec`).
- Both dialer and listener verify the peer's certificate signature directly against the embedded Ed25519 public key and extract the 32-byte `PeerId`.
- Dialers verify that the authenticated remote `PeerId` exactly matches the expected target `PeerId`; mismatches fail the handshake with `error.IdentityMismatch`.
- Certificate chains, system trust stores, and DNS SANs are **not** used to authorize peers. Network locators (IP addresses, UDP ports, Relay hints, or ICE candidates) never substitute for cryptographic peer identity.

### 2.3 Optional Hybrid Post-Quantum Key Exchange

Setting `Config.require_hybrid_kex = true` restricts TLS 1.3 key exchange to the hybrid post-quantum group `X25519MLKEM768` (supported by OpenSSL 3.5+). When enabled, peers that do not negotiate `X25519MLKEM768` are rejected during the handshake.

---

## 3. Four-Layer Failure Isolation Model

Octoii Net separates networking state into four independent boundaries so failures and policy changes remain localized:

```
┌──────────────────────────────────────────────────────────────────────┐
│ 1. Trust Layer         PeerId enrollment, revocation tombstones      │
├──────────────────────────────────────────────────────────────────────┤
│ 2. Protocol Layer      ALPN registration, fail-closed AdmissionFn,   │
│                        per-ALPN generation fencing, allow_direct_ice │
├──────────────────────────────────────────────────────────────────────┤
│ 3. Path / Conn Layer   Independent QUIC connections, blind WSS Relay │
│                        vs. authenticated direct UDP / opt-in ICE     │
├──────────────────────────────────────────────────────────────────────┤
│ 4. Operation Layer     Independent QUIC streams, directional close/  │
│                        reset, local StreamClass queue ceilings       │
└──────────────────────────────────────────────────────────────────────┘
```

### 3.1 Trust Layer

- Trust decisions bind to `PeerId`, never to an IP address, network interface, or Relay route.
- Revoking a peer (`Endpoint.revokePeer`) immediately tears down active connections to that peer, aborts in-flight handshakes and admissions, and installs a revocation tombstone that blocks reconnection until the application explicitly calls `Endpoint.enrollPeer`.
- Discovering or updating network candidates (`updatePeerCandidates`, ICE, STUN, or `PeerAddress` decoding) **never** enrolls a peer or clears revocation.

### 3.2 Protocol Layer (ALPN Isolation)

- Listeners only accept connections for ALPN strings explicitly registered via `Endpoint.registerProtocol`.
- Every registered protocol provides a mandatory, fail-closed `AdmissionFn(ctx, peer_id, alpn) -> .admit | .deny`. There is no implicit "allow all" default.
- Each ALPN carries a monotonic registration generation. Calling `unregisterProtocol` or replacing a protocol configuration atomically fences queued connections, in-flight admission callbacks, and waiting `acceptConnection` calls from prior generations without disrupting already-delivered connections or unrelated ALPNs.
- Protocols that must stay on Relay (for example, sensitive signaling or constrained services) can set `ProtocolConfig.allow_direct_ice = false`, which is re-checked atomically before connection publication and during ICE installation.

### 3.3 Path and Connection Layer

- An application may hold multiple independent `Connection` handles to the same or different peers.
- **Connection-level flow control boundary:** Within a single QUIC connection, the transport shares a connection-level flow-control window across all streams. Applications that mix low-latency interactive operations with high-throughput bulk transfers that may encounter a stalled reader **must** separate bulk transfers onto a dedicated `Connection` (see [RFC-0003](0003-zig-sdk-contract.md#5-streamclass-and-backpressure-isolation)).
- **Relay vs. direct paths:** When Relay fallback is enabled (experimental), the Relay only sees encrypted QUIC datagrams and authenticated `PeerId` headers. Direct UDP promotion requires an authenticated path probe keyed from the active QUIC TLS session (see [RFC-0004](0004-relay-and-path-selection.md)).

### 3.4 Operation Layer (Streams)

- Each logical request, terminal channel, or transfer runs on its own bidirectional (`openStream`) or unidirectional (`openUniStream`) QUIC stream.
- Streams support independent write completion (`finishWrite`), write abort (`resetWrite`), and read stop (`stopRead`) without closing sibling streams on the same connection.
- Stream failures (`StreamReset`, `DeadlineExceeded`, `Canceled`) remain scoped to that stream unless the underlying QUIC connection itself fails (`ConnectionLost`).

---

## 4. Honest Delivery and Failure Semantics

Octoii Net enforces strict honesty at the API boundary:

- **No silent replay.** Bytes accepted by `Stream.write` / `Stream.writeAll` are queued into the local QUIC transport for the current connection only. If the connection drops, the SDK returns `error.ConnectionLost` rather than opening a replacement connection and replaying buffered bytes.
- **Local write acceptance is not remote delivery.** Returning from `writeAll` means the SDK accepted the bytes into the local QUIC send path within the configured budget—not that the remote application has read or acknowledged them. Applications requiring end-to-end delivery confirmation must use explicit application-level acknowledgments or orderly FIN handshakes.
- **Explicit cancellation and deadlines.** Blocking operations accept `IoOptions{ .timeout_ms, .cancel }` in addition to native `std.Io` cancellation and return `error.DeadlineExceeded` or `error.Canceled` deterministically.
- **No implicit external traffic.** Default builds and default configurations never contact public STUN servers, query external DNS resolvers, scan LAN interfaces, or open wildcard ICE sockets.

---

## 5. Integration Modes

| Mode | Status | Intended Use | Security Boundary |
| --- | --- | --- | --- |
| **Embedded Zig SDK (`octoii_net`)** | Available on main | Zig applications can link directly. Other languages need a separate binding. | Owns or borrows `Runtime`; finite `Limits` enforced in-process. |
| **Standalone Blind Relay (`octoii-relay`)** | Available on main | Self-hosted zero-CGO Go binary for NAT/firewall traversal and multi-process routing. | Terminates TLS/WSS for allowlisted peers only; blind to QUIC plaintext. |
| **Dedicated Forwarder / Daemon** | Planned | Out-of-process networking sidecar for multi-language or sandboxed hosts. | Isolates network sockets and OpenSSL state from host application process. |
| **Optional Control Plane** | Planned | Device directory, signed address distribution, and revocation propagation. | Strictly advisory; cannot decrypt traffic or override local device trust. |

---

## 6. Related Specifications

- [RFC-0002](0002-addressing-and-pairing.md) — Portable `PeerAddress` format, enrollment, revocation, and pairing isolation.
- [RFC-0003](0003-zig-sdk-contract.md) — Zig SDK contract, resource budgets, and error semantics.
- [RFC-0004](0004-relay-and-path-selection.md) — Blind WSS Relay protocols, operations, path probing, and opt-in ICE.
- [RFC-0005](0005-verification-and-roadmap.md) — Verification discipline, release hygiene, and roadmap gates.
