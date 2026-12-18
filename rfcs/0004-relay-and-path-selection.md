# RFC-0004: Blind WSS Relay Protocol, Operations, and Path Selection

- **RFC**: 0004
- **Status**: Active (Standalone `octoii-relay` binary & wire profiles) / Experimental (SDK Relay attachment, authenticated direct probing, opt-in `libjuice` ICE)
- **Applies To**: `octoii-relay` server, `octoii-relay.v1` wire protocol, SDK path management & optional ICE

---

## Relay v1 contract

The WebSocket subprotocols `octoii-relay.v1` and `octoii-relay-control.v1` identify data and contact control respectively. Both identifiers stay fixed through breaking changes. Each has one current encoding. A software release may change fields, validation rules, configuration and APIs in place. Change both implementations, public examples and shared vectors together. Remove superseded code without aliases, legacy decoders, compatibility switches or automatic downgrade.

Deploy and roll back matching builds together. An identical v1 token alone cannot distinguish incompatible builds. Validate required capabilities, message shape and target scope before granting access. Reject missing, ambiguous or unsupported requirements. Never reinterpret a failed scoped request as unrestricted access. The same authorization checks apply regardless of how an operator provisions a contact.

For independent codec tests, let `K` be the 32 bytes from `00` through `1f` in ascending order and `R` be the eight bytes `01 02 03 04 05 06 07 08`. Concatenation below is bytewise. These vectors exclude WebSocket framing and masking.

| Message | Bytes | Length |
| --- | --- | ---: |
| Listener registered | `01 00 00 00 00 00 00 00 00` | 9 |
| Dialer registered | `01 R` | 9 |
| Send to temporary route | `02 K R ff` | 42 |
| Deliver from temporary route | `03 K R ff` | 42 |
| Unavailable | `04 K R` | 41 |

Both the Go Relay and Zig SDK codecs are verified against these exact fixed bytes, including zero route IDs, the exact `65,495`-byte maximum payload (`65,536`-byte binary frame), empty and oversized (`65,496`-byte) payloads, malformed and legacy draft lengths, and incorrect directions (`0x02` rejected on client decode; `0x01`/`0x03`/`0x04` rejected on Relay ingest). Subprotocol negotiation is verified independently of payload decoding, because the identical framing layout cannot distinguish a negotiated version on its own.

For `octoii-relay-control.v1`, let `Q` be the eight-byte big-endian request identifier `00 00 00 00 00 00 00 07`, `L` be the eight-byte big-endian listener lease identifier `00 00 00 00 00 00 00 0a`, `V` be the eight-byte big-endian revision `00 00 00 00 00 00 00 03`, and `N` be the 32 bytes from `a0` through `bf` in ascending order:

| Control Message | Bytes | Length |
| --- | --- | ---: |
| `0x10` (`CTRL_HELLO`, flags=`0x00000003`, max_contacts=`64`, nonce=`N`) | `10 00 00 00 03 00 00 00 40 N` | 41 |
| `0x11` (`CTRL_BOUND`, lease=`L`) | `11 L` | 9 |
| `0x12` (`CTRL_SYNC_CONTACTS`, req=`Q`, lease=`L`, rev=`V`, count=`1`, contact=`K`) | `12 Q L V 00 01 K` | 59 |
| `0x13` (`CTRL_SYNC_ACK`, req=`Q`, lease=`L`, applied_rev=`V`, count=`1`) | `13 Q L V 00 01` | 27 |
| `0x14` (`CTRL_ERROR`, req=`Q`, lease=`L`, rev=`V`, code=`0x0004` conflicting revision) | `14 Q L V 00 04` | 27 |

Every mutation (`0x12`) carries a strictly positive monotonic `request_id(8 BE)` echoed verbatim in both `0x13 CTRL_SYNC_ACK` and `0x14 CTRL_ERROR` (including `0x0007` rate-limited responses). Control receivers never match wildcard zero request IDs, and reject responses from stale local WSS generations even if a restarted Relay assigns the same numeric `listener_lease_id`.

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
  -tls-cert "${RELAY_CERT:?set RELAY_CERT}" \
  -tls-key "${RELAY_KEY:?set RELAY_KEY}" \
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
| `-allow-file` | *(optional)* | File listing statically allowed 64-hex Ed25519 `PeerId` keys (one per line). |
| `-allow` | *(repeatable)* | Inline statically allowed 64-hex Ed25519 `PeerId` key. |
| `-managed-host-file` | *(optional)* | File listing operator-authorized Host 64-hex Ed25519 `PeerId` keys permitted to manage contacts via `octoii-relay-control.v1`. |
| `-managed-host` | *(repeatable)* | Inline operator-authorized managed Host 64-hex Ed25519 `PeerId` key. |
| `-max-managed-contacts-per-host` | `128` | Hard per-Host contact ceiling enforced on `0x12 CTRL_SYNC_CONTACTS` (clamped to protocol wire maximum `1024`). |
| `-max-open-invites-per-host` | `4` | Maximum concurrent open single-use invitations permitted per managed Host. |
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

Go services can embed the Relay directly via `relay.NewWithConfig(relay.Config{ ... })`, configuring `AllowedPeers`, `ManagedHosts`, `MaxManagedContactsPerHost`, optional `AllowRoute(src, dst) bool`, rate/queue limits, and mounting the returned HTTP handler on a TLS 1.3 `http.Server` requesting client certificates (`tls.RequireAnyClientCert`, because the handler performs direct Ed25519 leaf verification rather than CA chain verification). Operators can revoke a managed Host at runtime via `RevokeManagedHost(hostKey)`, immediately closing its control channel, listener lease, and scoped contact sessions. Call `Shutdown(ctx)` to drain active sessions cleanly.

### 3.4 Operational Diagnostics

| Symptom | Likely Cause | Action |
| --- | --- | --- |
| HTTP `401` on connect | Client certificate missing, malformed, or not an Ed25519 self-signed leaf. | Verify client identity certificate generation and TLS 1.3 client auth config. |
| HTTP `403` on connect | Peer's 32-byte Ed25519 `PeerId` is not in `-allow` / `-allow-file`. | Add the exact 64-hex `PeerId` to the allowlist. |
| HTTP `409` on connect | Duplicate active `listener` lease for the same `PeerId`. | Use the `dialer` role for ephemeral processes or wait for prior lease expiry (`-ping-interval` + `-pong-timeout`). |
| HTTP `503` on connect | Relay at capacity (`-max-live-peers`, `-max-sessions-per-peer`, `-max-pending-upgrades`) or shutting down. | Inspect active session count or adjust bounded quotas. |
| Frame `0x04` (`PEER_UNAVAILABLE`) | Target peer offline, `route_id` expired/unauthorized, or `AllowRoute` denied forwarding. | Keep direct connections unaffected; retry Relay dial once target re-registers. |

### 3.5 Minimal Provision-Host-Once Linux VPS Deployment

For a minimal self-hosted Linux VPS where the Host application manages device approvals and revocations without editing a server allowlist:

1. **Verify downloaded release artifacts.** Obtain the matching statically linked `CGO_ENABLED=0` Linux ELF64 executable (`octoii-relay-<version>-<sha>-linux-amd64` for `x86_64` or `octoii-relay-<version>-<sha>-linux-arm64` for `arm64`), `SHA256SUMS`, and `manifest.txt`. Verify every file against `SHA256SUMS`, confirm `manifest.txt` matches the expected version, commit, and target binary digest, and confirm the binary is a statically linked ELF64 executable matching the server architecture (zero dynamic interpreter or shared-library dependency). `SHA256SUMS` and `manifest.txt` check artifact integrity and internal consistency only; verify download origin through the release channel.
2. **Provision server TLS 1.3 credentials.** Supply a server certificate chain (`-tls-cert`) and private key (`-tls-key`, mode `0600`) whose Subject Alternative Name matches the DNS hostname or IP address configured by clients. Because the Relay verifies each client's self-signed Ed25519 leaf key directly (`tls.RequireAnyClientCert`), no client CA bundle is required.
3. **Provision the Host once (`-managed-host-file` only).** Place the Host device's 64-character hexadecimal Ed25519 `PeerId` in a read-only file (one key per line) and launch `octoii-relay` as a dedicated unprivileged user without `-allow` or `-allow-file`. Set `RELAY_CERT`, `RELAY_KEY` and `MANAGED_HOSTS` to the respective file locations. Allow inbound TCP on the chosen port.

```bash
octoii-relay \
  -listen :8443 \
  -path /relay \
  -tls-cert "${RELAY_CERT:?set RELAY_CERT}" \
  -tls-key "${RELAY_KEY:?set RELAY_KEY}" \
  -managed-host-file "${MANAGED_HOSTS:?set MANAGED_HOSTS}"
```

4. **Empty-table startup and Host reconciliation.** The Relay starts with zero static contacts and an empty managed contact table (`allowed_peers=0 managed_hosts=1`), allocating zero forwarding routes. Until the Host attaches (`attachRelayHost` / `submitAttachRelayHost`), binds its listener lease, and submits its desired contact snapshot (`syncRelayContacts` / `submitSyncRelayContacts`, including an empty set), scoped dialers targeting that configured Host receive HTTP `503 Service Unavailable`. Unknown targets and unauthorized clients receive HTTP `403 Forbidden`.
5. **Health and readiness checks.** Confirm three independent signals before reporting the deployment ready:
   - **TLS listener reachability**: the configured TCP port completes a TLS 1.3 handshake presenting the expected server certificate and matching hostname or IP SAN.
   - **Fail-closed gate**: a client without a certificate fails the TLS handshake. With a valid client certificate, omitting `Sec-WebSocket-Protocol` returns HTTP 400. Neither opens a forwarding route.
   - **Host readiness**: the Host endpoint reports `phase == .online`, a non-zero `bound_lease_id`, `managed_contacts.isSynchronized() == true`, and a verified end-to-end service response from an approved device.
6. **Coordinated matched upgrade and rollback.** Upgrade or roll back `octoii-relay` and its clients as matching builds:
   - Send `SIGTERM` or `SIGINT` to drain active sessions cleanly (bounded 5-second graceful shutdown, exit status `0`).
   - Replace the `octoii-relay` executable while keeping the existing `-managed-host-file` and TLS certificate/key files intact, and start the new binary.
   - The restarted Relay begins with an empty contact table. Enable the reconnect policy or reattach explicitly. The Host application must resubmit its durable contacts for the new generation, even for an empty set. No server allowlist edits are required.
   - To roll back, repeat the exact same stop, swap, and start sequence with the previous verified matching binary (and matching client build when wire contracts differ).
7. **Verification boundary.** The static ELF64 `linux-amd64` and `linux-arm64` packaging, checksum/manifest verification, native `linux-arm64` TLS 1.3 / mTLS / managed-host empty-table startup / `SIGTERM` restart rehearsal, and negative controls have been verified on macOS loopback and inside an isolated airgapped ARM64 Linux virtual machine; native `linux-amd64` runtime smoke runs on Linux `x86_64` CI runners. Real public VPS deployments, internet firewalls, DNS/TLS renewal automation, and physical cross-network trials are not yet executed by these controlled checks.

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

### 4.3 Local Endpoint Path Policy (`PathPolicy`)

An endpoint configures local transport and egress permissions via `Config.path_policy: PathPolicy` using three composable fields (`allow_direct = true`, `allow_relay = true`, `required_interface = null`):

- **Default preservation**: `PathPolicy{}` preserves ordinary direct UDP plus optional Relay operation (including reaching VPN-routed IP addresses as ordinary numeric IPs).
- **Fail-closed initialization**: Disabling both `allow_direct` and `allow_relay`, supplying `Config.listen_address` while `allow_direct = false`, or passing an invalid interface name fails at `Endpoint.init` / `initWithRuntime` with `error.InvalidPathPolicy`. Requesting `required_interface` where strict OS socket pinning is not supported fails explicitly with `error.UnsupportedPathPolicy`.
- **Strict Relay-only mode (`allow_direct = false`, `allow_relay = true`)**:
  - Opens **zero** UDP sockets in the OS kernel for both listeners (`attachRelay` / `attachRelayPeers`) and dialers (`connect*` / `submitConnect*`).
  - `Endpoint.listenAddress()` returns `null`, `Endpoint.address()` exports strictly an identity-only `PeerAddress` with zero direct endpoints, and `Endpoint.prepareOutbound` returns `error.NoRoute`.
  - Rejects direct-path attachment options (`initial = .direct`, `automatic != null`, `ice != null`), `selectPath(.direct)`, `selectPeerPath(_, .direct)`, `updateDirectAddress`, and `Connection.negotiateIce` with `error.PathPolicyDenied`.
  - Rejects direct-only `PeerAddress` tickets, direct candidate overrides, and wrong-Relay hints across both synchronous and asynchronous dialers with `error.NoRoute` while emitting zero UDP packets; mixed tickets carrying direct endpoints plus a matching attached Relay hint dial exclusively over the attached Relay route.
  - Preserves Relay reconnect and `networkChanged()` recovery without touching UDP or ICE.
- **Direct-only mode (`allow_direct = true`, `allow_relay = false`)**: Rejects `attachRelay` and `attachRelayPeers` with `error.PathPolicyDenied` and rejects Relay-only hints with `error.NoRoute`.
- **Strict OS interface pinning (`required_interface != null`)**:
  - Enforced at the OS socket layer **before** `bind()` / `connect()` on every socket owned by the `Endpoint` (direct IPv4/IPv6 UDP listener sockets, direct IPv4/IPv6 UDP dialer sockets, and Relay TCP initial and reconnect sockets)—never simulated via candidate address filtering alone.
  - **Darwin (`macos`, `ios`, and sibling Apple OS targets)**: Pins sockets via `IP_BOUND_IF` (IPv4) and `IPV6_BOUND_IF` (IPv6) using `if_nametoindex`, and fences host-local loopback destinations (`127.0.0.0/8`, `::1`) on unconnected UDP ports pinned to non-loopback interfaces (`!IFF_LOOPBACK`) so XNU's local loopback shortcut cannot bypass non-loopback pinning.
  - **Linux**: Verifies interface existence and pins sockets via `SO_BINDTODEVICE` for both IPv4 and IPv6, failing explicitly with `error.InterfaceNotFound` (`ENODEV`) or `error.InterfacePinDenied` (`EPERM`/`EACCES`) rather than silently ignoring `setsockopt` failures.
  - **Unsupported targets (including Windows)**: Fails closed at `Endpoint.init` / `initWithRuntime` with `error.UnsupportedPathPolicy`.
  - **Interface disappearance and `networkChanged()`**: Re-validates and re-pins existing direct UDP sockets and checks active Relay TCP sockets against the current kernel interface index. If the required interface disappears or changes index, open direct UDP ports fail closed (`error.InterfaceNotFound` on subsequent dials, zero fallback egress) until the interface returns and re-pins cleanly, and active pinned Relay TCP sessions tear down and retry via `ReconnectPolicy` strictly pinned to `required_interface` without ever falling back to the OS default route.
  - **Opt-in ICE boundary**: Because unmodified `libjuice 1.7.6` owns its own sockets and cannot guarantee OS interface confinement, `attachRelay` / `attachRelayPeers` with `ice != null` and `Connection.negotiateIce` fail closed with `error.PathPolicyDenied` whenever `required_interface != null`.
  - **Composability**: `allow_direct = false` composes cleanly with `required_interface != null` to enforce zero UDP sockets while pinning every Relay TCP connection and reconnect to the required interface.
- **Separation from contact authorization**: Local `PathPolicy` never weakens peer authentication or revocation, and incoming `PeerAddress` tickets or candidate updates never widen local `PathPolicy` or clear `PeerRevoked`.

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
- **VPN and multi-homed hosts**: Explicit interface binding is experimental on Darwin and Linux. Automatic VPN interface selection remains future work ([RFC-0005](0005-verification-and-roadmap.md#4-evolution-roadmap-and-acceptance-gates)).

## Host-managed contact permissions

**Status (0.5.0 slices F1 and F2 implemented on `octoii-relay.v1` and `octoii-relay-control.v1`).** A self-hosted operator provisions one Host identity on one Relay (`-managed-host` / `-managed-host-file`). The Host application then manages both known-contact reachability (F1) and short-lived, single-use first-contact and targeted revocation-repair invitations (F2) on the same stable listener without administrator edits, a Relay restart, an application-specific relay, or a hosted account.

### Separate three kinds of access

| Case | Registration and forwarding | Host responsibility |
| --- | --- | --- |
| Operator-provisioned contacts | The operator lists known identities (`-allow` / `-allow-file`). The optional route filter only narrows access. | Attach a nonempty fixed peer set. Updating address hints cannot add a Relay slot. |
| Managed contacts, first 0.5.0 slice (**Implemented**) | An operator grants a Host (`-managed-host` / `-managed-host-file`) the right to manage contact with itself. Starts with one stable listener and zero contacts (`applied_revision = 0`). | Restore approved peers from durable application state and reconcile changes on the live endpoint without rebuilding it. |
| Single-use invitations and targeted repair, second 0.5.0 slice (**Implemented**) | A bounded, single-use invitation (`0x20..0x25` + `X-Octoii-Relay-Invite-Claim`) authorizes one temporary dialer to reach one Host **only** after the Host confirms installing its isolated pairing-only route (`0x25 CTRL_INVITE_CLAIM_ACK(accept)`). The Relay never inspects inner QUIC/ALPN payloads. | Verify the authenticated peer identity and an independent application pairing proof (never sent to Relay), obtain explicit local approval and persist it before calling `enrollPeer`, `syncRelayContacts`, and closing the invite. |

Operator policy sets Host quotas for contacts (`-max-managed-contacts-per-host`), open invites (`-max-open-invites-per-host`, default `4`, hard cap `16`), sessions, queued bytes, and rates. Operator withdrawal (`RevokeManagedHost`) overrides all Host contact grants and immediately terminates all open and active invite sessions. Derive the managed namespace from the authenticated Host and its current listener lease. A grant or invite cannot authorize a listener registration, another Host, or transit between clients. Check the destination on every forward, including calls from statically registered peers (`-allow` peers cannot bypass a managed Host's contact table). Preserve exact return leases and aggregate per-identity limits. Never union a temporary invite grant with a broader route or ordinary contact grant: closing an invite always terminates its temporary dialer session even if the peer was concurrently added to the contact table.

### Registration and control exchange

Negotiate `octoii-relay-control.v1` explicitly on the same Relay service as `octoii-relay.v1`. A managed deployment advertises managed-contacts (`1 << 0`), scoped-dialer (`1 << 1`), and single-use invites (`1 << 2`) capability bits in `0x10 CTRL_HELLO` (`0x7`) and echoes `X-Octoii-Relay-Scope: <target_hex>` on `101 Switching Protocols` for every `X-Octoii-Relay-Target: <target_hex>` (and `X-Octoii-Relay-Invite-Claim`) dialer upgrade. Clients fail closed with `error.UnsupportedCapability` against a static-only deployment (`501 Not Implemented`) or missing/mismatched scope header, and never retry with a less restrictive registration. The control exchange owns no second stable listener.

1. The operator authorizes a Host public key (`ManagedHosts`). The Host authenticates `octoii-relay-control.v1` with mutual TLS and receives `0x10 CTRL_HELLO` containing capability flags, `max_contacts`, and a 32-byte single-use binding nonce. The Host presents `X-Octoii-Relay-Control-Bind: <64-hex nonce>` on its `octoii-relay.v1` `listener` upgrade under the same authenticated key. The Relay binds the control channel to the resulting unique `listener_lease_id`, sends `0x11 CTRL_BOUND`, and starts with zero contact grants (`applied_revision = 0`) and zero open invites.
2. The Host submits bounded, canonically sorted ascending contact snapshots via `0x12 CTRL_SYNC_CONTACTS(request_id, listener_lease_id, revision, count, peer_ids...)` and receives `0x13 CTRL_SYNC_ACK` or structured `0x14 CTRL_ERROR` (`not_bound`, `lease_mismatch`, `stale_revision`, `conflicting_revision`, `quota_exceeded`, `invalid_contact`, `rate_limited`, `invite_conflict`, `invite_not_found`, `invite_expired`) carrying the exact echoed `request_id`.
3. A known client reconnects with its persistent Ed25519 identity and target Host via `X-Octoii-Relay-Target: <host_hex>` (`attachRelayDialer` / `submitAttachRelayDialer`), requiring exact `X-Octoii-Relay-Scope: <host_hex>` confirmation on HTTP `101`. Multiple simultaneous dialers sharing the same client identity coexist cleanly on independent ephemeral `route_id`s.
4. For first-contact pairing or targeted revocation repair on the same stable listener, the Host generates a local 32-byte random `claim_secret` and sends `0x20 CTRL_OPEN_INVITE` carrying only the domain-separated digest `SHA-256("octoii-relay-invite-claim-v1\x00" || claim_secret)`, a bounded TTL (`[100 ms, 300,000 ms]`), and an optional `target_peer` flag (`0x01`) for targeted revocation repair. The Relay stores **only** the digest (never the plaintext secret and never logs claim headers) and acknowledges with `0x21 CTRL_INVITE_ACK`.
5. An unknown (or targeted revoked) client presents `X-Octoii-Relay-Target: <host_hex>` and `X-Octoii-Relay-Invite-Claim: <64-hex secret>` on a `role=dialer` upgrade (`attachRelayDialerInvite` / `submitAttachRelayDialerInvite`, strictly forbidding `ReconnectPolicy`). The Relay hashes the header value in constant time to locate an open, non-expired (`now < expires_at`) invite on that exact live Host listener lease. For targeted repair invites, an authenticated peer that does not match `target_peer` is rejected with `403 Forbidden` **without** consuming the invite. Any optional `AllowRoute` hook executes outside global Relay locks, followed by re-verification of exact lease, invite instance, open state, expiry (`now >= expires_at` is expired), and operator authorization before atomically consuming the single-use invite.
6. **Two-step Host-confirmed route-installation barrier and disjoint `route_id` namespace (zero unconfirmed forwarding)**: The 64-bit `route_id` namespace is partitioned strictly by bit 63 (`1 << 63`): stable listeners use `0`, ordinary and static dialers use non-zero unflagged IDs (`bit 63 == 0`), and single-use invite dialers use flagged IDs (`bit 63 == 1` with non-zero low 63 bits). Both `0x24 CTRL_INVITE_CLAIMED` and `0x25 CTRL_INVITE_CLAIM_ACK` require invite-flagged `dialer_route_id`s, `0x01 REGISTERED` validates the role/mode flag on the client, Relay forwarding enforces exact flag-to-session parity, and the Host SDK never auto-creates an ordinary contact route for an invite-flagged `route_id` even if the peer is simultaneously in the applied contact table. After upgrading the claiming dialer to WebSocket `101` (echoing `X-Octoii-Relay-Scope`), the Relay sends `0x24 CTRL_INVITE_CLAIMED(lease_id, invite_id, dialer_route_id, dialer_peer)` to the Host and **holds back** both `0x01 REGISTERED` and all bidirectional forwarding (`0x04 PEER_UNAVAILABLE`) until the Host installs an isolated pairing-only ephemeral QUIC route restricted exclusively to the invite's registered pairing ALPN (zero direct UDP, zero ICE, zero ordinary service ALPNs, exempt from ordinary idle eviction and governed strictly by the invite's conservative TTL) and replies with `0x25 CTRL_INVITE_CLAIM_ACK(accept)`. **`0x25(accept)` confirms solely that the Host installed its isolated pairing route; it is never application or user approval.** If the Host replies `0x25(reject)`, or confirmation times out, or expiry (`now >= expires_at`) is reached, the Relay closes the dialer before `0x01` and notifies the Host via `0x23 CTRL_INVITE_CLOSED`.
7. **Application approval, durable storage boundary, and route teardown**: Application-layer pairing approval **must** use an independent application pairing proof exchanged inside the authenticated QUIC pairing stream and **never** sent to the Relay (and never embedded in `PeerAddress`). Persistent approval and revocation storage belongs strictly to the Host application (never inside the `octoii_net` SDK); if persisting approval fails or a bounded application store is full, the application must fail closed without calling `enrollPeer`, `syncRelayContacts`, or granting service access. Ordinary service ALPNs remain strictly blocked on the invite route before and after durable approval and even after `syncRelayContacts` adds the peer. Once the application durably persists approval for the authenticated `Connection.peerId()`, it calls `enrollPeer`, reconciles `syncRelayContacts`, and closes the invite (`closeRelayInvite` / `submitCloseRelayInvite` -> `0x22 CTRL_CLOSE_INVITE` / `0x23 CTRL_INVITE_CLOSED`). Closing or expiring an invite immediately tears down its isolated route, purges any unclaimed queued connections for that invite, and fences slow `AdmissionFn` callbacks so zero post-close or post-expiry deliveries can occur. The newly paired client then opens a fresh ordinary scoped dialer (`attachRelayDialer` / `submitAttachRelayDialer`, zero invite secret) and a fresh ordinary service connection.

### Endpoint operations and recovery

All F1 and F2 operations execute on the single per-Endpoint Reactor using existing cancellable `OpId` handles, bounded completions, and `HostWaker` notifications, with matching synchronous helpers for simple callers. No host-loop call waits for a remote acknowledgement.

| Operation | Status & Contract |
| --- | --- |
| `attachRelayHost(config)` / `submitAttachRelayHost(config)` | **Implemented (F1).** Attach once as a managed Host with zero peer tuples and zero initial contacts. Reports missing capability (`error.UnsupportedCapability`), unauthorized Host (`error.Unauthorized`), or duplicate listener (`error.RelayAlreadyAttached` / conflict) explicitly. Composes cleanly with `PathPolicy{ .allow_direct = false, .required_interface = ... }`. |
| `syncRelayContacts(revision, contacts, opts)` / `submitSyncRelayContacts(revision, contacts, opts)` | **Implemented (F1).** Reconcile a bounded desired contact snapshot (including the empty set `&.{}`) on the live endpoint. Preserves unchanged contacts, active ordinary streams, and active F2 invite routes; removing a contact prunes only that contact's ordinary ephemeral routes and revokes its Relay reachability. Returns `RelayContactsSyncResult` or structured errors (`InvalidRevision`, `StaleRevision`, `ConflictingRevision`, `QuotaExceeded`, `InvalidContact`, `SyncInProgress`, `RelayNotAttached`, `Canceled`, `DeadlineExceeded`). |
| `attachRelayDialer(config, target)` / `submitAttachRelayDialer(config, target)` | **Implemented (F1).** Bind one scoped dialer to a verified target Host (`X-Octoii-Relay-Target` + mandatory `X-Octoii-Relay-Scope` echo). Rejects static-only relays with `error.UnsupportedCapability`, unknown/revoked targets or confirmed contact tables omitting the peer with non-retryable `error.Unauthorized` (HTTP `403`), and configured managed Hosts temporarily offline, unbound, or unsynchronized (`applied_revision = 0`) with `error.RelayUnavailable` (HTTP `503`, allocating zero routes or forwarding). Initial attaches surface `error.RelayUnavailable` directly for explicit caller retry; already-mounted dialers retry under bounded `ReconnectPolicy`. Continues through ordinary `connect*` / `submitConnect*`. |
| `relayStatus()` (`RelayStatus.managed_contacts: ?ManagedContactStatus`) | **Implemented (F1).** Reports `listener_generation`, `bound_lease_id`, `max_contacts`, `desired_revision`, `desired_count`, `applied_revision`, `applied_count`, `sync_pending`, `remote_outcome_unknown`, `last_failure` (`RelayContactFailure`), and `isSynchronized()`. `phase == .online` alone never implies that grants are synchronized. |
| `openRelayInvite(opts)` / `submitOpenRelayInvite(opts)` | **Implemented (F2).** Open a bounded single-use invitation (`RelayInviteOptions`: registered `alpn`, `ttl_ms`, optional revoked `target_peer`) on the Host's stable listener; returns `RelayInviteOpened` (`listener_generation`, `bound_lease_id`, `invite_id`, `effective_ttl_ms`, local `claim_secret`). Rejects unregistered ALPNs (`ProtocolNotRegistered`), out-of-range TTL (`InvalidInviteTtl`), non-revoked `target_peer` (`PeerNotRevoked`), and exceeded quotas (`QuotaExceeded`). Unsent canceled opens are discarded without transmission; post-transmission cancels emit automatic `0x22` cleanup on late `0x21`. |
| `closeRelayInvite(invite_id, opts)` / `submitCloseRelayInvite(invite_id, opts)` | **Implemented (F2).** Immediately tear down any isolated pairing route, pending handshake, and admitted pairing connection belonging to `invite_id` and transmit `0x22 CTRL_CLOSE_INVITE` to the Relay, leaving all ordinary sibling connections uninterrupted. |
| `attachRelayDialerInvite(config, target, claim_secret)` / `submitAttachRelayDialerInvite(config, target, claim_secret)` | **Implemented (F2).** Bind one single-use invite dialer to `target` using `claim_secret` (`X-Octoii-Relay-Target` + `X-Octoii-Relay-Invite-Claim` + mandatory `X-Octoii-Relay-Scope` confirmation). Strictly rejects `config.reconnect != null` and all-zero secrets (`InvalidConfig`), wipes `claim_secret` from memory once the upgrade completes, and never replays or reuses an invite across restarts. |

Use a bounded snapshot first. A stale revision cannot overwrite a newer one. Repeating an identical revision and content is idempotent. Reject conflicting content at the same revision. Acknowledgements include the listener generation and revision. A new generation starts unsynchronized, even when the desired revision is unchanged. Rebuild from the Host's durable set and invalidate all old invitations immediately on control loss or listener rebind. Exact expiry follows `now >= expires_at` uniformly on both the Relay and the SDK (covering entry, confirmation, bidirectional forwarding, and cleanup). On the Host SDK, `0x21 CTRL_INVITE_ACK` computes local expiry conservatively from actual `0x20` transmission time (`open_tx_ns + min(requested_ttl_ms, effective_ttl_ms)`) so delayed acknowledgements never extend an invite past the Relay's true expiry; if `now_ns >= conservative_expires_ns` when `0x21` arrives, the SDK rejects the open with `error.InviteExpired`, clears the slot, and emits a best-effort `0x22` cleanup frame instead of reporting the invite available. Transmitted `0x20` opens that time out (lost `0x21`) likewise clear the slot with `error.DeadlineExceeded` and emit best-effort `0x22` cleanup. Stale Relay timer callbacks check exact invite instance identity so a delayed timer can never disturb a newly opened invite. Cancellation after dispatch can leave the remote outcome unknown. Reconcile before reporting success. Local denial takes effect independently of remote availability.

For device revocation, deny application delivery immediately, submit the local fence with `submitRevokePeer`, persist denial, and remove the contact from the desired set. Keep the application gate closed while retrying or reporting a failed step. Fence late completions, old sessions, and old invitations even after re-enrollment. On a scoped dialer endpoint, every initial attach and every reconnect attempt snapshots the target's revocation generation and is atomically checked against target revocation and cancellation at final adoption before activating the route: revoking the target suppresses all new Relay registration attempts and backoff timers while revoked, discards any stale in-flight attempt started prior to revocation even across immediate `enrollPeer`, never resurrects prior pending or active streams, and resumes fresh reconnect attempts on the same endpoint only after explicit `enrollPeer(target)`.

During a managed Host's recovery window (configured Host temporarily lacking a ready bound listener or still at `applied_revision = 0`), the Relay rejects ordinary scoped dialer upgrades with HTTP `503 Service Unavailable` (`error.RelayUnavailable`) without allocating a route or forwarding any payload, allowing already-mounted dialers to recover cleanly under bounded `ReconnectPolicy` once the Host reconciles while initial attaches fail immediately for explicit caller retry. Unknown targets, operator-revoked Hosts (`RevokeManagedHost`), confirmed empty contact tables, confirmed contact tables omitting the caller, and invalid/consumed/expired/wrong-target invite claims all return HTTP `403 Forbidden` (`error.Unauthorized`), which remains terminal and non-retryable. **Disclosure tradeoff**: an mTLS-authenticated peer that already possesses a configured managed Host's 256-bit `PeerId` can observe `503` during that Host's unsynchronized recovery window rather than `403`; this narrow recovery signal is accepted so Relay restarts do not permanently brick authorized dialers that reconnect before their Host finishes synchronizing, while never granting routes or distinguishing unknown, revoked, empty, or omitted denials. Optional operator route filters (`AllowRoute`) execute outside global Relay locks and re-verify the original target listener lease, contact grant or exact invite instance, and operator authorization before committing a dialer session.

A targeted repair window permits only the specified `PeerId` at its exact current revocation generation through an isolated pairing admission context on the same stable listener without early `enrollPeer`. All ordinary service ALPNs remain strictly closed through durable reapproval, and any subsequent `revokePeer` bumps the revocation generation, immediately tearing down the active repair route and closing the invite on the Relay. Service-specific denial belongs to the application when other services still trust the device. An independently validated direct connection requires local application or endpoint revocation to end it.

### Acceptance gates

- Block direct UDP, STUN, ICE and external coordination. Start with just the operator-approved Host. Pair an unknown device, verify no execution before approval and require a fresh service connection afterwards. Check expired, rejected, consumed, closed, wrong-Host and cross-Host claims, including static-registration bypass attempts.
- Keep a second device's terminal interactive during contact addition, invite closure, revocation and repair. Exercise simultaneous same-identity clients. Never rebuild the endpoint to edit one contact. Test operator withdrawal and quota exhaustion.
- Restart both endpoints and the Relay. Require fresh connections, empty initial Relay state and recovery without another invitation. Exercise lost acknowledgements, stale synchronization, failed updates, reconnect during revocation and cancellation under capacity pressure. Verify a revoked key can only repair through a fresh targeted invitation. Account for every operation and resource after shutdown.
- **Verification scope**: F1 and F2 verification covers: (1) deterministic simulation and fixture tests—standalone Go Relay race tests, Zig SDK unit/white-box tests, S3 virtual-clock deterministic replay (`contact-sync` and `invite`, bit-identical SHA-256 across macOS arm64 and ARM64 Linux VM), and an isolated temporary file-backed application approval fixture (atomic write, fsync, rename, fail-closed store errors); (2) live macOS arm64 loopback multi-endpoint E2E against standalone `octoii-relay` (`exp-relay-managed` 11/11, `exp-relay-invite` 10/10 including pure single-loop async targeted repair and full Host/Client endpoint destroy/rebuild across Relay restarts, `kqueue` host loop, and out-of-tree consumers); and (3) an airgapped ARM64 Ubuntu 24.04 (Linux 6.8) virtual machine run from a pure committed snapshot (zero overlay, standalone Go Relay `-race`, `exp-relay-managed` 11/11, `exp-relay-invite` 10/10, `epoll` host loop, ReleaseSafe unit tests, and out-of-tree consumers with zero residual processes and zero kernel faults). Physical dual-host LAN/WAN/VPN networks, native bare-metal Linux x86_64 execution, Windows runtime execution, one-hour endurance runs, and real Ark application integration remain explicitly outside the verified scope until executed in those environments.

## Application integration and Relay deployment

**Assessment dated 2026-12-18 against 0.5.0.** The proposed interfaces, operating procedures and estimates below do not describe a shipping Worker backend. No Cloudflare deployment has been tested. The application connects to the operator's Relay and does not run or administer it.

### Admission and path provenance

- **Implemented in 0.6.0 Batch 1 (mixed Direct + Relay, immutable origin, Direct repair, and non-blocking observation).** One Host endpoint can now serve Direct UDP, managed Relay (`attachRelayHost`), and single-use Relay invitations simultaneously when local `PathPolicy.allow_direct = true`, while Relay-only mode (`allow_direct = false`) continues to open zero UDP sockets and rejects local Direct pairing windows with `error.PathPolicyDenied`.
- **Same-port Direct pairing and targeted revocation repair.** `openDirectPairingWindow` / `closeDirectPairingWindow` and non-blocking `submitOpenDirectPairingWindow` / `submitCloseDirectPairingWindow` reuse the bounded invitation and revocation-generation model directly on the Host's existing fixed UDP listener. Targeted repair (`target_peer != null`) requires the target to be currently revoked, binds to the exact `(PeerId, ALPN, protocol_generation, current_revocation_seq)` without calling `enrollPeer` early, keeps all ordinary service ALPNs closed until durable application approval followed by a fresh service connection, and leaves unrelated approved sibling connections uninterrupted. Closing the window, Reactor-driven expiry, a second `revokePeer`, protocol replacement or unregistration, or endpoint restart immediately invalidates pending, queued, and live pairing work; old windows never revive after restart.
- **Immutable origin and pre-callback entry enforcement.** Both `AdmissionFn` (via `AdmissionInfo.origin`) and accepted `Connection.origin()` expose the immutable initial `ConnectionOrigin` (`.direct`, `.direct_window`, `.relay`, or `.relay_invite`) carrying window/invite IDs and listener generations with zero secrets. `ProtocolConfig.allowed_origin` enforces entry restrictions (`.direct_only`, `.direct_window_only`, `.relay_only`, `.relay_invite_only`) before `AdmissionFn` is called and re-checks atomically at publication and queued delivery. Subsequent live path switches (`selectPath`, `AutoPathConfig`, ICE) update mutable `pathStatus()` / `tryPathStatus()` without ever mutating `origin()`, and paths never widen local `PathPolicy`.
- **Single-loop non-blocking observation.** `Endpoint.tryRelayStatus()`, `Connection.tryPathStatus()`, `Endpoint.statusVersion()`, and `DrainResult.status_changed` expose bounded lock-free snapshots of Relay registration, managed contact synchronization, and per-connection path state without acquiring SDK locks or polling. Coalesced status wakeups reuse `HostWaker` strictly outside internal locks, and `rearmHostWaker()` rechecks pending status changes before sleeping in `kqueue` or `epoll`. Readiness still requires the current listener generation, matching desired and applied revisions, no uncertain outcome, and a verified service response.
- **Honest failover vs. fresh re-dial.** A configured and validated dual-path connection (`Relay <-> Direct`) keeps its live streams open across path changes while `origin()` remains unchanged. Independently dialed ordinary Direct connections report explicit `ConnectionLost` on peer or transport failure with zero automatic replay of unacknowledged writes; applications open a fresh authenticated connection and reconcile state explicitly. The application remains solely responsible for durable storage, device approval, pairing proofs, interface or overlay selection, and name resolution.

### Application rollout

Mixed Direct UDP and managed Relay can run on one Host endpoint when local policy permits both, or in separate Relay-only / Direct-only profiles. For an event-loop Host, inspect `DrainResult.status_changed` alongside `tryRelayStatus()`, `tryPathStatus()`, and `statusVersion()` on the host loop turn (never re-entering SDK operations from inside `HostWaker`), consume sync completions by `OpId`, and reconcile on every new Relay listener generation even when the contact list did not change. Register each pairing ALPN with an explicit `allowed_origin` (`.direct_window_only` for local Direct windows or `.relay_invite_only` for single-use Relay invites), verify the application pairing proof and persist approval durably before enrolling and closing the window, and require a fresh connection on the ordinary service ALPN.

### Cloudflare Workers and Durable Objects feasibility

**First gate.** The [Self-Serve Agreement](https://www.cloudflare.com/terms/) section 2.2.1(j) restricts VPN and similar proxy services without express written permission. Review the [Developer Platform terms](https://www.cloudflare.com/service-specific-terms-developer-platform/) and confirm applicability to a private, fixed-Host application relay with Cloudflare before a hosted trial. Obtain written permission if applicable. A paid subscription alone cannot establish eligibility. Keep local experiments independent of this decision.

**One service, no origin server.** A Worker accepts only configured Host IDs and checks the upgrade request. The selected object authenticates each incoming WSS connection. Use the authenticated Host key, or the explicitly targeted Host for a dialer, to select a single SQLite-backed Durable Object. Reject arbitrary targets before creating objects. The object returns HTTP 101 with the selected subprotocol, uses a WebSocketPair and accepts the server socket with the hibernation API. It owns the listener, control session, temporary routes, invitations, bounds and forwarding. No packets transit a Go backend. Start with one preconfigured Host and scoped dialers. Cross-Host forwarding is outside the prototype.

**Authentication is the main protocol change.** The standalone Relay extracts the device key from a verified self-signed Ed25519 client leaf. Cloudflare terminates TLS at the edge. Workers receive [certificate metadata](https://developers.cloudflare.com/ssl/client-certificates/client-certificate-variables/) when edge mTLS is configured. [Managed CA mTLS](https://developers.cloudflare.com/api-shield/) requires its own certificate provisioning and [custom CA upload](https://developers.cloudflare.com/ssl/client-certificates/byo-ca/) requires Enterprise. Neither establishes support for arbitrary existing self-signed client leaves. A device ID header or an invitation alone proves no identity.

Test an explicitly configured WSS authentication exchange before registration. Verify the server certificate and hostname first. Bind a single-use random challenge to the live socket, verified server authority, deployment, selected protocol, role, target, device key, expiry and any scope or invitation commitment. Sign a canonical domain-separated transcript using the device key and verify it with [Ed25519 Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/). Do not expose a generic signing API. Require proof on every control, listener and dialer connection. Bound unauthenticated sockets, time and work. Authenticate before issuing a lease, consuming a claim or forwarding. Keep invite secrets out of URLs, attachments and logs. Preserve inner QUIC mutual authentication, Host route installation and application approval. Require an independent authentication review and negative tests for replay, cross-socket substitution and downgrade before qualification.

This requires a matched Net client. Use the same v1 identifiers, contact semantics and opaque binary data frames. An HTTP 101 only opens transport. Define authenticated registration failures for post-upgrade denial and temporary unavailability. Never silently fall back to a weaker mode. Keep WSS and Relay authority stable while the application resolves fresh numeric endpoints.

**State and load.** Use [hibernating WebSockets](https://developers.cloudflare.com/durable-objects/best-practices/websockets/) with bounded socket attachments and durable generation metadata. Restore only a provably live bound control/listener pair. Reject stale routes and reconcile from an empty set if authority cannot be reconstructed. Persist consumed claims before acknowledging them. Check deadlines on each decision even when an alarm is late. A [shutdown](https://developers.cloudflare.com/durable-objects/concepts/durable-object-lifecycle/) closes sockets, unlike hibernation. Reconnect and synchronize without replay. Protocol ping/pong can run without waking the object. Net's encrypted five-second probes are application messages and can prevent the usual ten-second idle interval. Do not answer them on behalf of a peer.

Do not assume that WebSocket send completion proves drain. Test bounded per-route and per-Host credits replenished by the receiving SDK after consumption, with reserved control capacity and finite stall deadlines. Preserve end-to-end encrypted traffic. Drop excess datagrams within policy or close only the slow lease. Measure queue peaks, transfer rate, idle duration, terminal p99 and recovery with a sibling terminal. Disqualify the backend if memory cannot be bounded or an isolated slow reader stalls other clients.

### Wrangler trial and cost model

1. Pin Wrangler and a tested compatibility date. Use one Worker with a `HOSTS` binding in `durable_objects.bindings` targeting the exported `HostRelay` class. Declare `exports.HostRelay` with `type = "durable-object"` and `storage = "sqlite"` per the [current setup guide](https://developers.cloudflare.com/durable-objects/get-started/). Configure one public Host key and per-Host limits. Never upload device private keys.
2. Run `npx wrangler types`, `npx wrangler dev --local` and `npx wrangler deploy --dry-run` with no remote bindings. Use a local trusted test certificate. Validate both WebSocket subprotocols, binary framing, registration and invitation vectors against the standalone implementation. Do not require the Go service for the Worker run.
3. After eligibility clears and the operator authorizes a trial, deploy an isolated staging environment with `npx wrangler deploy --env staging` using [Wrangler](https://developers.cloudflare.com/workers/wrangler/commands/workers/). Declare environment-specific bindings. Test [workers.dev](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/) only for evaluation. For production use a [custom domain](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/) on an active Cloudflare zone with managed server TLS. Disable unintended alternate routes and previews. Verify actual edge TLS, upgrades, hibernation and deployment restarts. Keep the standalone deployment independently usable.
4. With direct UDP blocked, start empty, pair an unknown device, require a fresh service connection and verify a second active device. Close, revoke, re-pair, restart both endpoints and redeploy the Relay. Test concurrent claims, stale ACKs, capacity exhaustion, disconnected control and loss of authorization. Require zero unapproved deliveries and uninterrupted sibling progress during contact changes. Redeployment may require new connections.

[Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/) and [Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/) are separate. Workers Paid starts at USD 5 per account per month with no additional Workers transfer fee. SQLite-backed objects are available on Free, with 100,000 DO requests and 13,000 GB-s daily. Paid includes one million DO requests and 400,000 GB-s monthly. Additional usage costs USD 0.15 per million requests and USD 12.50 per million GB-s, subject to billing increments. Twenty inbound WebSocket messages count as one DO request for billing. Outbound messages are free. At 1 Mbit/s one way with 1,200-byte messages, 30 continuous days yield about 270 million messages or 13.5 million request equivalents before acknowledgements, other traffic, upgrades, storage and Worker CPU. A continuously active object uses roughly 324,000 GB-s over 30 days assuming 0.125 GB of billable memory. This is a planning estimate. Measure actual billing and consult [per-object limits](https://developers.cloudflare.com/durable-objects/platform/limits/) before offering bulk transfers.

### Standalone operations and effort

Keep the Go Relay independently deployable. First publish reproducible Linux amd64 and arm64 binaries with checksums, native TLS smoke tests and clean shutdown. Then reload validated certificate/key pairs and Host grants atomically. Retain the last valid configuration on parse failure and explicitly tear down withdrawn leases. Start with external ACME renewal plus a reload hook. Evaluate embedded issuance only after failure and renewal tests. For public IPs, evaluate [short-lived IP certificates](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability) with automated renewal. For private deployments, use an operator-provisioned trust root and matching IP SAN today. A future SPKI pin set needs trusted out-of-band provisioning, overlap of current and next keys, explicit retirement and recovery. Never install trust from an invitation.

Planning ranges in engineering days include implementation, review and automated regression. Assume one experienced engineer, the existing test harness and no provider approval delay. Allow 7–12 days for Direct repair, ingress and event-loop observation, 2–4 for Linux artifacts, 4–7 for a local Worker authentication and forwarding prototype, and a further 10–18 for contact and invitation parity, hibernation and backpressure. Allow 5–9 for reload, renewal integration and pin rotation. Reserve 3–6 additional days with authorized devices for remote validation. These estimates exclude a production SLA, embedded ACME, changes to consuming applications and external review turnaround.
