# RFC-0002: Portable Peer Addressing, Enrollment, and Pairing

- **RFC**: 0002
- **Status**: Active (Core `PeerAddress` and lifecycle available on main, dual-ALPN pairing & re-pairing validated as reference pattern)
- **Applies To**: `PeerAddress`, `DirectEndpoint`, `RelayHint`, `Endpoint` peer lifecycle APIs, and application pairing flows

---

## 1. Locators Are Not Authorization

Octoii Net strictly separates **where to reach a peer** from **whether the peer is trusted**:

- A `PeerAddress` ticket (`octoii1_...`) is a portable contact descriptor containing a `PeerId` plus optional numeric UDP endpoints and an optional numeric Relay service hint.
- Decoding or dialing a `PeerAddress` **never** enrolls the peer, modifies local trust lists, clears revocation, opens a new Relay connection, or performs DNS resolution.
- Conversely, receiving a valid `PeerAddress` or Relay frame from a remote device never grants access to an application protocol; inbound access is gated solely by the authenticated TLS `PeerId` and the registered `AdmissionFn`.

---

## 2. `PeerAddress` Wire Specification (`octoii1_` v1)

### 2.1 Text Representation

A serialized `PeerAddress` is an ASCII string formed by:

```
"octoii1_" || Base64URL_NoPad(binary_payload)
```

Constants defined on `PeerAddress`:

| Constant | Value | Meaning |
| --- | --- | --- |
| `format_version` | `1` | Binary format version byte |
| `ticket_prefix` | `"octoii1_"` | Mandatory ASCII prefix |
| `max_direct_candidates` | `8` | Maximum `DirectEndpoint` entries |
| `max_payload_len` | `278` bytes | `35` header bytes + `9 × 27` max record bytes |
| `max_encoded_len` | `379` bytes | `8` prefix bytes + `371` Base64URL bytes |

`PeerAddress.decode` rejects inputs exceeding `max_encoded_len`, invalid prefixes (`error.InvalidPrefix`), unsupported versions (`error.UnsupportedVersion`), malformed padding or trailing bytes (`error.MalformedTicket`), invalid numeric addresses (`error.InvalidAddress`), duplicate direct endpoints (`error.DuplicateCandidate`), or more than 8 direct candidates (`error.TooManyCandidates`).

### 2.2 Binary Payload Layout

All multi-byte integers are big-endian:

```
Offset  Size   Field
0       1      version            (0x01)
1       1      flags              (bit 0 = 0x01: relay_hint present; bits 1..7 MUST be 0)
2       32     peer_id            (raw 32-byte Ed25519 public key)
34      1      direct_count       (0..8)
35      var    direct_records[]   (direct_count EndpointRecord items, in caller order)
...     opt    relay_hint_record  (1 EndpointRecord if flags & 0x01 != 0)
```

Each `EndpointRecord` occupies 7, 15, 19 or 27 bytes. Offsets are relative to the start of the record, with IPv4 listed first.

```
Offset  Size      Field
0       1         tag:
                    bits 0..3 (0x0f): address family (0x04 = IPv4, 0x06 = IPv6)
                    bits 4..6 (0x70): reserved (MUST be 0)
                    bit  7    (0x80): has_expiry (1 if 8-byte UTC Unix timestamp follows)
1       4 or 16   ip_bytes        (4 bytes for IPv4, 16 bytes for IPv6)
5 or 17 2         port            (u16 big-endian, MUST be > 0)
7 or 19 8         expires_at_unix_s (u64 big-endian seconds since 1970-01-01T00:00:00Z, present iff has_expiry == 1)
```

### 2.3 Address Validation and Normalization Rules

Every `DirectEndpoint` and `RelayHint` address is validated both on construction (`addDirect`, `setRelayHint`, `validate`) and on `decode`:

- **Rejected IPv4 addresses**: port `0`, `0.0.0.0/8` (unspecified / "this network"), `224.0.0.0/4` (multicast), `255.255.255.255` (limited broadcast).
- **Rejected IPv6 addresses**: port `0`, `::` (unspecified), `ff00::/8` (multicast), link-local `fe80::/10`, any non-zero interface scope (`interface.index != 0`), IPv4-mapped (`::ffff:0:0/96`), IPv4-translated (`::ffff:0:0:0/96`), and deprecated IPv4-compatible (`::/96` other than `::1`).
- **Permitted loopback**: `127.0.0.0/8` and `::1` are allowed for explicit local testing and always refer to the recipient's own host.
- **Normalization**: IPv6 `flow` is zeroed and `interface` is cleared to `.none`. Equality compares family, IP bytes, and port.

### 2.4 `RelayHint` Semantics

`RelayHint` carries a numeric `IpAddress` (`IP:port`) plus an optional `expires_at_unix_s`. It acts strictly as a **selector** matching an already-attached local Relay service tuple on the dialing endpoint. It never triggers DNS lookups, URL parsing, automatic Relay attachment, CA changes, or direct UDP dialing to the Relay address.

---

## 3. Privacy-Conservative Export (`Endpoint.address()`)

Calling `Endpoint.address()` returns a `PeerAddress` containing the local `PeerId` and, at most, the endpoint's explicitly bound listener tuple:

- Wildcard binds (`0.0.0.0`, `::`), port `0`, link-local or scoped IPv6 addresses, and synthetic Relay-only addresses are **not** exported as direct endpoints.
- `Endpoint.address()` never enumerates host network interfaces, never queries external STUN services, and never injects Relay credentials.
- Applications that want to advertise a reachable LAN IP, public endpoint, or Relay selector explicitly call `addr.addDirect(ip, expiry)` or `addr.setRelayHint(hint)` before calling `addr.encode(&buf)`.

---

## 4. Enrollment, Direct Dialing, and Revocation

### 4.1 Choosing Between `connectAddress` and `enrollPeer` + `connect`

| Operation | Mutates Local Peer Table? | Typical Use Case |
| --- | --- | --- |
| `connectAddress` / `connectAddressWithOptions` | **No** | First-contact pairing, ephemeral CLI dials, dialing a fresh `PeerAddress` ticket without pre-enrollment. |
| `enrollPeer` + `connect` / `connectWithOptions` | **Yes** | Persistent trusted devices whose locators may be updated over time via `updatePeerCandidates`. |

Key behavioral rules for `connectAddressWithOptions(peer, alpn, opts)`:

1. **Revocation is checked first.** Even if the `PeerAddress` is malformed or expired, a locally revoked `PeerId` fails with `error.PeerRevoked`.
2. **Expiry is enforced strictly.** Each `DirectEndpoint` and `RelayHint` expiry (`expires_at_unix_s`) is converted into a bounded local monotonic deadline using saturating arithmetic. An expired direct candidate is skipped without halting remaining valid candidates; if all supplied hints are expired or unusable, dialing fails with `error.NoRoute` without silently falling back to unrelated enrolled candidates.
3. **Identity-only `PeerAddress`.** When `peer.isIdentityOnly()` is `true` (zero direct endpoints and no Relay hint), `connectAddress` may use already-enrolled candidates or an already-configured local Relay slot for that `PeerId`.
4. **Relay fence preservation.** If the endpoint enforces strict Relay routes or has an active Relay binding for `peer.peer_id`, `connectAddress` respects those route constraints and never dials a Relay service address as a peer UDP socket.

### 4.2 Peer Trust State Machine

```
                  enrollPeer()
  ┌──────────┐ ──────────────────► ┌──────────┐
  │ Unknown  │                     │ Enrolled │ ◄── updatePeerCandidates()
  └──────────┘ ◄── (no entry)      └──────────┘     (updates locators only)
       │                                │
       │ revokePeer()                   │ revokePeer()
       ▼                                ▼
  ┌───────────────────────────────────────────┐
  │                 Revoked                   │
  │  (tombstone active; live conns closed;    │
  │   in-flight dials & admissions aborted)   │
  └───────────────────────────────────────────┘
       │
       │ explicit enrollPeer() ONLY
       ▼
  ┌──────────┐
  │ Enrolled │  (new revocation generation; stale pre-revocation
  └──────────┘   in-flight handshakes cannot resurrect)
```

- **`enrollPeer(peer_id, candidates)`**: Records or updates the peer entry and explicitly clears any active revocation tombstone.
- **`updatePeerCandidates(peer_id, candidates)`**: Replaces stored address candidates for an already-enrolled peer. Returns `error.PeerNotEnrolled` for unknown peers and **never** clears revocation.
- **`revokePeer(peer_id) error{OutOfMemory}!void`**:
  - Idempotent on an already-closed endpoint or an already-revoked existing entry (existing entries do not require heap allocation).
  - Even if inserting a new tombstone for a previously unknown peer fails with `error.OutOfMemory`, `revokePeer` still closes all live connections to `peer_id`, clears pending queues and routes, wakes blocked waiters, and aborts in-flight peer operations before returning `error.OutOfMemory` (indicating future reconnect prevention could not be durably recorded).
  - Stack-local in-flight operation tracking and monotonic revocation generations guarantee that a handshake or admission callback started before revocation cannot complete after revocation—even if the peer is subsequently re-enrolled.

---

## 5. Application-Layer Pairing and Re-Pairing Pattern

Octoii Net keeps pairing workflows in the application layer using the SDK's isolation primitives rather than hardcoding UX ceremonies into the transport. The reference pattern (verified via `zig build exp-pairing-isolation`) enforces the following invariants:

### 5.1 Dual-ALPN Isolation for Initial Pairing

1. The host keeps its normal service registered on a dedicated production ALPN whose `AdmissionFn` admits **only** already-approved `PeerId`s.
2. When the user starts a pairing session, the host registers a separate, short-lived pairing ALPN with a bounded invitation TTL and a one-time pairing token.
3. The pairing client connects via `connectAddress` (no pre-enrollment) over the pairing ALPN, presents the pairing token, waits for user approval, and receives confirmation only **after** the host commits the device into its bounded approval table.
4. Because ALPN registration is generation-fenced ([RFC-0003](0003-zig-sdk-contract.md#3-protocol-registration-and-connection-lifecycle)), delayed acknowledgments or stale pairing callbacks from an expired session cannot unregister or interfere with a newly opened pairing session, nor can an unapproved device reach the main service ALPN.

### 5.2 Target-Bound Same-Identity Re-Pairing After Revocation

When a previously revoked device needs to be re-authorized with the same `PeerId` without disrupting sibling devices on the main service:

1. **Isolated short-lived repair endpoint.** The host opens a temporary repair `Endpoint` (separate from the main service `Endpoint`) bound explicitly to the **target revoked `PeerId`** and the **revocation generation** recorded when the invitation was issued.
2. **Authenticated target enforcement.** Admission, invitation claim, and final commit all check the TLS-authenticated `PeerId` (never a self-reported wire field). Unknown peers and *other* revoked peers presenting a valid token are rejected without consuming the invitation, modifying the approval table, or triggering rollbacks.
3. **Atomic trust linearization.** Re-enrollment on the main `Endpoint` and commitment to the host approval table are serialized through a single host commit lock that re-validates cancellation, TTL expiry, invitation state, and revocation generation atomically.
4. **Revocation monotonicity.** If the target peer is revoked again while a repair approval is in flight, the old repair ticket and callback become invalid and cannot resurrect the newly revoked peer. If main-endpoint enrollment succeeds just before expiry or shutdown, or if the approval table is full, the host rolls back cleanly without silently discarding rollback errors or revoking an already-approved peer.
