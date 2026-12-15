# `octoii_net` Zig SDK Public API & Error Contract

This document is distributed with the `octoii_net` Zig package (via `build.zig.zon` `.paths`) and defines the public API tiers, handle ownership rules, stream state machine, error semantics, and retryability boundaries of `@import("octoii_net")`.

## 1. API Stability Tiers & Entry Points

Import only the top-level `octoii_net` module (`const net = @import("octoii_net");`). Do not import internal source files directly.

### Core Stable API (`Endpoint` -> `Connection` -> `Stream`, default zero-allocator)

| Area | Public Symbols | Notes |
| --- | --- | --- |
| **Handles** | `Endpoint`, `Connection`, `Stream` | Strict parent-child ownership (`Endpoint` -> `Connection` -> `Stream`). |
| **Constructors** | `Endpoint.init(Config)`, `Endpoint.initWithRuntime(Runtime, Config)` | `Endpoint.init` owns its allocator and `std.Io.Threaded` runtime (no allocator needed by callers). `initWithRuntime` borrows host `Runtime{ .allocator, .io }`. |
| **Identity & Addressing** | `Identity`, `PeerId`, `AddressCandidate`, `CandidateOrigin`, `PeerAddress`, `DirectEndpoint`, `RelayHint` | Ed25519 32-byte public keys (RFC 0001 / RFC 0003) and bounded portable contact tickets (`octoii1_...`). |
| **Configuration & Limits** | `Config`, `Runtime`, `Limits`, `BudgetSnapshot`, `StreamClass`, `ProtocolConfig`, `AdmissionDecision`, `AdmissionFn`, `ConnectionHandlerFn`, `ConnectOptions`, `StreamOptions`, `IoOptions`, `CancelToken` | Finite defaults enforced identically in owned and borrowed runtime modes (RFC 0004). |
| **Core Error Sets** | `InitError`, `ConnectError`, `AcceptError`, `StreamOpenError`, `StreamAcceptError`, `StreamReadError`, `StreamWriteError` | Named public error sets for core methods. |
| **`Endpoint` Methods** | `init`, `initWithRuntime`, `shutdown`, `deinit`, `peerId`, `listenAddress`, `address`, `budgetSnapshot`, `enrollPeer`, `updatePeerCandidates`, `revokePeer`, `registerProtocol`, `unregisterProtocol`, `connect`, `connectWithOptions`, `connectAddress`, `connectAddressWithOptions`, `acceptConnection`, `acceptConnectionWithOptions` | All mutating/I/O methods check endpoint closing state and participate in `shutdown` draining. |
| **`Connection` Methods** | `peerId`, `alpn`, `isClosed`, `openStream`, `openStreamWithOptions`, `openUniStream`, `openUniStreamWithOptions`, `acceptStream`, `acceptStreamWithOptions`, `close` | Single connection is default; explicit additional connections to the same `PeerId` and ALPN are supported (bounded by `Limits.max_connections_per_peer`). |
| **`Stream` Methods** | `id`, `isUnidirectional`, `class`, `setClass`, `write`, `writeWithOptions`, `writeAll`, `writeAllWithOptions`, `read`, `readWithOptions`, `finishWrite`, `resetWrite`, `stopRead`, `close` | `reset(app_error_code)` is retained as a void compatibility wrapper around `resetWrite`; prefer `resetWrite` for explicit error reporting. |

### Experimental Public APIs (RFC 0002 / ADR 0002)

These entry points remain public and supported for controlled Relay, path validation, and opt-in ICE workflows, but their option/error shapes may evolve prior to freezing RFC 0002:

- **Types**: `RelayProtocol`, `RelayRole`, `RelayConfig`, `RelayBinding`, `RelayPeer`, `RelayStatus`, `ReconnectPolicy`, `AutoPathConfig`, `PathStatus`, `PathKind`, `IceConfig`, `IceLoopbackFamily`, `IcePrefix`, `IceStunConfig`.
- **`Endpoint` methods**: `prepareOutbound`, `attachRelay`, `attachRelayPeers`, `selectPeerPath`, `selectPath`, `relayStatus`, `networkChanged`, `updateDirectAddress`.
- **`Connection` methods**: `negotiateIce`, `pathStatus`.
- **Multi-process shared device identity (`RelayProtocol.draft2`)**:
  - `RelayConfig.protocol` defaults to `.draft1` (100% legacy behavior; `role` must be `null`).
  - Set `.protocol = .draft2` to enable multi-instance shared-`PeerId` routing over the same Relay: at most one stable `.listener` (`route_id = 0`, duplicate rejected with `error.DuplicateRegistration`) plus multiple ephemeral `.dialer` processes (`route_id != 0`, no eviction). `attachRelay` infers `.role` from `RelayBinding.role` when left `null`; `attachRelayPeers` binds a stable `.listener` (which may also initiate outbound dials to `dst_route_id = 0`) and rejects explicit `.role = .dialer` with `error.InvalidConfig`.
  - **Stable vs ephemeral route ICE & path-probing boundaries**:
    - Stable routes (`route_id = 0`, attached via `attachRelay(.listener, ...)` or `attachRelayPeers`) and ephemeral `.draft2` `.dialer` routes (`route_id != 0`) are strictly isolated per `(PeerId, route_id, WSS generation)`.
    - Ephemeral `.draft2` `.dialer` routes reject static `RelayBinding.automatic != null` with `error.InvalidRoute` (they have no static direct UDP tuple), and support opt-in per-instance ICE via `RelayBinding.ice` (with `RelayPeer.ice` / `RelayBinding.ice` on the server listener) when compiled with `-Dlibjuice-prefix=...`. Default zero-ICE builds fail closed immediately with `error.IceUnavailable`.
    - Each server-side ephemeral route independently owns its ICE carrier, `pathStatus()`, and TLS probe keys; sibling processes sharing a `PeerId` never share ICE agents or probe keys.
  - **Route lifetime (Relay liveness applies ONLY while on `.relay`)**: Incomplete handshakes use `Limits.dial_timeout_ms`. The listener retires unused ephemeral routes after 2 seconds of inactivity. On an established ephemeral route whose **active path is `.relay`**, the listener sends authenticated Relay liveness probes after 5 seconds of silence; the 2.5-second reply deadline (including one retry) starts only after the first challenge is written to WSS (local queueing does not start the deadline). While an ephemeral route's active path is `.direct`, Relay liveness probing is paused and direct ICE path probes monitor liveness exclusively over the ICE carrier; Relay liveness resumes upon fallback to `.relay` when Relay is healthy. Relay probes do not extend the underlying QUIC idle timeout (about 30 seconds in the tested OpenSSL configuration).
  - **Control budget.** Each temporary dialer binding and each server-side temporary route reserves 1,200 bytes within `Limits.max_queued_bytes` for one control packet. Allow additional space for QUIC traffic. The dialer returns `error.ResourceExhausted` from `attachRelay` if it cannot reserve the slot. It discards pending packets on link loss but keeps the reservation across WSS reconnects until the binding is torn down. The listener drops an incoming packet if it cannot allocate a new route and refunds the slot when the route is removed (including on WSS generation loss or when a surviving `.direct` route fences its lost Relay leg). `BudgetSnapshot.queued_bytes` includes these reservations even when idle. `draft1` uses no such reservation.
  - **WSS disconnect/restart & `0x04` semantics**:
    - Relay-only and unpromoted ephemeral routes from the lost WSS generation, along with all pending/in-flight/undelivered inbound handshakes from that generation, are cleared and closed with `error.ConnectionLost` (no automatic byte replay, never published onto a new WSS generation).
    - Already-delivered validated `.direct` ephemeral connections (`active == .direct` with an active ICE carrier) survive Relay WSS disconnect/restart and Relay `0x04` (both server-side `0x04(peer, route_id != 0)` and dialer-side `0x04(target, 0)`), while their Relay leg is permanently fenced from any future WSS generation (`relay_failed` / `direct_relay_lost`). While that fenced surviving `.direct` connection remains open on a `draft2` dialer `Endpoint`, new `connect*` calls to the same peer on that `Endpoint` fail closed with `error.NoRoute` rather than mixing onto the orphaned carrier or leaking onto generation `N+1`. If the direct carrier subsequently fails, the surviving connection terminates explicitly with `error.ConnectionLost` (zero fallback or replay onto generation `N+1`), after which the same `Endpoint` can immediately dial fresh over the reconnected WSS generation. Stale/delayed `0x04` frames from a superseded WSS generation are ignored and cannot pollute a new lease.
  - **`Connection.close()` / `Stream.finishWrite()` note**: `Connection.close()` uses rapid QUIC `CONNECTION_CLOSE` (`SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH`). If a client calls `finishWrite()` and immediately closes the connection or exits, the peer may observe `error.ConnectionLost` before draining the stream's `EOF` (other concurrent processes/connections sharing the same `PeerId` remain unaffected). Protocols that require deterministic peer confirmation of a final stream message before connection teardown should exchange an application-level confirmation before calling `Connection.close()`.

### Legacy Submodule Re-exports (Compatibility Only)

`relay_client`, `identity`, `budget`, `openssl`, and `endpoint` remain exported from `src/root.zig` for backward compatibility. External consumers should import top-level symbols from `octoii_net` instead of relying on internal submodule layouts.

---

## 2. Handle Ownership, Concurrency & Lifecycle (`close` / `shutdown` / `deinit`)

### Ownership Hierarchy & Teardown Order

1. `Endpoint` owns all `Connection`s; each `Connection` owns all its `Stream`s.
2. **Orderly teardown**:
   - Close child `Stream`s (`stream.close()`), then parent `Connection`s (`conn.close()`), then `endpoint.deinit()`.
   - When stopping an `Endpoint` concurrently while other tasks are blocked in `connect`, `acceptConnection`, `acceptStream`, `read`, or `write`, call `endpoint.shutdown()` first. `shutdown()` refuses new work, wakes all blocked waiters with `error.EndpointClosed`, and joins internal endpoint workers and in-flight admission/handler callbacks before returning.
   - After concurrent callers finish and close their derived handles, call `endpoint.deinit()`.
   - **Self-wait restriction**: never call `endpoint.shutdown()` or `endpoint.deinit()` from inside `admission_fn` or `handler_fn`; `shutdown()` waits for active endpoint operations and tasks (including the running callback) to finish, so calling it from a callback self-deadlocks.
3. **Host-borrowed `Runtime` (`Endpoint.initWithRuntime`)**:
   - The host must keep `runtime.allocator` and `runtime.io` valid and progressing until all derived handles are closed **and** `endpoint.deinit()` returns. Calling `endpoint.shutdown()` alone does **not** release borrowed `Runtime` usage: subsequent `Stream.close()`, `Connection.close()`, and `Endpoint.deinit()` still require `runtime.io` (synchronization primitives) and `runtime.allocator` (freeing SDK state).
   - If `Endpoint.init` or `Endpoint.initWithRuntime` returns an error, all resources acquired by that attempt are released before returning and borrowed facilities remain usable.
4. **Callback context (`admission_ctx` / `handler_ctx`) lifetime**:
   - `unregisterProtocol` and superseding `registerProtocol` calls advance the ALPN's registration generation and fence future publication atomically without blocking on already-executing callbacks. Keep `admission_ctx` and `handler_ctx` pointers valid until `endpoint.shutdown()` or `endpoint.deinit()` returns (or until application-level synchronization proves no callback for that registration is still running).
5. **Idempotency & Post-Close Handle Rules**:
   - `Stream.close()`, `Connection.close()`, `Endpoint.shutdown()`, and `Endpoint.deinit()` are all idempotent.
   - **Never** call `Stream.id()`, `Stream.isUnidirectional()` after `Stream.close()` or `Endpoint.deinit()`.
   - **Never** call `Connection.peerId()`, `Connection.alpn()` after `Connection.close()` or `Endpoint.deinit()`.
   - **Never** call `Endpoint.peerId()`, `Endpoint.budgetSnapshot()` after `Endpoint.deinit()` (both remain valid after `Endpoint.shutdown()` prior to `deinit()`).
   - **Never** call `close()` or any method on derived `Connection`/`Stream` handles after `Endpoint.deinit()`.
   - Safe null/closed queries: `Endpoint.listenAddress()` (`null`), `Endpoint.relayStatus()` (`null`), `Connection.pathStatus()` (`null`), `Connection.isClosed()` (`true`), `Stream.class()` (`.interactive`).

### Concurrency Rules

- **`Endpoint`**: Safe for concurrent calls to `connect*`, `address`, `acceptConnection*`, `enrollPeer`, `updatePeerCandidates`, `revokePeer`, `registerProtocol`, `unregisterProtocol`, `budgetSnapshot`, and `shutdown`. Do **not** call `deinit()` concurrently with any other call on the endpoint or its children.
- **`Connection`**: Safe for concurrent `open*Stream*`, `acceptStream*`, `pathStatus`, `isClosed`, and concurrent child `Stream` I/O. Do not race `conn.close()` with `conn.peerId()`/`conn.alpn()` on the same handle variable.
- **`Stream`**: Safe to run one reader and one writer concurrently on a bidirectional stream. Concurrent non-empty writes on the same stream are serialized **per individual chunk** (protecting OpenSSL `SSL_write_ex` retries and stream queue reservations), **not** as a whole-message lock across all chunks of `writeAll` / `writeAllWithOptions`. Concurrent multi-chunk `writeAll*` calls on the same stream can therefore interleave chunks on the wire; applications requiring whole-message atomicity must serialize writers per stream above the SDK. `close()`, `resetWrite()`, `stopRead()`, and `setClass()` safely wake blocked I/O waiters.
- **`CancelToken`**: One-shot atomic flag (`cancel()` / `isCanceled()`), safe to cancel from any thread. Must remain alive for the entire duration of every call referencing it. Create a fresh `CancelToken` per operation.

---

## 3. Stream State Machine (`FIN` / `resetWrite` / `stopRead` / Empty Slices)

| Operation | Send-only Uni | Recv-only Uni | Bidirectional | After `finishWrite` | After `resetWrite` | After `stopRead` | After `close` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `write*` / `writeAll*` | Allowed | `WrongDirection` | Allowed | `StreamClosed` | `StreamReset` | Allowed (bidi) | `StreamClosed` |
| `read*` | `WrongDirection` | Allowed | Allowed | Allowed (bidi) | Allowed (bidi) | `StreamClosed` | `StreamClosed` |
| `finishWrite` | Allowed | `WrongDirection` | Allowed | Idempotent (`{}`) | `StreamReset` | Allowed (bidi) | `StreamClosed` |
| `resetWrite` | Allowed | `WrongDirection` | Allowed | `StreamClosed` | Idempotent (`{}`) | Allowed (bidi) | `StreamClosed` |
| `stopRead` | `WrongDirection` | Allowed | Allowed | Allowed (bidi) | Allowed (bidi) | Idempotent (`{}`) | `StreamClosed` |

Additional stream guarantees:
- **Clean remote FIN vs abnormal remote reset**: `read` / `readWithOptions` returns `0` on clean peer `FIN` (`finishWrite`), and `error.StreamReset` on peer `RESET_STREAM` (`resetWrite`).
- **Empty slices (`data.len == 0` / `buf.len == 0`)**: `writeWithOptions`, `writeAllWithOptions`, and `readWithOptions` validate handle state, endpoint state, stream direction, cancellation, and terminal state **first** (never masking `WrongDirection`, `StreamClosed`, `StreamReset`, `PeerRevoked`, `EndpointClosed`, or `Canceled` as `0`). On a live, open, valid-direction stream, an empty read or write returns `0` / `void` immediately without blocking — including empty writes while another task is blocked in a backpressured write on the same stream.
- **`stopRead` wire note (OpenSSL 3.6.3)**: OpenSSL 3.6.3 exposes QUIC `STOP_SENDING(0)` only via `SSL_free` (no standalone custom error-code API). Local reads fail immediately with `error.StreamClosed`; `STOP_SENDING(0)` is emitted immediately on receive-only unidirectional streams and on bidirectional streams whose write side is already concluded or reset, or deferred until `finishWrite`, `resetWrite`, or `close` ends the write side.
- **`StreamClass` / `setClass`**: Advisory local queue admission hint (default `.interactive`; no wire privilege). Changing class via `setClass` applies to subsequent write calls (and waiting writes not yet submitted to OpenSSL); an in-flight OpenSSL write retry keeps its submitted class until completion.

---

## 4. Cancellation, Total Deadlines, Partial Writes & No Automatic Replay

- **Buffer borrowing (RFC 0004 §3)**: `read*` and `write*` borrow caller buffers strictly for the duration of the call (including cancellation cleanup). Callers may reuse or free buffers immediately upon return.
- **`IoOptions.timeout_ms`**:
  - `null`: wait until completion, cancellation, or terminal state.
  - `0`: perform one immediate non-blocking poll; return `error.DeadlineExceeded` if not immediately ready.
  - `> 0`: single **total** monotonic deadline (`std.Io.Clock.awake`) covering the entire operation (including multi-chunk loops in `writeAllWithOptions` and multi-candidate racing in `connectWithOptions`).
- **Partial write & no-replay contract**:
  - `writeWithOptions` commits either `n > 0` bytes on success or `0` bytes on error.
  - `writeAllWithOptions` may commit a non-empty prefix of `data` into the QUIC stream before returning an error (`DeadlineExceeded`, `Canceled`, `StreamReset`, `StreamClosed`, `ConnectionLost`, `PeerRevoked`, `EndpointClosed`). The SDK never recalls committed bytes and never replays bytes automatically. Applications requiring exact committed-byte accounting must loop over `writeWithOptions`.
  - Disconnection, relay outage, or revocation never replays buffered application bytes onto a new connection.

---

## 5. Identity, Trust, Admission & Revocation Semantics

- **Enrollment (`enrollPeer`)**: Strong exception guarantee on `error.OutOfMemory` (existing peer presence, candidates, revocation state, and epoch remain untouched). On a Relay-attached endpoint, explicit successful re-enrollment atomically restores bound relay routes for that `PeerId` without requiring relay rebinding; it never revives closed or pre-revocation connections.
- **Candidate updates (`updatePeerCandidates`)**: Strong exception guarantee on `error.OutOfMemory`. Requires an existing peer entry (`error.PeerNotEnrolled` otherwise). Never grants or restores trust for a revoked peer.
- **Revocation (`revokePeer(peer_id) error{OutOfMemory}!void`)**:
  - Closed/closing endpoint: idempotent no-op.
  - Existing peer entry: updates tombstone in place with zero heap allocation (cannot fail).
  - Unseen peer entry: persists a tombstone for the current `Endpoint` lifetime until explicit `enrollPeer`. If persisting the new tombstone fails with `error.OutOfMemory`, all in-flight handshakes/admissions, queued accepts, live connections, and relay routes for `peer_id` are still terminated immediately and waiters are woken, and `error.OutOfMemory` is returned so the caller knows future reconnections are not guaranteed to be blocked (keep application-level denial active and retry).
  - Endpoint-local only: revocations do not persist across process restarts.
- **Handshake & Admission outcomes**:
  - `IdentityMismatch`, `CertificateInvalid`, and `ProtocolMismatch` (unregistered ALPN) fail deterministically during the TLS 1.3 handshake and are preserved over generic timeouts in multi-candidate dials (both parallel race and sequential fallback).
  - `AdmissionDenied` (server `admission_fn` returns `.deny` or exceeds `Limits.admission_timeout_ms`): per RFC 0001 §3.4, local QUIC handshake completion on the dialer does not prove remote application acceptance. Depending on packet timing, the dialer observes either `error.AdmissionDenied` / `error.ConnectionLost` during `connect*`, or local `connect*` success followed by `error.ConnectionLost` on stream operations. The server never invokes `handler_fn` or queues the connection.
- **Protocol registration generations (`registerProtocol` / `unregisterProtocol`)**: Each `ALPN` maintains an independent monotonic registration generation:
  - `unregisterProtocol(alpn)` atomically marks the protocol removed, advances its generation, detaches its entire `accept_queue` under a single lock hold and closes all unaccepted queued connections outside locks (releasing connection budget immediately), wakes blocked `acceptConnection*` waiters with `error.ProtocolNotRegistered`, and detaches disallowed ICE carriers back to authenticated relay. Already-published connections and unrelated ALPNs remain unaffected.
  - Overwriting an active ALPN via `registerProtocol(alpn, new_config)` likewise advances its generation, atomically detaches and closes any connections queued under the previous policy, and wakes old-generation `acceptConnection*` waiters with `error.ProtocolNotRegistered`.
  - Any in-flight `admission_fn` that started under a superseded generation fails closed at atomic publication (never pushing to `accept_queue` or invoking a superseded `handler_fn`), even if `unregisterProtocol` was immediately followed by `registerProtocol`.

### Compatibility & Behavioral Refinements

All exported symbols, core method signatures, and wire formats remain **source- and wire-compatible** (zero removed exports, zero signature breaks). Callers upgrading to this contract should note the following intentional **behavioral tightenings** over earlier prototypes:
- Empty-slice `read*`/`write*`/`writeAll*` now fail closed on invalid direction, closed/reset/stopped/revoked handles, and canceled tokens (while returning immediately without waiting on active backpressured writes for live valid streams).
- `unregisterProtocol` and superseding `registerProtocol` now enforce per-ALPN generation isolation (draining unaccepted queued connections, fencing blocked old `admission_fn` publications, and waking old-generation `acceptConnection*` waiters with `error.ProtocolNotRegistered`).
- Multi-candidate dials (`connect*`) now attempt all enrolled candidates within the total deadline even when `Limits.max_workers` only allows zero or partial parallel workers, while preserving high-signal errors (`IdentityMismatch`, `CertificateInvalid`, `PeerRevoked`, `ProtocolMismatch`, `AdmissionDenied`) over generic timeouts.

---

## 6. Build/Compile-Time Configuration Errors vs Runtime Errors

| Category | Failure Mode | Observable Result |
| --- | --- | --- |
| **Build-time configuration** | `-Dstatic-openssl=true` without `-Dopenssl-prefix` (non-macOS or missing prefix) | Zig build fails at configure time (`@panic` / missing header or archive). |
| **Build-time configuration** | Missing target OpenSSL 3.5+ headers/libraries (`-Dopenssl-prefix` / sysroot) | Zig compile/link fails before runtime; cross-targets never fall back to host OpenSSL paths. |
| **Compile-time feature disabled** | Built without `-Dlibjuice-prefix` (default zero-ICE build) | `Endpoint.attachRelay` / `Endpoint.attachRelayPeers` with `.ice != null` and `Connection.negotiateIce` fail closed immediately with `error.IceUnavailable` before any registration or network I/O; zero `juice_*` symbols linked. |
| **Runtime ICE bind failure** | Built *with* `-Dlibjuice-prefix`, but `libjuice` cannot create/bind the requested local socket | `Connection.negotiateIce` returns `error.IceUnavailable` (distinct from invalid policy/route, which returns `error.InvalidRoute`). |

---

## 8. Bounded `PeerAddress`, Portable Tickets (`octoii1_`), and Simplified Dialing

`PeerAddress` provides a bounded, allocator-free, self-contained peer contact value and canonical ASCII ticket format suitable for QR codes and copy/paste without a central directory, account, or local daemon.

### 8.1 Callable API

```zig
// Host (after binding a concrete shareable listener and registering the protocol)
var buf: [net.PeerAddress.max_encoded_len]u8 = undefined;
const local = try host.address();
const ticket = try local.encode(&buf);

// Client (after receiving `ticket` over an application-selected channel)
const peer = try net.PeerAddress.decode(ticket);
if (!peer.peer_id.eql(expected_id)) return error.IdentityMismatch;
var conn = try client.connectAddress(peer, "example/v1");
defer conn.close();
var stream = try conn.openStream();
defer stream.close();
```

> **Security boundary (no automatic trust-on-first-use)**: Decoded candidates are untrusted contact hints. Always compare `peer.peer_id` against a locally established trust anchor before connecting to an execution ALPN. For first-time pairing where no `expected_id` exists yet, use an isolated pairing-only protocol and independently verify the device binding before approving persistent access.

- **Constructors & mutators**:
  - `PeerAddress.fromPeerId(peer_id)` — identity-only value (`directEndpoints().len == 0`, `relayHint() == null`).
  - `addDirect(address, expires_at_unix_s: ?u64)` — appends a validated numeric IP endpoint (max `PeerAddress.max_direct_candidates == 8`, rejects duplicates and invalid addresses, preserves insertion order).
  - `setRelayHint(hint: ?RelayHint)` — sets or clears the single optional numeric Relay service selector (`RelayHint{ .address, .expires_at_unix_s }`).
  - `clearDirect()`, `directEndpoints()`, `relayHint()`, `isIdentityOnly()`, `validate()`.
  - `encode(out: []u8) EncodeError![]const u8` — validates then writes canonical ASCII ticket into caller buffer (`max_encoded_len == 379`, zero heap allocation).
  - `PeerAddress.decode(input: []const u8) DecodeError!PeerAddress` — validates and decodes into an owned value with zero heap allocation and no reference to `input`.
- **Endpoint methods**:
  - `Endpoint.address() error{EndpointClosed}!PeerAddress` — exports the local `PeerId` plus the actual bound listener IP/port **only** when the endpoint has an explicitly bound, shareable (non-wildcard, non-scoped, non-synthetic-relay) UDP listener. No listener, wildcard binds (`0.0.0.0`, `::`), or dedicated synthetic Relay listeners (`strict_routes == true`) export identity only. Never enumerates interfaces, infers public reachability, shares client sockets, or implicitly exports Relay/STUN/ICE configuration.
  - `Endpoint.connectAddress(peer, alpn) ConnectError!Connection` and `Endpoint.connectAddressWithOptions(peer, alpn, opts: IoOptions) ConnectError!Connection` — dials `peer` using the endpoint's existing dial machinery (single total deadline, cancellation, shutdown, revocation fencing, identity/ALPN verification, bounded racing, loser cleanup, and error priorities) without mutating peer enrollment.

### 8.2 Canonical Portable Ticket Format (`octoii1_`)

- **ASCII envelope**: `"octoii1_"` (8 bytes) followed by canonical unpadded Base64URL (RFC 4648 §5, alphabet `A-Z a-z 0-9 - _`, no `=`, no whitespace, unused trailing bits MUST be zero). Unknown `octoii<digits>_` prefixes or inner version bytes `!= 1` return `error.UnsupportedVersion`.
- **Binary payload (big-endian / network byte order, `35..=278` bytes; max ASCII `379` bytes)**:
  1. `version: u8 = 0x01`
  2. `flags: u8` — bit 0 (`0x01`) = `has_relay_hint`; bits `1..7` reserved (`0`, non-zero rejected as `error.MalformedTicket`).
  3. `peer_id: [32]u8` — raw Ed25519 verification key.
  4. `direct_count: u8` — `0..=8` (`> 8` rejected as `error.TooManyCandidates`).
  5. `direct_count` direct endpoint records (caller order preserved), followed by `1` relay hint record if `has_relay_hint == 1`. Each record is:
     - `tag: u8`: low nibble `0x04` (IPv4, 4 bytes) or `0x06` (IPv6, 16 bytes); bit 7 (`0x80`) = `has_expiry`; bits `4..6` reserved (`0`). Valid tags are strictly `0x04`, `0x84`, `0x06`, `0x86`.
     - `ip`: 4 bytes (IPv4) or 16 bytes (IPv6).
     - `port: u16` big-endian (`1..=65535`; `0` rejected).
     - `expires_at_unix_s: u64` big-endian (present iff `tag & 0x80 != 0`): UTC seconds since `1970-01-01T00:00:00Z`.
  6. Trailing bytes after the last record are rejected (`error.MalformedTicket`).
- **Address validation & duplicate policy**:
  - Rejects port `0`, IPv4 `0.0.0.0/8` (unspecified/source-only), IPv4 multicast (`224.0.0.0/4`), limited broadcast (`255.255.255.255`), IPv6 unspecified (`::`), IPv6 multicast (`ff00::/8`), nonportable scoped IPv6 (`interface.index != 0` or link-local `fe80::/10`), and ambiguous IPv4-mapped (`::ffff:0:0/96`), IPv4-translated (`::ffff:0:0:0/96`), or deprecated IPv4-compatible (`::/96` other than `::1`) addresses.
  - Explicit loopback (`127.0.0.0/8`, `::1`) is permitted for controlled local tests and always refers to the **recipient's** host.
  - Exact duplicate direct endpoints `(family, ip, port)` are rejected (`error.DuplicateCandidate`) on `addDirect`, `encode`, and `decode`.
  - Never serializes private keys, origin tags, local clock ticks, interface indices, synthetic routing addresses, route IDs, epochs, ICE credentials, TLS state, invitations, or permissions.

A ticket is public contact data. A matching key does not authenticate the
list of addresses. Inspect destinations before dialing and share only addresses
that the recipient may contact. Omit local routing placeholders when building
a ticket manually. A numeric Relay hint selects a preconfigured binding and
never forces Relay-only traffic. A locally authorized binding may already be
using ICE direct. Strict interface controls and public first-contact pairing
are outside the 6A implementation.

### 8.3 Resolution Precedence, UTC Freshness & Local Route Constraints

| Input `PeerAddress` | Resolution Behavior |
| --- | --- |
| Revoked `peer_id` (any hints) | `error.PeerRevoked` immediately before address validation, fallback, or dialing. |
| Identity only (`direct == 0`, `relay_hint == null`) | Uses an eligible preconfigured local Relay binding for `peer_id`, else unexpired enrolled candidates (for non-strict endpoints), else `error.NoRoute`. |
| Explicit direct list only (`direct > 0`, `relay_hint == null`) | On an endpoint with a strict Relay client or a preconfigured Relay route for `peer_id`: fails closed with `error.NoRoute` (no bypass, no synthetic logical UDP trap). Otherwise dials unexpired explicit direct candidates only without mutating enrollment (no implicit enrolled fallback if all expired or rejected). |
| Explicit `RelayHint` only (`direct == 0`, `relay_hint != null`) | Requires an already-attached Relay session whose exact numeric `RelayConfig.address` matches `relay_hint.address`, an unexpired `relay_hint`, and a preconfigured local outbound route for `peer_id`; otherwise `error.NoRoute`. Never dials `relay_hint.address` as a peer UDP endpoint and never auto-attaches or alters CA settings. |
| Direct list + `RelayHint` | **Local route constraints take precedence**: (1) If `peer_id` has a local Relay route, only an unexpired matching `RelayHint` is accepted (mismatched or expired `RelayHint` fails closed with `error.NoRoute`, never bypassing the local Relay route via direct hints); (2) If the endpoint has strict Relay routing with no slot for `peer_id`, fails closed with `error.NoRoute`; (3) Otherwise (no local Relay binding for `peer_id`), ignores the unconfigured `RelayHint` and dials unexpired explicit direct candidates only (no enrolled fallback). |
| Address points at another device | Rejects with `error.IdentityMismatch` during TLS 1.3 mutual auth; delivers zero application bytes. |

- **UTC freshness**: Expired hints (`now_utc >= expires_at_unix_s`) are rejected at resolution without silently falling back to enrolled candidates. Remaining positive UTC lifetime is converted to a bounded, overflow-safe local monotonic deadline (`std.Io.Clock.awake`), clamping per-candidate dial deadlines and skipping candidates that expire while waiting for a dial slot (including a final expiry check under the engine mutex before emitting the first packet). When a single candidate expires early while global `IoOptions.timeout_ms` still has time remaining, remaining live candidates are still attempted. Legacy `connect` / `connectWithOptions` behavior remains unchanged.
- **Route/service-swap protection**: `.relay_route` dials re-verify under `client_init_mutex -> engine.mutex` that the attached `RelaySession` still matches the expected Relay service address and retains the bound route for `peer_id`, preventing synthetic logical destinations from ever reaching an unconstrained UDP socket across failed registration, teardown, or Relay replacement.

---

## 9. Named Public Error Sets & Actual Return Paths

- **`InitError`**: `InvalidLimits`, `OutOfMemory`, `OpenSslError`, `ResourceExhausted` (e.g. `max_tracked_memory` too small for `EndpointState` or `max_workers` exhausted when starting listener), `ConcurrencyUnavailable` (host `std.Io` cannot spawn listener task), plus `std.Io.net.IpAddress.BindError`.
- **`ConnectError`**: `InvalidAlpn`, `EndpointClosed`, `PeerRevoked`, `NoRoute` (unenrolled peer with no override candidates, all candidates expired, or relay route mismatch), `IdentityMismatch`, `CertificateInvalid`, `ProtocolMismatch`, `AdmissionDenied`, `ResourceExhausted` (handshake/connection/worker limit), `DeadlineExceeded`, `Canceled`, `ConnectionLost`, `OutOfMemory`, `OpenSslError`.
- **`AcceptError`**: `InvalidAlpn`, `ProtocolNotRegistered`, `EndpointClosed`, `DeadlineExceeded`, `Canceled`.
- **`StreamOpenError`**: `EndpointClosed`, `ConnectionClosed`, `PeerRevoked`, `ConnectionLost`, `ResourceExhausted` (`max_streams_per_connection` / `max_total_streams` / QUIC stream limit), `OutOfMemory`, `OpenSslError` (reserved in the public error set).
- **`StreamAcceptError`**: `EndpointClosed`, `ConnectionClosed`, `PeerRevoked`, `ConnectionLost`, `DeadlineExceeded`, `Canceled`.
- **`StreamReadError`**: `EndpointClosed`, `ConnectionClosed`, `PeerRevoked`, `ConnectionLost`, `StreamClosed`, `StreamReset`, `WrongDirection`, `DeadlineExceeded` (`read*` only), `Canceled` (`read*` only).
- **`StreamWriteError`**: `EndpointClosed`, `ConnectionClosed`, `PeerRevoked`, `ConnectionLost`, `StreamClosed`, `StreamReset`, `WrongDirection`, `ResourceExhausted` (reserved in the public error set; current stream writes apply flow-control backpressure until queue space frees, `DeadlineExceeded`, or `Canceled`), `DeadlineExceeded` (`write*` only), `Canceled` (`write*` only).
- **Multi-process `draft2` ephemeral routes & optional ICE (RFC 0002 §4.1)**:
  - `RelayPeer.ice` (optional, defaults to `null`) and `RelayBinding.ice` on `draft2 .dialer` opt into per-instance ICE without changing wire protocols or existing signatures. Static `RelayBinding.automatic` remains rejected (`error.InvalidRoute`) on `draft2` ephemeral dialers.
  - Each `(PeerId, route_id, WSS generation)` ephemeral route independently owns its ICE carrier, `pathStatus()`, and TLS probe keys; sibling processes sharing a `PeerId` upgrade, fall back, and re-negotiate independently without cross-talk.
  - A validated `.direct` connection survives Relay WSS disconnect/restart without silently re-attaching to a new WSS generation; if the direct carrier later fails while the original Relay lease is gone, the connection closes explicitly with `error.ConnectionLost` (zero replay).
  - When a route has already fallen back to `.relay` due to `direct_timeout` (e.g. after single-side peer `networkChanged()`), calling `Connection.negotiateIce` on a fresh stream retires the timed-out agent in place and re-negotiates without disturbing sibling routes.
- **Experimental Relay / ICE errors (inferred error sets)**:
  - `attachRelay` / `attachRelayPeers`: `IceUnavailable`, `InvalidRoute`, `InvalidConfig`, `NotListening`, `RelayAlreadyAttached`, `PortBusy`, `PeerRevoked`, `EndpointClosed`, `ResourceExhausted`, `OutOfMemory`, `ConcurrencyUnavailable`, plus initial WSS registration errors (`Unauthorized`, `DuplicateRegistration`, `RelayUnavailable`, `UpgradeRejected`, `TlsHandshakeFailed`, `ProtocolError`, `DeadlineExceeded`, `Canceled`, `ConnectionLost`, `OpenSslError`, TCP `ConnectError`).
  - `selectPeerPath` / `selectPath` / `updateDirectAddress`: `EndpointClosed`, `PeerRevoked`, `NoRoute`, `AmbiguousPeer` (`selectPath` only), `InvalidRoute`, `ManualPath` (`updateDirectAddress` only), `RegistrationPending`, `ConnectionLost`.
  - `Connection.negotiateIce`: `IceUnavailable`, `ConnectionClosed`, `EndpointClosed`, `StreamClosed`, `WrongConnection`, `WrongDirection`, `AttemptInProgress`, `AlreadyNegotiated`, `InvalidRoute`, `PeerRevoked`, `NetworkChanged`, `DeadlineExceeded`, `Canceled`, `ResourceExhausted`, `OutOfMemory`, `Declined`, `InvalidDescription`, `TooManyCandidates`, `SelectedCandidateDisallowed`, `IceGatherFailed`, `IceFailed`, framing errors (`UnsupportedVersion`, `UnexpectedRecord`, `InvalidLength`, `TruncatedRecord`, `TrailingData`), and underlying stream I/O errors.

---

## 8. Retryability & Application-Progress Matrix

| Outcome / Operation | Safe to Retry Directly? | Required Caller Action |
| --- | --- | --- |
| `connect*` -> `DeadlineExceeded`, `Canceled`, `NoRoute` (after candidate update), `ResourceExhausted`, `ConnectionLost` | **Yes** (bounded backoff) | No application bytes were sent by the SDK; re-dial once route/capacity is available. |
| `acceptConnection*`, `acceptStream*`, `readWithOptions` -> `DeadlineExceeded`, `Canceled` | **Yes** | Zero bytes/handles were consumed on error; retry with a fresh `CancelToken` / deadline. |
| `writeWithOptions` -> `DeadlineExceeded`, `Canceled` | **Yes** (exact 0 bytes committed) | Buffer was not committed; caller may retry the exact same slice or abort cleanly. |
| `openStream*` -> `ResourceExhausted` | **Yes** (after streams close) | No stream was created; retry after closing completed streams. |
| `revokePeer` -> `OutOfMemory` | **Yes** (keep local denial active) | Existing connections/queues/routes are already torn down, but future handshakes are not guaranteed to be blocked until a subsequent `revokePeer` succeeds. |
| `Connection.negotiateIce` -> `DeadlineExceeded`, `Canceled`, `NetworkChanged`, `Declined`, `IceFailed`, `SelectedCandidateDisallowed`, `ResourceExhausted` | **Yes** (on a **fresh** bidirectional stream) | Existing authenticated Relay connection stays usable; close the old signaling stream and retry on a new stream if desired. |
| `writeAllWithOptions` -> `DeadlineExceeded`, `Canceled`, `StreamReset`, `StreamClosed`, `ConnectionLost`, `PeerRevoked`, `EndpointClosed` | **No — inspect progress first** | A non-empty prefix may already have been accepted into the stream. Reconcile application offsets or use `writeWithOptions` for exact byte accounting. |
| Any error after `writeWithOptions` returned `n > 0` or `ConnectionLost` during an in-flight RPC | **No — inspect progress first** | Bytes already handed to QUIC may or may not have been processed by the remote application. Application protocol must handle idempotency/recovery. |
| `InvalidLimits`, `InvalidAlpn`, `InvalidRoute`, `InvalidConfig`, `IceUnavailable` (compile-time disabled), `WrongDirection`, `WrongConnection`, `ProtocolNotRegistered`, `ProtocolMismatch`, `IdentityMismatch`, `CertificateInvalid`, `AdmissionDenied`, `Unauthorized`, `TlsHandshakeFailed` | **No** | Fix configuration, build flags, protocol registration, or trust policy before retrying. |
| `PeerRevoked`, `EndpointClosed`, `ConnectionClosed`, `StreamClosed`, `StreamReset` | **No** (on the same handle/state) | Terminal for that handle (`PeerRevoked` requires explicit `enrollPeer` before dialing again; closed handles must be replaced with new ones). |
