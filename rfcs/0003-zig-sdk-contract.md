# RFC-0003: Zig SDK Public Contract, Resources, and Error Semantics

- **RFC**: 0003
- **Status**: Active (Core)
- **Applies To**: `octoii_net` Zig SDK (`Endpoint`, `Connection`, `Stream`, `Limits`, `StreamClass`)

---

## 1. Build Options and Package Distribution

The `octoii_net` Zig package exports a single public module (`octoii_net`) built on Zig `0.17.0+` (tested on `0.17.1`) and OpenSSL `3.5+` with QUIC server support (pinned test baseline: `3.6.3`).

### 1.1 Build Options

| Build Option | Default | Behavior |
| --- | --- | --- |
| `-Dopenssl-prefix=<prefix>` | Auto-detected on native macOS only; `null` elsewhere | Locates target OpenSSL `3.5+` headers and libraries. Required on cross-targets and when `-Dstatic-openssl=true`. |
| `-Dstatic-openssl=true` | `false` | Links static OpenSSL archives (`libssl` and `libcrypto`) from the configured OpenSSL prefix. |
| `-Dlibjuice-prefix=<prefix>` | `null` (disabled) | Opts into the experimental ICE backend using static `libjuice` (`1.7.6` pinned). |

### 1.2 Zero-ICE Default Guarantee

When `-Dlibjuice-prefix` is omitted, the compiled binary contains **zero** `libjuice` code, headers, or symbols, and never initiates ICE candidate gathering or STUN traffic.

### 1.3 Distributed Package Scope

The distributable Zig package includes only the SDK build metadata, SDK implementation, this documentation set (`README.md`, `ROADMAP.md` and the RFC collection), and [LICENSE](../LICENSE). Test harnesses, experiments, and the standalone Go Relay are excluded from the Zig package archive.

---

## 2. Runtime Ownership and Lifecycle

An `Endpoint` can run in two runtime modes with identical resource-budget enforcement:

| Constructor | Allocator & I/O Ownership | Typical Use |
| --- | --- | --- |
| `Endpoint.init(config)` | Owns an internal `SafeAllocator` and `std.Io.Threaded` runtime. | Default zero-boilerplate integration. |
| `Endpoint.initWithRuntime(runtime, config)` | Borrows caller-supplied `Runtime{ .allocator, .io }`. | Custom allocators, deterministic leak detection, or shared I/O executors. |

### 2.1 Handle Ownership, Cancellation Ownership, and Teardown Order

- `Endpoint`, `Connection`, and `Stream` are move-only value handles; callers must not duplicate handles by struct copy.
- Public methods on `Endpoint`, `Connection`, and `Stream` are synchronized internally for concurrent access across tasks/threads.
- **Synchronous `CancelToken` ownership**: `CancelToken` is for synchronous operations only (`ConnectOptions.cancel` and `IoOptions.cancel`, taking `?*CancelToken`). A caller passing a non-null `CancelToken` must keep it alive until the synchronous call returns. Asynchronous `submit*` operations never accept `CancelToken` pointers and are canceled uniformly via `Endpoint.cancelOp(op_id)`.
- **Required synchronous teardown order**:
  1. Close every `Stream` (`stream.close()`).
  2. Close every `Connection` (`conn.close()`).
  3. Call `endpoint.shutdown()` to stop accepting new work, cancel pending operations, and drain active workers within `Limits.drain_timeout_ms`.
  4. Call `endpoint.deinit()` to release all tracked SDK resources.
- **Required asynchronous teardown order**:
  1. Submit `submitCloseStream(&stream)` / `submitCloseConnection(&conn)` for open handles (or close them after leaving the loop). Once a `submitClose*` call returns `Ok(OpId)`, handle ownership has transferred to the SDK and the handle must not be used again; if `submitClose*` returns `error.Busy` (or another submit error), ownership remains with the caller and the caller must retry or close synchronously.
  2. Release every non-empty `EventBuffer` received from `.stream_read` via `endpoint.releaseEventBuffer(buf)`.
  3. Submit `endpoint.submitShutdown()`, drain events until `.shutdown_complete` arrives, clear any installed `HostWaker` (`setHostWaker(null)`), and then call `endpoint.deinit()`.
- `shutdown()` and `deinit()` are idempotent. In `initWithRuntime` mode, the caller must keep the borrowed `Runtime` alive until `endpoint.deinit()` returns.

### 2.2 Callback Lifetime Rules

- `AdmissionFn` and `ConnectionHandlerFn` execute on endpoint worker tasks with bounded execution time (`Limits.admission_timeout_ms` for admission).
- Callers must keep `admission_ctx` and `handler_ctx` valid until either `unregisterProtocol` has fenced the protocol and all in-flight callbacks have returned, or `endpoint.shutdown()` has completed.
- **Never call `endpoint.shutdown()` or `endpoint.deinit()` from inside `AdmissionFn` or `ConnectionHandlerFn`**; doing so would deadlock waiting for the active worker to finish itself.

---

## 3. Protocol Registration and Connection Lifecycle

### 3.1 Protocol Registration and Generation Fencing

- `Endpoint.registerProtocol(alpn, ProtocolConfig)` registers an inbound ALPN handler with a mandatory fail-closed `admission_fn`, optional `handler_fn`, optional `allow_direct_ice`, and optional `allowed_origin: AllowedOrigin` (default `.any`).
  - `AdmissionFn` has the signature `fn (ctx: ?*anyopaque, info: AdmissionInfo) AdmissionDecision`, where `AdmissionInfo` carries `peer_id`, `alpn`, and the trusted, immutable `origin: ConnectionOrigin` (`.direct`, `.direct_window{ window_id, protocol_generation, targeted_repair }`, `.relay{ listener_generation, listener_lease_id }`, or `.relay_invite{ invite_id, listener_generation, listener_lease_id, targeted_repair }`). No secret is ever included in `ConnectionOrigin`.
  - When `allowed_origin` restricts entry (`.direct_only`, `.direct_window_only`, `.relay_only`, or `.relay_invite_only`), connections arriving via any mismatched entry origin are rejected **before** `admission_fn` is invoked and re-checked atomically at publication and queued delivery.
  - If `handler_fn == null`, admitted connections are queued for retrieval via `Endpoint.acceptConnection` / `acceptConnectionWithOptions`.
  - If `handler_fn != null`, admitted connections are dispatched directly to `handler_fn(ctx, conn)`.
  - Setting `allow_direct_ice = false` forbids connections on that ALPN from attaching to an ICE-enabled direct route.
- `Endpoint.openDirectPairingWindow(DirectPairingWindowOptions)` / `closeDirectPairingWindow(window_id)` (and non-blocking `submitOpenDirectPairingWindow` / `submitCloseDirectPairingWindow`) open and close bounded local Direct UDP pairing or targeted revocation-repair windows directly on the Host endpoint's existing fixed UDP listener. Targeted repair (`target_peer != null`) requires the target peer to be currently revoked (`PeerNotRevoked` otherwise), binds to the exact `(PeerId, ALPN, protocol_generation, current_revocation_seq)`, never requires early `enrollPeer`, keeps all ordinary service ALPNs closed until durable application approval followed by a fresh service connection, and leaves unrelated approved peers uninterrupted. Closing the window, Reactor-driven TTL expiry, a second `revokePeer`, ALPN replacement or unregistration, or endpoint restart immediately invalidates pending, queued, and live pairing connections without resurrecting old windows. Relay-only endpoints (`path_policy.allow_direct = false`) reject Direct pairing windows with `error.PathPolicyDenied` and create zero UDP sockets.
- `Endpoint.unregisterProtocol(alpn)` atomically advances the ALPN's internal registration generation, invalidates and tears down any local Direct pairing windows bound to the previous generation, detaches and closes any queued undelivered connections from the previous generation, wakes waiting `acceptConnection` calls with `error.ProtocolNotRegistered`, and prevents late-finishing `admission_fn` callbacks from publishing or invoking stale handlers—even if the same ALPN is immediately re-registered with a stricter policy.
- Already-delivered `Connection` handles and unrelated ALPNs are not disrupted by `unregisterProtocol`.
- Inbound and outbound final publication re-verify the latest protocol policy (`allow_direct_ice` and registration generation) atomically under the endpoint lock so concurrent `registerProtocol` updates cannot be bypassed.

### 3.2 Dialing and Accepting Connections

- **Dialing**:
  - `Endpoint.connect(peer_id, alpn)` / `connectWithOptions(peer_id, alpn, ConnectOptions)` dials an enrolled peer (or caller-supplied override `candidates`).
  - `Endpoint.connectAddress(peer_addr, alpn)` / `connectAddressWithOptions(peer_addr, alpn, IoOptions)` dials a `PeerAddress` directly without mutating peer enrollment ([RFC-0002](0002-addressing-and-pairing.md#41-choosing-between-connectaddress-and-enrollpeer--connect)).
- **Accepting**:
  - `Endpoint.acceptConnection(alpn)` / `acceptConnectionWithOptions(alpn, IoOptions)` blocks until an admitted connection arrives for `alpn`, the deadline expires (`DeadlineExceeded`), cancellation triggers (`Canceled`), the protocol is unregistered (`ProtocolNotRegistered`), or the endpoint shuts down (`EndpointClosed`).
- **Inspection**:
  - `Connection.peerId()` returns the TLS-authenticated remote `PeerId`.
  - `Connection.alpn()` returns the negotiated ALPN slice valid for the lifetime of the `Connection`.
  - `Connection.origin()` is a lock-free immutable provenance reader returning `?ConnectionOrigin` established at initial ingress or dial binding; subsequent live path switches (`selectPath`, `AutoPathConfig`, ICE) never mutate `origin()`.
  - `Connection.pathStatus()` and lock-free `Connection.tryPathStatus() error{Busy}!?PathStatus` inspect the connection's mutable current transport path separately from immutable `origin()`.
  - `Endpoint.relayStatus()`, lock-free `Endpoint.tryRelayStatus() error{Busy}!?RelayStatus`, and `Endpoint.statusVersion() u64` inspect Relay registration generation and managed contact synchronization state; `tryRelayStatus` and `tryPathStatus` never acquire SDK locks and arm coalesced `HostWaker` recheck on `error.Busy`.
  - `Connection.isClosed()` is a lock-free atomic state check reporting whether the handle has closed locally, lost its underlying connection, or been fenced by peer revocation.
- **Transport Handshake Completion vs. Service Admission Readiness (Sync and Async)**:
  - Returning a `Connection` from synchronous `connect` / `connectWithOptions` / `connectAddress` / `connectAddressWithOptions`, or delivering `.connected` from asynchronous `submitConnect` / `submitConnectAddress`, proves **only** that the mutual-Ed25519 TLS 1.3 / QUIC transport handshake completed against the expected `PeerId` and negotiated ALPN. It does **not** guarantee that the remote endpoint's `AdmissionFn` admitted the connection or delivered it to `acceptConnection` / `handler_fn`.
  - Because the listener runs `AdmissionFn` asynchronously off-Reactor after the transport handshake, an unapproved or recently revoked client can observe `connect*` / `.connected` locally before the server's close arrives, and then observe `error.ConnectionLost` on the first stream open, write, or read while the server delivers zero connections to its application handler.
  - Consequently, `error.AdmissionDenied` is best-effort and is **not guaranteed observable** on the dialer, and `error.ConnectionLost` is an opaque transport failure that **must never be reverse-inferred** as a specific admission or revocation reason.
  - Applications must use a **verified service-layer response** on an established stream as the readiness/authorization signal, and must **never automatically replay** a request after losing a connection or losing its receipt without application-level reconciliation.

### 3.3 Single-Loop Non-Blocking Host Integration (`HostWaker` and Async Operations)

In addition to the synchronous methods above, single-loop applications (such as `kqueue` or `epoll` host loops) may drive the entire `Endpoint` connection and stream lifecycle without blocking on transport waits:

- **Offline setup/teardown barriers vs. bounded hot-loop steps**:
  - **Offline barriers (may block)**: `Endpoint.init`, `Endpoint.initWithRuntime`, `Endpoint.setHostWaker`, `Endpoint.shutdown`, and `Endpoint.deinit`. Installing a non-null `HostWaker` via `setHostWaker` eagerly initializes asynchronous state and starts the per-Endpoint Reactor before the host enters its OS multiplexer loop. Passing `null` (or replacing the waker) enforces a completion barrier waiting for any in-flight invocation of the previous waker to return before `setHostWaker` returns, so destroying the previous `ctx` immediately afterward is safe.
  - **Bounded, retryable, wakeable hot-loop steps**: `drainEvents`, `rearmHostWaker`, `releaseEventBuffer`, `cancelOp`, `Endpoint.tryRelayStatus`, `Endpoint.statusVersion`, `Connection.tryPathStatus`, `Connection.origin`, `Stream.setClass`, `Stream.class`, `Connection.isClosed`, and all `submit*` operations never block on SDK mutexes, never spawn OS threads, and never execute blocking stream/connection teardown or final ownership deallocation on the host thread. Hot-loop rejections distinguish three outcomes unambiguously:
    - `error.Busy` — momentary internal lock contention only. Zero partial state mutation occurs (preserving revocation linearization and handle ownership); releasing that lock automatically triggers `HostWaker`.
    - `error.CapacityUnavailable` — temporary exhaustion of a bounded internal operation lane, per-connection protected cap, or shared buffer pool. Before returning `error.CapacityUnavailable`, the SDK atomically registers capacity-return interest and rechecks availability; handle ownership remains untouched with the caller. Returning capacity (via `drainEvents`, `releaseEventBuffer`, operation completion, or allocation rollback) triggers a coalesced `HostWaker` notification even with zero new network traffic, and wakes parked Reactor reads automatically. A wakeup is a retry hint rather than a guaranteed reservation under concurrent demand; hosts must recheck and retry without polling timers.
    - `error.ResourceExhausted` / `error.OutOfMemory` — hard configured limit or permanent refusal (such as `Limits.max_tracked_memory`, `Limits.max_connections`, `Limits.max_streams_per_connection`, `Limits.max_total_streams`, allocator `OutOfMemory`, or permanently retired slot generations). Callers must not park indefinitely waiting for a capacity wakeup on a hard refusal; a change in demand or configuration is required.
    - `drainEvents` returns `DrainResult{ .count = 0, .has_more = false, .contended = true }` when contended, and `rearmHostWaker` returns `true` (safe to sleep because an unlock wakeup is already armed). `releaseEventBuffer`, slot release, deferred handle close, and final connection reference reclamation in `drainEvents` all complete non-blockingly via bounded lock-free handoff.
  - `Endpoint.drainEvents(out_slice)` copies up to `out_slice.len` completed `EndpointEvent` entries without blocking, linearizes every claimed event against synchronous revocation and window-closure state, releases each drained operation's pre-reserved completion slot lock-free (triggering any armed capacity-return wakeup for that lane), and returns `DrainResult{ .count, .has_more, .contended, .status_changed }`. When `status_changed` is `true`, the host should inspect `tryRelayStatus()` and active `Connection.tryPathStatus()` values on its own loop turn without re-entering SDK operations from inside `HostWaker`. Hosts must yield between budgeted batches when `has_more` is true, and must treat `contended` (with `has_more == false`) as safe to sleep once `Endpoint.rearmHostWaker()` returns `true` across all hosted endpoints. `rearmHostWaker()` returns `false` when buffered events are ready, a retry wake arrived since the last check, or a status change is pending, preventing missed status observations before sleeping in `kqueue` or `epoll`.
  - **Caller obligation to return `EventBuffer`s promptly**: Read payloads returned in `.stream_read` come from the endpoint's bounded shared buffer pool (partitioned into ordinary capacity and reserved protected headroom, all charged to `Limits.max_tracked_memory`). Holding onto `EventBuffer`s occupies live pool capacity (including per-connection protected buffer quotas); hosts must return every non-empty `EventBuffer` promptly via `Endpoint.releaseEventBuffer(buf)` so parked reads and pending writes resume cleanly.
  - `submitShutdown` executes teardown directly on the per-Endpoint Reactor (or inline under non-blocking locks on a cold endpoint whose Reactor never started) without spawning an OS thread or consuming extra worker budget.
- **Disjoint internal capacity lanes, 4 KiB cumulative initial-read prefix, and fairness**:
  - Without adding public `Limits` fields, each `Endpoint` partitions its internal 1-to-1 operation/completion slots into seven disjoint bounded lanes (scaled proportionally under small `Limits.max_tracked_memory`): `ordinary` (bulk/large ops, outbound dials, and one-shot watches), `protected` (bounded initial reads, short `.control`/`.interactive` reads/writes up to `4 KiB`, and `.control`/`.interactive` `submitOpenStream` / `submitFinishWrite`), `acceptConnection` (isolated so long-lived connection acceptors cannot starve existing connections), `acceptStream` (per-connection capped so one connection cannot hoard stream acceptance), `close` (`submitCloseStream`, `submitCloseConnection`, `submitResetWrite`, `submitStopRead`), `revoke` (`submitRevokePeer`), and `shutdown` (`submitShutdown`).
  - **Cumulative 4 KiB initial-read prefix**: Every peer-initiated inbound stream starts with a one-time cumulative `4 KiB` protected initial-read allowance so a host can accept a stream on a separate connection and read enough fragmented frames to classify it even when ordinary slots and ordinary pool buffers are saturated. Only actual delivered `read_bytes` deduct from this allowance; empty reads (`max_bytes == 0`), `error.Busy`, `error.CapacityUnavailable`, and canceled reads deduct zero bytes. Calling `Stream.setClass` retires any remaining unclassified prefix allowance; resubmitting reads or changing class never refreshes it.
  - **Per-connection protection and weighted stepping**: Per-connection caps on protected slots, `acceptStream` slots, and held protected buffers prevent one connection (including one opening many unclassified streams) from exhausting Endpoint-wide protected capacity; overflow falls back to ordinary capacity before reporting `error.CapacityUnavailable`. The Reactor uses weighted per-lane stepping quotas so protected, accept, and close work progresses immediately while reserving guaranteed per-turn progress for ordinary work and already-registered watches.
- **Full non-blocking lifecycle, options parity, 1-to-1 completion reservation, one-shot watches, and O(1) lock-free cancel**:
  - `submitConnect`, `submitConnectAddress`, `submitAcceptConnection`, `submitOpenStream`, `submitOpenUniStream`, `submitAcceptStream`, `submitRead`, `submitWrite`, `submitFinishWrite`, `submitResetWrite`, `submitStopRead`, `submitCloseStream`, `submitCloseConnection`, `submitWatchConnection`, `submitWatchStream`, `submitRevokePeer`, `submitAttachRelayHost`, `submitSyncRelayContacts`, `submitAttachRelayDialer`, `submitAttachRelayDialerInvite`, `submitOpenRelayInvite`, `submitCloseRelayInvite`, `submitOpenDirectPairingWindow`, `submitCloseDirectPairingWindow`, and `submitShutdown` enqueue bounded work onto the Reactor without blocking on synchronous command waits and return an endpoint- and generation-tagged `OpId` whose endpoint tag and slot generation never wrap silently (rejecting exhaustion with `error.ResourceExhausted`). On `Endpoint.deinit()`, any undrained completion payloads—including sensitive `RelayInviteOpened.claim_secret` buffers—are scrubbed and released cleanly.
  - `submitConnect(peer_id, alpn, AsyncConnectOptions)` and `submitConnectAddress(peer_addr, alpn, AsyncConnectAddressOptions)` take dedicated pointer-free option structs (`AsyncConnectOptions{ timeout_ms, candidates }` and `AsyncConnectAddressOptions{ timeout_ms }`) with no `CancelToken` pointer. They share the same candidate resolution, `relay_hint`, local Relay restriction precedence, dual-family zero-leak, and per-candidate expiry rules as the synchronous dialers: `AsyncConnectOptions.candidates` is cloned synchronously at submission time (zero caller lifetime dependency after `submitConnect` returns), and all asynchronous cancellation goes uniformly through `Endpoint.cancelOp(op_id)`.
  - **Bounded single-write semantics (`submitWrite`)**: A single `submitWrite(stream, data)` copies at most `min(data.len, 16 KiB)` into a bounded pooled chunk (short `<= 4 KiB` writes on `.control`/`.interactive` streams may draw from reserved `4 KiB` protected chunks within per-connection caps), respects lower stream and `StreamClass` queue ceilings (`Limits.max_queued_bytes_per_stream`, `Limits.max_queued_bytes`), and completes on the **first** underlying transport write progress, delivering `.stream_written = n` with `1 <= n <= min(data.len, 16 KiB)` (never `0` for a non-empty slice; short writes may commit partially and return the exact committed `n`). To transmit larger payloads, callers advance their slice offset by `n` and submit the next chunk until finished. Empty-slice `submitWrite(stream, "")` validates stream/connection state and delivers `.stream_written = 0` when active and writable (or the appropriate terminal error such as `StreamClosed`, `StreamReset`, `WrongDirection`, or `ConnectionLost`). A late `cancelOp(op_id)` arriving after transport commit never erases already-committed bytes (the completion reports `.stream_written = n`). Under transport `WANT_WRITE` backpressure, retries preserve the original `retry_len` and pinned `StreamClass` across concurrent `setClass` downgrades, while pre-commit `cancelOp`, `StreamReset`, or `ConnectionLost` release the pooled buffer and per-stream write serialization cleanly.
  - **One-shot non-consuming watches (`submitWatchConnection`, `submitWatchStream`)**: Applications should prefer terminal results on active I/O operations (`submitAcceptStream`, `submitRead`, `submitWrite`) whenever one is already pending. For genuinely idle handles without active operations, `submitWatchConnection(&conn)` and `submitWatchStream(&stream)` register a one-shot, non-consuming watch using the `ordinary` lane (never occupying the protected short-control pool) with 1-to-1 completion reservation, immediate state recheck on registration, exact-once settlement, and O(1) lock-free `cancelOp(op_id)` (`error.Canceled`).
    - `submitWatchConnection` settles with `.connection_watch: ConnectionWatchEvent` (`.closed_local`, `.connection_lost`, `.peer_revoked`, or `.endpoint_closed`).
    - `submitWatchStream` settles with `.stream_watch: StreamWatchEvent` (`.read_finished`, `.read_reset_remote`, `.write_stopped_remote`, `.closed_local`, `.connection_lost`, `.peer_revoked`, or `.endpoint_closed`) without ever consuming unread buffered bytes or stealing EOF from a subsequent `submitRead`.
    - **Upstream OpenSSL 3.6.3 directional watch boundaries**:
      - Remote `RESET_STREAM` is observed non-consumingly (`.read_reset_remote`) as soon as transport events arrive (zero data required).
      - Remote `STOP_SENDING` is observed non-consumingly (`.write_stopped_remote`) when the peer transmits `STOP_SENDING` (recall from §4.3 that an OpenSSL 3.6.3 peer emits `STOP_SENDING(0)` immediately on receive-only unidirectional streams or once a bidirectional stream's write half ends/closes).
      - Remote `FIN` (`.read_finished`) is detected non-consumingly when the receive side is already finished or when an empty `FIN` sits at the head of the receive buffer with zero pending unread bytes, leaving `eof = true` intact for a subsequent `submitRead`. When unread payload bytes precede a peer `FIN`, OpenSSL 3.6.3 does not expose the trailing `FIN` ahead of buffered bytes without reading them; the watch stays parked (preserving every unread byte untouched), fires `.read_finished` non-consumingly once `submitRead` drains those buffered bytes, and leaves `eof = true` intact for the next `submitRead`.
    - Once registered, an active watch delivers its terminal event reliably even if ordinary slots subsequently saturate.
  - `submitCloseStream` and `submitCloseConnection` transfer handle ownership into the dedicated `close` lane only upon returning `Ok(OpId)`. If submission returns `error.Busy`, `error.CapacityUnavailable`, or any other `SubmitError`, the caller retains handle ownership and must retry or close synchronously.
  - `submitAcceptConnection` binds the ALPN's registration generation at submission time, and `submitConnect`/`submitConnectAddress` bind the revocation sequence and reject revoked peers at submission time, so a concurrent `unregisterProtocol`/`registerProtocol` or `revokePeer`/`enrollPeer` before the Reactor's first step cannot revive pre-barrier operations.
  - Every accepted operation pre-reserves a 1-to-1 completion slot in the event ring across all disjoint lanes, and that slot is not reused until the host claims the completion in `drainEvents` (or `deinit` cleans up undrained resources). Terminal completions are never silently dropped.
  - `submitRevokePeer` uses no worker-pool budget and no ordinary/protected op slots, performs synchronous logical fencing before returning `Ok(OpId)` (returning `error.Busy` with zero partial fence if contended; once accepted, pre-revocation handles and already-queued read/open results are fenced even across immediate `enrollPeer`), and delivers its honest persistence outcome (`error{OutOfMemory}!void`) reliably.
  - When local stream quota permits opening a stream (`Limits.max_streams_per_connection`) and the underlying QUIC transport reports zero available local stream credit (`MAX_STREAMS` flow-control exhaustion), `submitOpenStream` parks non-blockingly on the Reactor and completes automatically once the peer grants `MAX_STREAMS` credit (or terminates on `cancelOp`, `PeerRevoked`, or `ConnectionLost`). Closed connections, allocation failures (`OutOfMemory`), or unexpected TLS/QUIC errors fail immediately rather than parking.
  - `Endpoint.cancelOp(op_id)` performs a strictly O(1), lock-free single-word atomic CAS plus coalescing Reactor wake without allocating any slot; cross-Endpoint and stale-generation handles are rejected atomically. See [RFC-0006](0006-endpoint-reactor.md) for the underlying Reactor execution model.

---

## 4. Stream Semantics and Directional Termination

### 4.1 Opening and Accepting Streams

- `Connection.openStream()` / `openStreamWithOptions(StreamOptions)` opens a bidirectional QUIC stream (default class `.interactive`).
- `Connection.openUniStream()` / `openUniStreamWithOptions(StreamOptions)` opens a send-only unidirectional QUIC stream.
- `Connection.acceptStream()` / `acceptStreamWithOptions(IoOptions)` accepts the next peer-initiated bidirectional or unidirectional stream.
- `Stream.id()` returns the QUIC stream ID; `Stream.isUnidirectional()` identifies unidirectional streams.

### 4.2 Reading and Writing

- `Stream.write(data)` / `writeWithOptions(data, IoOptions)` writes up to `data.len` bytes; `writeAll` / `writeAllWithOptions` writes the entire slice or returns an error.
- **Empty slice contract**: On an active, writable stream, `write("")` and `writeAll("")` return immediately (`0` / `void`) without waiting behind an in-flight backpressured write. On an active, readable stream, `read(&.{})` returns `0` immediately. Calling write on a peer-initiated unidirectional stream or read on a locally initiated unidirectional stream returns `error.WrongDirection`.
- `Stream.read(buf)` / `readWithOptions(buf, IoOptions)` returns `0` on orderly peer FIN (EOF) when the destination buffer is nonempty. A successful empty-buffer read returns `0` without establishing EOF. Any abrupt reset or connection failure returns an explicit error (`StreamReset`, `ConnectionLost`, etc.), never `0`.

### 4.3 Directional Termination and OpenSSL 3.6.3 Wire Behavior

| Method | Effect | Wire / Compatibility Notes |
| --- | --- | --- |
| `finishWrite()` | Signals orderly write completion (QUIC `FIN`) while leaving the read half open. | Idempotent after FIN; subsequent writes return `error.StreamClosed`. |
| `resetWrite(app_error_code)` | Abruptly aborts the write half with QUIC `RESET_STREAM(app_error_code)`. | `app_error_code` must be within the QUIC 62-bit integer range `[0, 2^62 - 1]`. |
| `stopRead(app_error_code)` | Stops local reading on the stream and signals peer stop-sending where supported. | **OpenSSL 3.6.3 note**: OpenSSL 3.6.3 does not expose a standalone `STOP_SENDING(code)` API for half-open bidirectional streams. The SDK immediately marks the local read half stopped (`StreamClosed` on future reads) and emits `STOP_SENDING(0)` when releasing the underlying QUIC stream object—immediately on unidirectional or write-finished streams, or once the write half finishes/closes on a bidirectional stream. |
| `reset(app_error_code)` | Compatibility helper aborting both directions. | Equivalent to aborting local write and read state without closing sibling streams. |
| `close()` | Releases local stream resources and accounting slots. | Must be called once on every opened or accepted `Stream`. |

---

## 5. `StreamClass` and Backpressure Isolation

`StreamClass` defines three local advisory classes: `.control`, `.interactive` (default), and `.bulk`. A stream's class is set at open time via `StreamOptions.class` and may be inspected (`Stream.class()`) or updated (`Stream.setClass(new_class)`) via lock-free, nonblocking atomic operations without acquiring transport locks. Calling `Stream.setClass` retires any remaining unclassified initial-read prefix allowance; subsequent writes observe the new class while any in-flight write retry keeps its pinned class until completion.

### 5.1 What `StreamClass` Guarantees—and What It Does Not

- **Local queue admission ceiling**: `StreamClass` partitions the endpoint's local `Limits.max_queued_bytes` admission threshold:
  - `.bulk` writes stop admitting new bytes at `max_queued_bytes - effectiveReservedNonBulkBytes()`.
  - `.interactive` writes stop admitting new bytes at `max_queued_bytes - effectiveReservedControlOnlyBytes()`.
  - `.control` writes (and transport packets) may use up to `100%` of `max_queued_bytes`.
- **No wire priority and no starvation immunity**: `StreamClass` confers no QUIC wire scheduling priority. Under sustained contention, `.control` traffic can occupy the full global queue budget.
- **In-flight write stability**: If `setClass` lowers a stream's class while a write is already retrying under backpressure, that in-flight write keeps its originally committed class until it finishes so its pending retry size cannot exceed the new ceiling and deadlock; subsequent writes use the new class.
- **Stalled bulk reader isolation requires a separate `Connection`**: Because QUIC shares a single connection-level flow-control window across all streams on a connection, a stalled reader on a `.bulk` stream can eventually exhaust the connection-wide window and pause `.interactive` or `.control` streams on that **same** connection until the bulk stream drains. Applications that require interactive traffic to stay unblocked while bulk readers stall **must** open a dedicated `Connection` for bulk transfers (same peer and ALPN are supported).

---

## 6. Finite Resource Limits and Accounting

Every `Endpoint` validates `Config.limits` at startup (returning `error.InvalidLimits` on invalid configurations) and tracks live usage in `Endpoint.budgetSnapshot()`.

### 6.1 Default `Limits`

| Field | Default | Validation Rule |
| --- | --- | --- |
| `max_tracked_memory` | `16 MiB` | `>= 4096` |
| `max_connections` | `64` | `>= 1` |
| `max_connections_per_peer` | `8` | `1 ..= max_connections` |
| `max_handshakes` | `32` | `>= 1` |
| `max_handshakes_per_peer` | `4` | `1 ..= max_handshakes` |
| `max_total_streams` | `512` | `>= 1` |
| `max_streams_per_connection` | `64` | `1 ..= max_total_streams` |
| `max_queued_bytes` | `4 MiB` | `>= 1` |
| `max_queued_bytes_per_stream` | `256 KiB` | `1 ..= max_queued_bytes` |
| `reserved_control_bytes` | `null` (`min(max_queued_bytes / 4, max_queued_bytes_per_stream)`) | `< max_queued_bytes` when non-null |
| `max_workers` | `8` | `>= 1` |
| `max_timers` | `128` | `>= 1` |
| `dial_timeout_ms` | `5,000 ms` | `>= 1` |
| `drain_timeout_ms` | `1,000 ms` | `>= 1` |
| `admission_timeout_ms` | `2,000 ms` | `>= 1` |

### 6.2 Accounting Scope

`BudgetSnapshot` reports current and peak counters for `tracked_memory_bytes`, `allocation_count`, `connections`, `handshakes`, `streams`, `queued_bytes`, `workers`, and `active_timers`.

**Explicit accounting boundary**: `tracked_memory_bytes` accounts for all Zig SDK heap allocations made through the endpoint allocator. Kernel UDP socket buffers and OpenSSL C library internal allocations (`CRYPTO_malloc`) are outside `tracked_memory_bytes` and should be monitored via OS process RSS/FD telemetry in long-running services.

---

## 7. Error Sets and Recovery Semantics

The SDK defines seven public error sets: `InitError`, `ConnectError`, `AcceptError`, `StreamOpenError`, `StreamAcceptError`, `StreamReadError`, and `StreamWriteError`.

| Error | Error Sets | Retryable? | Recommended Application Action |
| --- | --- | --- | --- |
| `DeadlineExceeded` | `Connect`, `Accept`, `StreamAccept`, `StreamRead`, `StreamWrite` | Yes (at app discretion) | Operation timed out; decide whether to retry, degrade, or cancel. |
| `Canceled` | `Connect`, `Accept`, `StreamAccept`, `StreamRead`, `StreamWrite` | Only if caller restarts work | Explicit `CancelToken` or `std.Io` cancellation observed. |
| `ResourceExhausted` | `Init`, `Connect`, `StreamOpen`, `StreamWrite` | Transient (with backoff) | Endpoint `Limits` ceiling reached; shed load, close idle handles, or retry after drain. |
| `ConnectionLost` | `Connect`, `StreamOpen`, `StreamAccept`, `StreamRead`, `StreamWrite` | Open a **new** connection | Transport failed; unacknowledged writes were **not** replayed. Reconcile app state before re-dialing. |
| `StreamReset` | `StreamRead`, `StreamWrite` | Open a **new** stream | Peer abruptly reset this stream; sibling streams on the connection may still be healthy. |
| `StreamClosed` | `StreamRead`, `StreamWrite` | No | Local half was already finished, stopped, or closed. |
| `WrongDirection` | `StreamRead`, `StreamWrite` | No (bug) | Read attempted on send-only uni stream, or write attempted on receive-only uni stream. |
| `NoRoute` | `Connect` | Retry after locator refresh | No usable/unexpired direct candidate or Relay route available. |
| `PeerRevoked` | `Connect`, `StreamOpen`, `StreamAccept`, `StreamRead`, `StreamWrite` | No (until explicit re-enroll) | Local trust policy revoked the peer ([RFC-0002](0002-addressing-and-pairing.md#42-peer-trust-state-machine)). |
| `IdentityMismatch` | `Connect` | No | Remote TLS leaf `PeerId` did not match the dialed `PeerId`. |
| `CertificateInvalid` | `Connect` | No | Peer certificate failed Ed25519 self-signature or profile verification. |
| `ProtocolMismatch` / `AdmissionDenied` | `Connect` | No | Remote listener did not offer the ALPN or its `AdmissionFn` denied access (`AdmissionDenied` is best-effort; late denials may surface as `ConnectionLost` after handshake—see §3.2). |
| `ProtocolNotRegistered` | `Accept` | No (until re-registered) | ALPN was never registered or was unregistered concurrently. |
| `ConnectionClosed` / `EndpointClosed` | Multiple | No | Local handle was closed or endpoint shut down. |
| `InvalidAlpn` / `InvalidLimits` / `InvalidPathPolicy` | `Init`, `Connect`, `Accept` | No (bug) | Fix configuration, ALPN syntax, or `PathPolicy` combination before retrying. |
| `UnsupportedPathPolicy` | `Init` | No | Requested `PathPolicy` capability (such as strict OS interface pinning on targets without kernel support) is unsupported on this platform. |
| `InterfaceNotFound` | `Init`, `Connect`, Relay attach/reconnect | Retry after interface returns | Configured `PathPolicy.required_interface` does not exist or disappeared; the SDK fails closed without falling back to the OS default route. |
| `InterfacePinDenied` | `Init`, `Connect`, Relay attach/reconnect | No (check privileges/OS policy) | OS refused socket interface pinning (`EPERM`/`EACCES`); fails closed without falling back to unpinned egress. |
| `PathPolicyDenied` | Relay/Path control, `negotiateIce` | No | Action violates the endpoint's configured `PathPolicy` (for example, direct path selection or ICE on a Relay-only endpoint, ICE when `required_interface != null`, or Relay attachment when `allow_relay = false`). |
| `UnsupportedCapability` | `attachRelayHost`, `attachRelayDialer`, `attachRelayDialerInvite`, `submitAttachRelayHost`, `submitAttachRelayDialer`, `submitAttachRelayDialerInvite`, `submitProbeConnection` | No (enable feature / upgrade peer) | Target Relay does not advertise required managed/invite capabilities or omitted a matching `X-Octoii-Relay-Scope` confirmation, or `submitProbeConnection` was called on an endpoint with `Config.enable_direct_probe = false`; fails closed without downgrade. |
| `InvalidOptions` | `submitProbeConnection` | No (bug) | Probe option budgets (`local_wait_ms`, `response_budget_ms`) violated valid non-zero bounds. |
| `ConflictingProbeOptions` | `OpResult.err` (async completion of `submitProbeConnection`) | Retry after active round settles or match active options | Evaluated on the single-writer Reactor when a probe submission's options differ from an active non-expired round on the same physical connection; delivered asynchronously via `OpResult.err` rather than synchronously at submit time. |
| `InvalidRevision` / `StaleRevision` / `ConflictingRevision` / `QuotaExceeded` / `InvalidContact` / `SyncInProgress` / `RelayNotAttached` | `syncRelayContacts`, `submitSyncRelayContacts` | Reconcile with a strictly newer valid snapshot | Managed Host contact snapshot violated revision monotonicity, content immutability, operator quota, contact validity (no duplicates or self), concurrency, or attachment state. |
| `InvalidInviteTtl` / `InvalidInviteId` / `InviteConflict` / `InviteNotFound` / `InviteExpired` / `PeerNotRevoked` | `openRelayInvite`, `closeRelayInvite`, `submitOpenRelayInvite`, `submitCloseRelayInvite`, `openDirectPairingWindow`, `closeDirectPairingWindow`, `submitOpenDirectPairingWindow`, `submitCloseDirectPairingWindow` | Re-issue fresh invite or window if needed | Pairing/repair window TTL out of bounds, invalid or closed window/invite ID, conflict/quota rejection, conservative expiry (`now >= expires_at`), or targeted repair requested for a peer that is not currently revoked. Durable approval and revocation persistence belong strictly to the application, not the SDK. |
| `OutOfMemory` / `OpenSslError` / `ConcurrencyUnavailable` | `Init`, `Connect`, `StreamOpen` | Bounded retry / alert | Allocation, TLS backend, or worker-pool exhaustion. |

Additional scoped error sets: `SubmitError` governs non-blocking `submit*` calls and distinguishes momentary lock contention (`error.Busy`, unlock wake armed), temporary pool/slot saturation (`error.CapacityUnavailable`, capacity-return wake atomically armed and rechecked before returning, leaving handles with the caller), and hard configuration/allocation refusal (`error.ResourceExhausted` / `error.OutOfMemory`, requiring demand or configuration change). `SubmitProbeError` extends `SubmitError` with `InvalidOptions` and `UnsupportedCapability` for `Endpoint.submitProbeConnection`. `PeerAddress` exposes `AddressError`, `AddError`, `ValidateError`, `EncodeError`, and `DecodeError` directly on `PeerAddress`.

---

## 8. Public Surface Boundaries and `0.1.0` to `0.2.0` Migration Guide

### 8.1 Stable vs. Explicitly Unstable Surfaces

- **Core top-level exports**: `Identity`, `PeerId`, `AddressCandidate`, `CandidateOrigin`, `PeerAddress` (with its error sets), `DirectEndpoint`, `RelayHint`, `Endpoint`, `Connection`, `Stream`, `Limits`, `BudgetSnapshot`, `StreamClass`, `Runtime`, `CancelToken`, `Config`, `ProtocolConfig`, `AllowedOrigin`, `ConnectionOrigin`, `AdmissionInfo`, `AdmissionFn`, `AdmissionDecision`, `ConnectionHandlerFn`, `DirectPairingWindowOptions`, `DirectPairingWindowOpened`, `ConnectionProbeOptions`, `ConnectionProbeOutcome`, `ConnectionProbeResult`, `SubmitProbeError`, `ConnectOptions`, `StreamOptions`, `IoOptions`, `AsyncConnectOptions`, `AsyncConnectAddressOptions`, `HostWaker`, `OpId`, `DrainResult`, `EventBuffer`, `EndpointEvent`, `ConnectionWatchEvent`, `StreamWatchEvent`, `OpResult`, `SubmitError`, and the seven synchronous error sets.
- **Experimental transport exports**: `PathPolicy`, `RelayConfig`, `RelayBinding`, `RelayPeer`, `RelayRole`, `RelayStatus`, `ManagedContactStatus`, `RelayContactFailure`, `RelayContactsSyncResult`, `RelayInviteOptions`, `RelayInviteOpened`, `AsyncRelayOpOptions`, `ReconnectPolicy`, `PathKind`, `PathStatus`, `AutoPathConfig`, `IceConfig`, `IceLoopbackFamily`, `IcePrefix`, and `IceStunConfig`. Draft protocol selection (`RelayProtocol` and `RelayConfig.protocol`) was removed in `0.3.0`; the SDK negotiates `octoii-relay.v1` and `octoii-relay-control.v1` exclusively without compatibility shims or downgrade branches.
- **Explicitly unstable diagnostics (`unstable_diagnostics`)**: `EngineWakeStats`, `ScheduleSnapshot`, `scheduleSnapshot`, and `resetScheduleStats` live under `octoii_net.unstable_diagnostics`. They exist for benchmarks and scheduling regression telemetry and may change without notice across minor releases.

### 8.2 Breaking Changes from `0.1.0` to `0.2.0`

`0.2.0` is **not** source-compatible with `0.1.0`. Applications upgrading from `0.1.0` should apply the following targeted updates:

1. **Mutable `CancelToken` pointer on synchronous options**: `ConnectOptions.cancel` and `IoOptions.cancel` changed from `?*const CancelToken` (`0.1.0`) to `?*CancelToken` (`0.2.0`) so each token owns isolated per-token synchronization state. Pass a mutable `*CancelToken` pointer for synchronous calls, and keep the token alive until the call returns.
2. **Removed raw OpenSSL bindings, `Config.cert_spec`, and legacy submodule re-exports**: The top-level `octoii_net` module no longer re-exports raw `openssl` C bindings or legacy internal submodules (`endpoint`, `budget`, `identity`, `relay_client`, `peer_address`), and `Config.cert_spec` has been removed. Import public types directly from `octoii_net`, and reference address codec errors via `PeerAddress.AddressError`, `PeerAddress.AddError`, `PeerAddress.ValidateError`, `PeerAddress.EncodeError`, and `PeerAddress.DecodeError`.
3. **Relocated Reactor scheduling diagnostics**: `EngineWakeStats`, `ScheduleSnapshot`, `Endpoint.scheduleSnapshot`, and `Endpoint.resetScheduleStats` moved to `octoii_net.unstable_diagnostics`.
4. **Removed internal helper methods from `Connection` and `Stream`**: Internal write-retry, SSL-teardown, and ICE negotiation helpers are no longer public methods on `Connection` or `Stream`.
5. **Single-loop async API contract**: Async dialing uses dedicated pointer-free `AsyncConnectOptions` and `AsyncConnectAddressOptions` with uniform `Endpoint.cancelOp(op_id)` cancellation, and `Endpoint.submitWrite` performs a single bounded write (`1 <= n <= min(data.len, 16 KiB)`) per completion so callers loop by advancing their offset by `n`.
6. **Transport handshake vs. service admission readiness**: Do not treat a successful `connect*` / `.connected` result as proof of application admission, and do not assert a fixed `error.AdmissionDenied` vs. `error.ConnectionLost` race on denied peers (see §3.2).
7. **Documentation layout**: The `0.1.0` single-file API reference has been superseded by the root `README`, the `ROADMAP`, and the RFC collection shipped inside the Zig package.

### 8.3 Breaking Changes from `0.5.0` to `0.6.1`

With zero compatibility shims or legacy callback aliases, `0.6.1` updates the following public contracts in place:

1. **`AdmissionFn` signature takes `AdmissionInfo`**: `AdmissionFn` changed from `fn (?*anyopaque, PeerId, []const u8) AdmissionDecision` to `fn (?*anyopaque, AdmissionInfo) AdmissionDecision`, delivering `info.peer_id`, `info.alpn`, and trusted immutable `info.origin: ConnectionOrigin` with zero secrets.
2. **Entry origin enforcement on `ProtocolConfig`**: `ProtocolConfig.allowed_origin: AllowedOrigin` (default `.any`) restricts inbound ALPN admission to `.direct_only`, `.direct_window_only`, `.relay_only`, or `.relay_invite_only` before `AdmissionFn` runs and re-checks at publication and delivery.
3. **New `OpResult` variants and `DrainResult.status_changed`**: Exhaustive switches on `OpResult` must handle `.direct_window_opened` and `.direct_window_closed`. `DrainResult` adds `status_changed: bool` for coalesced non-blocking status observation via `Endpoint.tryRelayStatus`, `Endpoint.statusVersion`, and `Connection.tryPathStatus`.

### 8.4 Coalesced Direct Connection Probing Contract (`0.6.2`)

`0.6.2` adds opt-in, one-shot, coalesced health probing for established ordinary Direct connections on the unified M2 event pipeline:

1. **Explicit opt-in (`Config.enable_direct_probe`)**: Defaults to `false`. When disabled, the endpoint emits no TLS capability extension, runs no probe responder, transmits zero probe packets, allocates zero demux slots, adds zero Reactor wakeups, and fails `Endpoint.submitProbeConnection` synchronously with `error.UnsupportedCapability` without taking handle ownership.
2. **Public types and unified M2 completion**: `Endpoint.submitProbeConnection(&conn, opts)` validates `ConnectionProbeOptions` (`local_wait_ms`, `response_budget_ms`) and returns an `OpId` or `SubmitProbeError`. Every admitted operation settles **exactly once** through `HostWaker`, `drainEvents`, and `rearmHostWaker` as either `OpResult.connection_probed` (`ConnectionProbeResult{ outcome, rtt_ns, path_gen, revocation_epoch }`) or `OpResult.err`. Failed submissions never take ownership and never emit completions.
3. **Coalescing, conflict evaluation, and expiry ordering**: Concurrent callers targeting the same physical connection with identical `ConnectionProbeOptions` coalesce onto one bounded challenge and one tracked timer. Conflicting options against an active, non-expired round are evaluated on the single-writer Reactor and settle asynchronously via `OpResult.err` with `error.ConflictingProbeOptions` (callers must handle this on completion rather than assuming synchronous submission failure). If the active round has already expired at the current instant, the Reactor settles the expired round first before evaluating and admitting the incoming submission.
4. **Outcomes and terminal semantics**: `ConnectionProbeOutcome` distinguishes `.reachable`, `.recovered` (first authenticated success after `.suspect`), `.suspect` (local send confirmed, peer response budget elapsed without an authenticated reply), `.unsupported_or_unknown` (non-Direct connection or peer did not confirm bidirectional capability; zero packets sent, never `.suspect`), `.local_deferred` (transient local send backlog exhausted `local_wait_ms` before transmission), `.local_send_failed` (non-transient local transport error before transmission), and `.invalidated` (`networkChanged()` changed the network generation during a probe or before the host claimed its completion). When a queued result becomes stale, the host receives `.invalidated` with the original generation and no RTT. The dialing endpoint can initiate immediately. Until the first authenticated request binds the return address on an accepted connection, a listener-initiated check completes with `.local_send_failed` and sends no datagram. Suspicion and local send outcomes never close, migrate, or revoke the connection. Independent `cancelOp(op_id)` settles only that waiter with `OpResult.err == error.Canceled` without disturbing sibling waiters on the shared round. Local close, transport loss, peer revocation, and endpoint shutdown settle in-flight probes with the existing terminal errors (`ConnectionClosed`, `ConnectionLost`, `PeerRevoked`, `EndpointClosed`), and any queued-but-undrained `.connection_probed` completion for a revoked peer is scrubbed to `error.PeerRevoked` before delivery. Bounded ordinary-lane admission preserves interactive stream and close progress under low capacity.
5. **Source migration and matched upgrades**: Update exhaustive `OpResult` switches to handle `.connection_probed`. Maintain matched upgrades across both ends when enabling `enable_direct_probe`; Octoii Net carries no legacy compatibility layers or downgrade paths.
