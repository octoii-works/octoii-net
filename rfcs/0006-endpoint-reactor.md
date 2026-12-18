# RFC-0006: Per-Endpoint Single-Reactor Execution Model

- **RFC**: 0006
- **Status**: Active
- **Applies To**: `octoii_net` Zig SDK core scheduling, synchronous and single-loop host integration, cancellation, callback isolation, and path/transport unification

---

## 1. Decision Summary

Each `Endpoint` is driven by **one logical Reactor** executed by a single active driver at a time:

- **Not a process-global singleton**: Separate `Endpoint` instances remain isolated in fate, resource `Limits`, identity, and shutdown lifecycle.
- **Not per-connection or per-stream threads**: A single per-Endpoint executor uniformly drives all transport directions (inbound listener and outbound dialers), all address families (IPv4 and IPv6), all QUIC connections and streams, path state machines, control wakeups, and the nearest true monotonic deadline.
- **No dual legacy engine**: Breaking Zig SDK structural changes are permitted where necessary; consumers migrate directly onto the unified Reactor rather than preserving a legacy fixed-interval polling engine alongside it.
- **Preserved protocol and trust invariants**: All verified Ed25519 `PeerId` leaf pinning, `PeerAddress` validation, revocation tombstone/generation semantics, finite `Limits`, `octoii-relay.v1` wire rules, and opt-in `libjuice` ICE fail-closed checks remain intact with full regression rigor.

---

## 2. Single-Writer State Ownership

Within an `Endpoint`, all mutable transport and QUIC state—UDP sockets, QUIC listener/client domains, pending handshakes, active connections, stream state machines, path timers, and outbound datagram queues—has a **single writer**: the Endpoint's Reactor executor.

### 2.1 Why Single-Writer Eliminates Polling and Contention

Previously, separate inbound and outbound loops competed over coarse mutexes and slept on fixed `2 ms`–`20 ms` intervals, causing:

- Hundreds of empty wakeups per second on idle endpoints even when QUIC reported timers well beyond `20 ms` or infinite idle time.
- Extra background threads per direction and address family.
- Spurious timeout wakeups in synchronous callers waiting on condition variables.
- Head-of-line stalls when slow user callbacks fell back inline onto a transport loop.

Under the single-Reactor model, the executor performs one deterministic cycle:

1. **Wait in the OS multiplexer** on the exact set of active endpoint descriptors (listener UDP socket, outbound IPv4/IPv6 UDP sockets, and any active steady-state Relay WSS TCP socket with read and conditional write interest) plus one coalescing **control wake signal**, with timeout set strictly to the **nearest true monotonic deadline** across all active QUIC domains, ephemeral Relay listeners, liveness probes, WSS ping/backpressure timers, handshakes, and path checks (`infinite` kernel sleep when no deadline is armed). Fixed-interval polling sleeps are prohibited.
2. **Drain control submissions and ready sockets** in bounded per-turn batches (fairness cap) using non-blocking socket I/O so no single burst starves timers, cancellations, or sibling sockets.
3. **Advance QUIC state and timers** across inbound and outbound domains in round-robin order, flushing pending datagrams immediately.
4. **Dispatch blocking side effects off-Reactor** to bounded worker tasks (Section 4) and publish ready notifications to host waiters or single-loop event consumers.
5. **Recompute the nearest true deadline** (including any newly armed handshake, stream, or keepalive deadlines) before re-entering the OS wait.

---

## 3. Shared Operations for Sync and Single-Loop Hosts

Both synchronous callers (`Endpoint.connect`, `acceptConnection`, `openStream`, `read`, `write`, `finishWrite`, `resetWrite`, `stopRead`) and single-loop asynchronous hosts operate on the **same underlying Reactor state machine**:

| Operation Class | Reactor Execution | Sync Host Behavior | Event-Loop Host Behavior |
| --- | --- | --- | --- |
| Connection/stream I/O (`openStream`, `write`, `read`, half-close) | Executed and advanced exclusively by the single Reactor writer under finite `Limits` and bounded per-turn command batching. | Submits a stack-allocated synchronous command to the Reactor or awaits completion on a per-operation waiter woken directly by the Reactor (zero periodic polling). | Submits a non-blocking operation onto a bounded slot table (never blocking on synchronous command waits) and drains batched completions after `HostWaker` notification. |
| Lifecycle (`enrollPeer`, `updatePeerCandidates`, `revokePeer`, `registerProtocol`, `unregisterProtocol`, `shutdown`) | Control state updated atomically; QUIC teardown executes on the Reactor thread, while blocking third-party cleanup (such as joining ICE background threads) runs strictly off-Reactor. | Returns synchronously with deterministic result (`revokePeer` remains `error{OutOfMemory}!void`). | Non-blocking command submission with reserved lifecycle event slots so terminal results (`revokePeer`, `shutdown`) are never dropped by data backpressure. |
| Wakeup integration | Single SDK-driven Reactor per `Endpoint` with one coalescing control wake descriptor. | Endpoint-owned Reactor task blocks in the OS multiplexer. | Host registers a non-blocking `HostWaker` callback, sleeps in its own OS loop (`kqueue`/`epoll`), drains up to a caller-chosen batch budget via `drainEvents`, and relies on atomic coalesced rearm (no host polling and no host-driven OpenSSL timer loop). |

### 3.1 Cross-Thread Ownership Rules

- `Endpoint`, `Connection`, and `Stream` handles remain safe for concurrent calls from host threads.
- Host threads **never** execute QUIC packet receive loops or hold Reactor transport locks while waiting on slow application callbacks, DNS, or blocking OS calls.
- Shutdown (`Endpoint.shutdown()`) sets the atomic closing state, fires the coalescing control wake signal to interrupt the OS multiplexer immediately, drains bounded workers within `Limits.drain_timeout_ms`, and completes teardown without spinning.

---

## 4. Callback Isolation, Fairness, and Linearization

### 4.1 Strict Worker Isolation for Blocking Callbacks (No Inline Fallback)

- Slow `AdmissionFn`, user `ConnectionHandlerFn`, and any blocking external library calls must execute **only** inside bounded worker tasks governed by `Limits.max_workers`.
- **No inline fallback**: When the worker budget (`Limits.max_workers`) is exhausted, the Reactor **must never** execute `AdmissionFn` or `ConnectionHandlerFn` inline on the Reactor thread. Instead, the Reactor fails closed immediately (rejecting/closing the incoming connection cleanly and releasing handshake accounting) so already-established streams, timers, and cancellations continue unimpeded.
- **Generational reclamation of late results**: Every offloaded admission or handler task captures the monotonic protocol registration generation, revocation generation, and endpoint closing state. If a callback finishes after `unregisterProtocol`, `revokePeer`, `admission_timeout_ms`, or `shutdown`, its result is discarded safely and all reserved slots and QUIC objects are reclaimed without reviving stale trust or corrupting newer generations.

### 4.2 Cancellation Semantics: Synchronous `CancelToken` vs. Asynchronous `cancelOp`

The SDK distinguishes synchronous and asynchronous cancellation honestly:

- **Synchronous `CancelToken.cancel()` (per-token isolated, not lock-free on the same token)**:
  - Calling `CancelToken.cancel()` **never** acquires Endpoint, listener, client-engine, or Reactor transport locks, and distinct `CancelToken` instances share no global bucket lock.
  - However, `CancelToken.cancel()` does acquire that specific token's own mutex and iterates waiters registered on that same token. Callers sharing one `CancelToken` across many synchronous blocked operations therefore incur O(waiters-on-token) work on that token.
- **Asynchronous `cancelOp` (strictly O(1) and lock-free)**:
  - Asynchronous operations are assigned non-wrapping endpoint- and generation-tagged slots (`OpId`) in a bounded per-Endpoint table whose per-slot generation and state live in one 64-bit atomic word.
  - Calling `cancelOp` performs only an endpoint-tag/bounds check, a single-word atomic CAS `(gen, active) -> (gen, canceled)`, and a coalescing Reactor wake—acquiring zero mutexes, scanning zero waiter lists, and preventing ABA corruption across slot recycling or cross-Endpoint handles. The Reactor drains canceled slots in bounded per-turn batches and emits terminal canceled completions through the 1-to-1 pre-reserved event ring.
- In both paths, canceled operations observe `error.Canceled` deterministically on the next wake without waiting for any periodic timer tick.

### 4.3 Linearization of Revocation, Cancellation, and Protocol Unregistration

All trust and control mutations linearize against monotonic counters:

1. **Revocation (`revokePeer`)**: Advances `revocation_seq`, marks active peer tombstones and in-flight operation trackers, signals the Reactor to tear down active connections/routes immediately, and wakes blocked waiters. Stale handshakes or delayed admissions started before `revocation_seq` cannot publish even after a later `enrollPeer`.
2. **Protocol unregistration (`unregisterProtocol`)**: Advances the ALPN's generation, detaches queued connections from prior generations, wakes waiting `acceptConnection` callers with `error.ProtocolNotRegistered`, and fences late admission workers.
3. **Active stream-open, buffer-pool, and slot-lane fairness**: Stream creation (`max_streams_per_connection`, `max_total_streams`), queued-byte admission (`StreamClass` ceilings within `max_queued_bytes`), the shared buffer pool's ordinary/protected partitions (with single-lock owner reservation, lock-free pointer publication, non-blocking OOM rollback wakeups, and per-owner anti-self-excitation), and disjoint 1-to-1 operation lanes (`ordinary`, `protected`, `acceptConnection`, `acceptStream`, `close`, `revoke`, `shutdown`) are enforced inside existing `Limits`. Weighted per-turn Reactor stepping reserves guaranteed progress for ordinary work and already-registered watches while keeping admission, cumulative 4 KiB initial reads, short control/interactive operations, and handle closes responsive under saturation.
4. **Fairness under load**: Round-robin scheduling across pending handshakes, connections, lanes, and directions plus bounded per-turn socket receive batches ensure that sustained bulk transfers, command bursts, long-lived `acceptConnection` pools, or slow admissions cannot starve sibling ready streams, timer expirations, cancellations, or closes.

---

## 5. Reactor Integration and API Impact in 0.2.0

Version 0.2.0 uses one reactor for all three integration stages.

1. **Phase 1 — Unified Direct Reactor (Implemented on main)**: Direct inbound listener and outbound IPv4/IPv6 client domains run in one per-Endpoint Reactor with multi-socket + control + exact nearest-deadline OS waits, strict non-fallback worker isolation for callbacks, and per-token synchronous `CancelToken` isolation.
2. **Phase 2 — Single-Writer QUIC Ownership & SDK-Driven Event-Loop Host API (Implemented on main)**:
   - All Direct QUIC and TLS state mutations execute exclusively on the per-Endpoint Reactor thread via a bounded per-turn command drain, enforced in `Debug` and `ReleaseSafe` builds by a phase-aware writer guard distinguishing pre-init, active Reactor ownership, and post-stop teardown.
   - Blocking third-party ICE teardown (`juice_destroy`) is scheduled strictly off-Reactor after an atomic callback barrier.
   - Single-loop hosts integrate via the SDK-driven non-blocking surface on `Endpoint`: offline setup/teardown barriers (`setHostWaker` eagerly initializing async state and the Reactor on install, and enforcing a strict callback completion barrier on unregister/replace), and bounded, retryable, wakeable hot-loop steps (`drainEvents` separating `has_more` ready work from `contended` unlock-wake armed and reporting coalesced `status_changed`, `rearmHostWaker` returning safe-to-sleep only when the ring is empty with no pending retry wake or pending status change, bounded lock-free status snapshots via `Endpoint.tryRelayStatus`, `Endpoint.statusVersion`, `Connection.tryPathStatus`, and immutable `Connection.origin` published via atomic sequence boxes with coalesced `HostWaker` triggers flushed strictly outside SDK locks, lock-free `releaseEventBuffer` / slot release / deferred handle close / final reference handoff / `Stream.setClass` / `Connection.isClosed`, zero-spawn Reactor-driven `submitShutdown`, O(1) lock-free `cancelOp`, bounded single-write `submitWrite` returning exact committed progress `1 <= n <= min(data.len, 16 KiB)`, one-shot non-consuming `submitWatchConnection` and `submitWatchStream`, and `submit*` distinguishing `error.Busy` lock contention, `error.CapacityUnavailable` temporary pool/slot saturation with atomic capacity-return wakeup, and hard `ResourceExhausted`/`OutOfMemory` refusals while leaving handle ownership untouched on rejection). Every accepted operation pre-reserves a 1-to-1 completion slot across disjoint `ordinary`, `protected`, `acceptConnection`, `acceptStream`, `close`, `revoke`, and `shutdown` lanes, binds protocol/revocation generation at submission time, shares full candidate/Relay-hint/expiry parity across sync and pointer-free async dial options (`AsyncConnectOptions` / `AsyncConnectAddressOptions`) with uniform `cancelOp` cancellation, distinguishes genuine remote QUIC `MAX_STREAMS` credit exhaustion from connection-close/OOM/TLS errors, and is verified by an independent both-ends single-loop `kqueue`/`epoll` consumer. A host-driven dual execution mode is intentionally deferred so hosts never drive OpenSSL timers directly.
3. **Phase 3 — Steady-State Relay and ICE Unification (Implemented on main)**:
   - Steady-state `octoii-relay.v1` (including stable listeners, dynamic ephemeral routes, liveness probes, `0x04` route invalidation, and `networkChanged` WebSocket pings) executes directly inside the single per-Endpoint Reactor via non-blocking TLS/WebSocket I/O (`O_NONBLOCK` / `FIONBIO`, `TCP_NODELAY`, `SO_NOSIGPIPE`/`MSG_NOSIGNAL`, bounded per-turn RX/TX batches counting data and control frames alike, conditional `POLLIN`/`POLLOUT` backpressure with a hard in-memory TLS write ceiling and zero busy-spin on partial WebSocket headers or TLS `WANT_READ`/`WANT_WRITE`, and immediate continuation only when actionable coalesced TLS/WebSocket input remains buffered). No dedicated steady-state Relay pump thread or separate Relay wake descriptor is allocated (`active_workers == 1` in steady state).
   - Blocking initial WSS TCP/TLS/HTTP upgrade handshakes and reconnect backoff execute strictly off-Reactor on short-lived bounded worker tasks that release their worker and timer budgets immediately upon handing the registered session to the Reactor.
   - Optional `libjuice` ICE receive and state-change callbacks wake the Reactor directly via its lock-free coalescing wake signal, ICE carrier packets and path probes drain inline ahead of QUIC event stepping on the same turn, and blocking `juice_destroy` teardown remains isolated strictly off-Reactor.

Where public Zig SDK signatures evolve, [RFC-0003](0003-zig-sdk-contract.md) and [README.md](../README.md) are updated in lockstep and in-repo consumers are migrated directly.

---

## 6. Quantitative Acceptance Thresholds

Every phase is measured serially against the pre-refactor baseline on real QUIC traffic (never by relaxing existing regression assertions):

| Dimension | Pre-Refactor Direct Baseline (2s Idle / 100×1KiB Active) | Target Gate |
| --- | --- | --- |
| **Idle empty wakeups (no waiters)** | ~96–98 empty turns per loop in 2s (`20 ms` cap); ~0.8% CPU | **0** spurious fixed-interval empty turns; OS wait honors true nearest deadline or infinite sleep; near-zero idle CPU. |
| **Idle sync-waiter timeouts** | ~936 spurious timeouts in 2s (`sync_cancel_wake` ~6 ms); ~2.2% CPU | **0** periodic sync-waiter timeouts while idle; sub-millisecond median cancel wakeup. |
| **Executor & FD footprint** | Separate threads per direction/family (listener + v4 + v6 client) | **1** Reactor executor per Endpoint serving both inbound and outbound IPv4/IPv6; zero FD/thread leaks after `deinit()`. |
| **Isolation under slow admission / bulk / command burst** | Slow admission could fall back inline under worker exhaustion | Sibling ready streams, cancellations, and timers progress cleanly with bounded latency; full worker quota fails closed without stalling Reactor. |
| **Active RTT & throughput** | Direct 1 KiB echo: `p50` ~184 µs, `p95` ~386 µs, `p99` ~562 µs | Active `p50`/`p95`/`p99` RTT and sustained throughput match or improve on baseline without regression. |
| **Existing regressions & cross-platform hygiene** | Full unit, Relay race, pairing, ICE, consumer, and release checks | 100% pass rate retained with unchanged assertion strength. |
