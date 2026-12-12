# RFC 0004 · Embedding and resource ownership

**Status** — Draft for review. This contract covers local SDK behavior.
It adds no wire fields or negotiation to [RFC 0001](0001-endpoints-and-connections.md).

## 1. Application boundary

An application can run its own endpoint in process without a system daemon,
an account or a relay. Two applications on one device may run independent
endpoints with different keys, trust policies and limits. A peer ID identifies
a communication key. Applications that need a stable device identifier own
its mapping to enrolled keys and approve any replacement under
[RFC 0003](0003-device-trust.md).

A host may share one endpoint among services in the same process when they
share its identity and resource budget. Register a handler and admission
policy for each ALPN. Approval for one service grants no access to another.
Use separate endpoints when services require independent identities or budgets.

## 2. Ownership and shutdown

The ordinary constructor takes application configuration. The endpoint owns
the runtime resources it creates. An advanced constructor may borrow execution
and allocation facilities from the host. Both modes enforce the same trust,
flow control, cancellation and resource limits.

- Failed initialization releases all resources acquired by that attempt.
  Borrowed facilities remain usable by the host.
- The endpoint owns connections and each connection owns its streams.
  Closing a parent invalidates its children and wakes pending operations.
  Applications close children first for orderly completion.
- Shutdown stops admission and new work, cancels outstanding operations and
  waits for endpoint tasks and callbacks to finish before releasing their
  resources. No callback or access to borrowed facilities may occur after
  teardown returns. The host keeps those facilities available and progressing
  until then. A callback must return before its host joins the endpoint.
- Cancellation releases pending work even if the peer never responds.
  Graceful draining has a finite deadline. Teardown cannot depend on a
  remote acknowledgment.

## 3. Buffers and pressure

The basic stream API reads into a caller-provided buffer and writes from
caller-provided bytes. The SDK borrows these buffers only for the duration
of the operation, including cancellation cleanup. After completion the caller
may immediately reuse them. Any retained data requires SDK-owned capacity.
A completed write alone cannot establish delivery or application acceptance.

Each endpoint supplies finite defaults for tracked memory, concurrent
connections, handshakes, streams, queued bytes, timers and workers.
Applications may override limits independently of runtime selection.
Enforce endpoint totals alongside per-peer limits across all paths and
protocols. Reserve capacity before accepting work and return it on completion,
failure or cancellation. Track transport buffers and queued copies explicitly.
The memory budget covers accounted resources. Document exclusions such as
kernel socket buffers and measure process memory separately.

When capacity runs out, apply [RFC 0001 flow control](0001-endpoints-and-connections.md)
or report resource exhaustion. Never silently switch to unbudgeted storage.
A blocked writer can still be canceled.

## 4. Acceptance cases

Run the same transport tests in both ownership modes.

| Exercise | Required observation |
|---|---|
| Fail initialization at each acquisition | No leaked resources or running tasks. Host facilities still work. |
| Share one endpoint across two services | A peer admitted to one ALPN can still be denied on the other. |
| Reuse buffers after completion or cancellation | No later access to caller memory, including during retransmission. |
| Stall a reader and exhaust the queue | Bounds hold. Canceling the writer releases its pending reservations. |
| Close during a dial, read and admission callback | Waiters wake, callbacks finish and no work survives teardown. |
| Close one of two endpoints sharing host facilities | The other endpoint continues to transfer bytes. |
