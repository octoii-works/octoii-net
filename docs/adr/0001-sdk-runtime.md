# ADR 0001 · SDK runtime and memory ownership

**Status** — Design direction accepted. API spellings and backend choices
are provisional pending a prototype. The portable contract lives in
[RFC 0004](../rfcs/0004-endpoint-embedding.md).

## Default API

Prefer Zig for the embeddable SDK and Go for the standalone relay.
They interoperate through [RFC 0002](../rfcs/0002-paths-and-relay.md).
Keep allocator and I/O runtime types out of ordinary application calls.
The following draft assumes an enrolled peer and configured endpoint.

```zig
var endpoint = try net.Endpoint.init(config);
defer endpoint.deinit();

var conn = try endpoint.connect(peer, "example/v1");
defer conn.close();

var stream = try conn.openStream();
defer stream.close();

try stream.writeAll(data);
var buf: [32 * 1024]u8 = undefined;
const n = try stream.read(&buf);
consume(buf[0..n]);
```

The array size is the caller's choice. A read can return part of a message.
Keep `readAlloc` out of the basic API. Defer any `peek` / `release` interface
until measurements justify it and the lifetime of outstanding views during
reset, cancellation and shutdown is specified.

Bidirectional streams terminate each direction independently via `finishWrite`,
`resetWrite` (backward-compatible wrapper: `reset`), and `stopRead`; `close`
reclaims the handle and stream budget. `writeWithOptions` commits either
`n > 0` bytes on success or `0` bytes on error, while `writeAllWithOptions`
applies one total deadline across chunks and may leave a committed prefix on
error without automatic replay. OpenSSL 3.6.3 emits `STOP_SENDING(0)` on
`SSL_free`, so `stopRead` emits it immediately on receive-only streams or once
the write direction has also ended.

## Host integration

A host with its own scheduler or allocation strategy can opt in at one point.

```zig
const runtime = net.Runtime{ .allocator = allocator, .io = io };
var endpoint = try net.Endpoint.initWithRuntime(runtime, config);
defer endpoint.deinit();
```

`Runtime` borrows a `std.mem.Allocator` and `std.Io`. The host preserves their
backing state through `deinit` and drives outstanding I/O until shutdown
finishes. Perform teardown outside endpoint callbacks. Never destroy host
facilities or silently substitute a default runtime on failure.

Both constructors use one internal implementation. Pass allocation and I/O
dependencies explicitly inside the SDK. Keep owned runtime state at a stable
address while referenced. Avoid process-global allocators, implicit event
loops and detached workers. Unwind partially initialized state in reverse
order. Join endpoint work before releasing owned state.

Keep limits in `config` so changing the allocator leaves the budget intact.
Test with a failing allocator and a constrained host runtime. Measure peak
memory, allocation count, worker count and shutdown latency in both modes
before selecting defaults. Publish what the transport backend allocates
outside SDK accounting.

## Bindings

Keep a future stable C ABI limited to opaque handles, explicit buffer lengths
and documented ownership. Zig runtime types stay internal. Swift, Go and
Odin callers use the ordinary lifecycle by default. Consider versioned
allocation callbacks only for a demonstrated host requirement. Any such
extension must define alignment, matching release, concurrency and lifetime.
