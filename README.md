# Octoii Net

**Peer-authenticated QUIC networking for interactive cross-device applications.**

Octoii Net connects applications such as Ark to known devices. It verifies the peer's identity, carries terminal sessions and file transfers over encrypted streams, and reports when a connection fails. Applications decide which operations to authorize and how to resume interrupted work.

Applications can use the Zig library in their own process. For self-hosting, start with the standalone Go Relay on a Linux VPS. An optional Cloudflare Worker can forward encrypted packets through a Durable Object without a VPS. Both deployments support Host-managed contacts and single-use invitations.

---

## Core Principles

1. **Identity before transport.** Every endpoint is identified by a 32-byte Ed25519 `PeerId` pinned directly in its self-signed TLS 1.3 leaf certificate. No certificate authority, DNS name, IP address, or relay operator is trusted to vouch for peer identity.
2. **Layered failure isolation.** Device trust, protocol admission (ALPN), transport paths (direct UDP/ICE vs. blind Relay), and individual operations (QUIC streams) are separated so that a failure or stall in one layer does not corrupt another.
3. **Honest failure semantics.** Octoii Net never silently replays unacknowledged writes or hides broken connections behind an invisible reconnect loop. Applications observe explicit errors (`ConnectionLost`, `DeadlineExceeded`, `StreamReset`, `PeerRevoked`, `Canceled`) and decide how to recover.
4. **Bounded resources by construction.** Every endpoint enforces finite defaults for tracked SDK heap memory, handshakes, connections, streams, queued bytes, workers, and timers, inspectable at runtime via `Endpoint.budgetSnapshot()`.

---

## Capability Status

See the [roadmap](ROADMAP.md) for the release criteria and longer-term priorities.

| Surface | Status | Scope & Boundaries |
| --- | --- | --- |
| **Core Zig SDK** (`Endpoint` / `Connection` / `Stream`) | **Available on main** | Ed25519 `PeerId`, TLS 1.3 leaf pinning, optional hybrid PQ KEX (`X25519MLKEM768`), `PeerAddress` (`octoii1_`), protocol ALPN admission (`AdmissionInfo`, immutable `ConnectionOrigin`, `AllowedOrigin` pre-callback entry enforcement) & generation fencing, same-port local Direct pairing & targeted revocation repair windows (`openDirectPairingWindow` / `closeDirectPairingWindow` + `submit*`), directional stream close/reset, `StreamClass` local queue ceilings, finite `Limits`, `revokePeer`. |
| **Standalone Go Relay** (`octoii-relay`) | **Available (`octoii-relay.v1` + `octoii-relay-control.v1`)** | Zero-CGO TLS 1.3 WSS blind datagram forwarder with client Ed25519 leaf allowlisting (`-allow` / `-allow-file`) and Host-managed contact control plus single-use invitations (`-managed-host` / `-managed-host-file`, `-max-managed-contacts-per-host`, `-max-open-invites-per-host`); sole `octoii-relay.v1` wire protocol supporting one stable listener (`route_id = 0`) plus multiple ephemeral dialers (`route_id >= 1`) with contact-authorized return routes and strict fail-closed negotiation (no draft fallback). |
| **Cloudflare Relay** | **Experimental (0.6.1)** | Managed Hosts only. Configure the Worker and one SQLite Durable Object per Host. The matching SDK authenticates each connection with an Ed25519 proof over WSS. Tested with local workerd. See the [deployment guide](rfcs/0004-relay-and-path-selection.md#optional-cloudflare-relay). |
| **SDK Relay Attachment, Managed Contacts & Invites** | **Experimental** | `attachRelay`, `attachRelayPeers`, `attachRelayHost`, `syncRelayContacts`, `attachRelayDialer`, `openRelayInvite`, `closeRelayInvite`, `attachRelayDialerInvite` (plus non-blocking `submit*` M2 counterparts), `ReconnectPolicy`, 1,200 B authenticated direct probes (`AutoPathConfig`), manual/automatic Direct/Relay switching. Verified across deterministic replay, macOS loopback, and an isolated ARM64 Linux VM; physical LAN/WAN and Ark application trials remain open. API and wire profiles may evolve. |
| **Optional `libjuice` ICE** | **Experimental (Opt-in)** | Disabled by default (zero `libjuice` code or symbols in default builds). Enabled via `-Dlibjuice-prefix=<prefix>`. Defaults to IPv4 loopback `typ host` only; non-loopback and STUN `srflx` require explicit `IceConfig` opt-in. |
| **Single-Reactor Event Loop** | **Available (0.3.0+)** | Per-Endpoint single-writer Reactor unifying Direct UDP (IPv4/IPv6), steady-state `octoii-relay` WSS, and opt-in `libjuice` ICE wakeups on one executor (`active_workers == 1` steady state), with non-blocking `HostWaker`, budgeted `drainEvents` (including `status_changed`), lock-free bounded status observation (`tryRelayStatus`, `tryPathStatus`, `statusVersion`, `Connection.origin`), O(1) lock-free `cancelOp`, partitioned ordinary/protected/accept/close capacity with `CapacityUnavailable` capacity-return wakes, cumulative 4 KiB initial-read allowance, lock-free `Stream.setClass`/`Connection.isClosed`, one-shot non-consuming `submitWatchConnection`/`submitWatchStream`, and opt-in coalesced Direct health probing (`submitProbeConnection`). See [RFC-0003](rfcs/0003-zig-sdk-contract.md), [RFC-0006](rfcs/0006-endpoint-reactor.md), and [RFC-0009](rfcs/0009-deterministic-protocol-core.md). |
| **Local Path Policy (`PathPolicy`)** | **Experimental (Darwin / Linux)** | Composable `allow_direct`, `allow_relay`, and OS-level `required_interface` binding (`IP_BOUND_IF`/`IPV6_BOUND_IF` on Darwin, `SO_BINDTODEVICE` on Linux), Relay-only zero-UDP mode, and standalone public-API cross-device acceptance CLI (`exp-e4-accept`). Verified on Darwin loopback and an isolated multi-interface ARM64 Linux VM; physical LAN/VPN two-device trials remain pending. See [RFC-0003](rfcs/0003-zig-sdk-contract.md), [RFC-0004](rfcs/0004-relay-and-path-selection.md), and [RFC-0005](rfcs/0005-verification-and-roadmap.md). |
| **Octoii Net Daemon and Control Plane** | **Planned** | The optional daemon would run networking in a separate local process. A separate Control Plane could supply service names and contact hints. |

---

## Quick Start (Zig SDK)

### Requirements

- **Zig**: `0.17.0+` (tested on `0.17.1`)
- **OpenSSL**: `3.5+` with QUIC server support (pinned test baseline: `3.6.3`)
- **Go**: `1.26+` (only required when building or testing the standalone `octoii-relay` binary)

Default Zig builds have **zero ICE dependencies**. On native macOS, the build auto-detects Homebrew OpenSSL when `-Dopenssl-prefix` is omitted; on Linux or cross-targets, pass `-Dopenssl-prefix=<openssl-prefix>`.

### Importing the Zig Module

Declare `octoii_net` as a dependency in your Zig package manifest and attach the `octoii_net` module in your Zig build script:

```zig
const octoii_dep = b.dependency("octoii_net", .{
    .target = target,
    .optimize = optimize,
    // Optional: .@"openssl-prefix" = "<openssl-prefix>",
    // Optional: .@"static-openssl" = true,
});
exe.root_module.addImport("octoii_net", octoii_dep.module("octoii_net"));
```

### Minimal Loopback Example

The following self-contained program starts two endpoints on loopback, registers a fail-closed protocol on the server, exports a portable `PeerAddress`, dials it directly, exchanges a message on a bidirectional QUIC stream, and shuts down cleanly:

```zig
const std = @import("std");
const octoii = @import("octoii_net");

const app_alpn = "example/echo/1";

fn admitExpectedPeer(ctx: ?*anyopaque, info: octoii.AdmissionInfo) octoii.AdmissionDecision {
    const expected: *const octoii.PeerId = @ptrCast(@alignCast(ctx.?));
    if (info.peer_id.eql(expected.*) and std.mem.eql(u8, info.alpn, app_alpn)) return .admit;
    return .deny;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const server_id = octoii.Identity.generate(io);
    const client_id = octoii.Identity.generate(io);

    var server = try octoii.Endpoint.init(.{
        .identity = server_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer server.deinit();
    defer server.shutdown();

    var expected_client = client_id.peerId();
    try server.registerProtocol(app_alpn, .{
        .admission_fn = admitExpectedPeer,
        .admission_ctx = &expected_client,
    });

    const server_addr = try server.address();
    var ticket_buf: [octoii.PeerAddress.max_encoded_len]u8 = undefined;
    const ticket = try server_addr.encode(&ticket_buf);
    const decoded_addr = try octoii.PeerAddress.decode(ticket);

    var client = try octoii.Endpoint.init(.{ .identity = client_id });
    defer client.deinit();
    defer client.shutdown();

    var server_future = try io.concurrent(struct {
        fn run(ep: *octoii.Endpoint) !void {
            var conn = try ep.acceptConnectionWithOptions(app_alpn, .{ .timeout_ms = 5000 });
            defer conn.close();
            var stream = try conn.acceptStreamWithOptions(.{ .timeout_ms = 5000 });
            defer stream.close();

            var buf: [64]u8 = undefined;
            const n = try stream.readWithOptions(&buf, .{ .timeout_ms = 5000 });
            try stream.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 5000 });
            try stream.finishWrite();
        }
    }.run, .{&server});
    var server_joined = false;
    defer if (!server_joined) {
        server_future.await(io) catch {};
    };

    var conn = try client.connectAddressWithOptions(decoded_addr, app_alpn, .{ .timeout_ms = 5000 });
    defer conn.close();
    var stream = try conn.openStream();
    defer stream.close();

    try stream.writeAllWithOptions("hello octoii", .{ .timeout_ms = 5000 });
    try stream.finishWrite();

    var reply: [64]u8 = undefined;
    const n = try stream.readWithOptions(&reply, .{ .timeout_ms = 5000 });
    if (!std.mem.eql(u8, reply[0..n], "hello octoii")) return error.UnexpectedReply;

    try server_future.await(io);
    server_joined = true;
    std.debug.print("reply verified\n", .{});
}
```

### Running Local Verification

```bash
# Default Zig unit and loopback acceptance tests (zero ICE dependency)
zig build test --summary all

# Compile-and-link check without executing tests
zig build check

# Dual-ALPN pairing and same-identity re-pairing isolation suite
zig build exp-pairing-isolation

# Six-scenario deterministic virtual-clock simulation and SHA-256 replay (zero sockets/sleeps)
zig build exp-sim -Doptimize=ReleaseSafe

# F1 Host-managed contacts, F2 single-use Relay invite, origin/Direct repair, and two-process early handover suites
zig build exp-relay-managed -Doptimize=ReleaseSafe
zig build exp-relay-invite -Doptimize=ReleaseSafe
zig build exp-origin-repair -Doptimize=ReleaseSafe
zig build exp-early-handover -Doptimize=ReleaseSafe

# Standalone public-API cross-device Host/Client acceptance binary
zig build exp-e4-accept -Doptimize=ReleaseSafe
```

To run the standalone Go Relay test suite with the race detector, run `go test -race` from the Relay Go module directory.

### Direct connection probing (`0.6.2`)

**Opt-in early loss detection for established ordinary Direct connections.** Set `Config.enable_direct_probe = true` on both peers to negotiate Direct probe support during the TLS 1.3 handshake via private-use extension `0xFF62` (versioned payload `OP\x01\x01`, soft-ignored on mismatch) and derive independent probe keys from the domain-separated TLS exporter `EXPORTER-octoii-net-conn-probe-v1`. When left at its default (`false`), endpoints do not advertise or echo the extension, do not run a responder, send zero probe packets, and add zero Reactor wakeups.

- **First probe.** The dialing side initiates the first check. The accepting side learns the return address from an authenticated request on that connection. Before then, a listener-initiated check returns `.local_send_failed` without transmitting or marking the peer suspect.
- **Public M2 surface**: Call `Endpoint.submitProbeConnection(&conn, opts)` with `ConnectionProbeOptions` (`local_wait_ms`, `response_budget_ms`) to obtain an `OpId`. Completions arrive through the unified `HostWaker`, `drainEvents`, and `rearmHostWaker` pipeline as `OpResult.connection_probed` (`ConnectionProbeResult` with `ConnectionProbeOutcome`, optional `rtt_ns`, `path_gen`, and `revocation_epoch`) or `OpResult.err`.
- **Coalescing and conflict rules**: Concurrent callers on the same physical Direct connection with identical options coalesce into a single bounded challenge and timer with independent `cancelOp` (`error.Canceled`). Different options submitted while a round is still active are evaluated on the single-writer Reactor and complete asynchronously via `OpResult.err` with `error.ConflictingProbeOptions` (not synchronously at submit time). An already-expired round settles before a new round is admitted.
- **Honest boundaries**: Probing applies only to established ordinary Direct connections (Relay protocols and default path-selection policies are unchanged). If local probing is disabled, submission fails synchronously with `error.UnsupportedCapability`. If the remote peer did not confirm support or the connection is not an ordinary Direct connection, the probe completes immediately with `.unsupported_or_unknown`, sends zero packets, and never reports `.suspect`. Local send deferral (`.local_deferred`) and hard local send failure (`.local_send_failed`) are kept distinct from peer timeouts (`.suspect`), and suspicion never closes, migrates, or revokes a connection. `networkChanged()` completes active probes with `.invalidated`, terminal close/revocation/shutdown surface `ConnectionClosed`, `ConnectionLost`, `PeerRevoked`, or `EndpointClosed`, and queued undrained probe completions are scrubbed on peer revocation.
- **Source migration**: Update exhaustive switches on `OpResult` to handle `.connection_probed`. Upgrade both peers together when enabling Direct probing; Octoii Net maintains only the current implementation with no legacy compatibility layers. See [RFC-0003](rfcs/0003-zig-sdk-contract.md) and [RFC-0004](rfcs/0004-relay-and-path-selection.md).

### Upgrading to `0.6.1`

**Source change.** Admission callbacks now receive a context pointer and one `AdmissionInfo` value. Read the authenticated peer, ALPN and immutable entry origin from it. Review exhaustive completion switches for `.direct_window_opened` and `.direct_window_closed`. Set `allowed_origin` on pairing protocols. Use `tryPathStatus()` and `tryRelayStatus()` in an event loop and recheck after a status wake.

Direct pairing and repair can share the existing UDP port. Restore persisted revocations before opening the listener to applications. Open a fresh window for the exact revoked peer and persist approval before re-enrollment. Existing sessions for other peers can stay active.

**Deployment.** The default VPS Relay requires no JavaScript tooling. For an opt-in managed deployment without a Go process, see the [Cloudflare backend](rfcs/0004-relay-and-path-selection.md#optional-cloudflare-relay). Use the separate Worker archive with matching SDK clients. Hosted edge behavior has not been verified.

### Managed contacts

For managed deployments, provision the Host public key with `-managed-host` or `-managed-host-file`. Attach the Host once and synchronize its approved contacts after each new listener registration. An empty initial contact set needs an explicit synchronization too. Check the applied revision before reporting that the route is ready.

Keep the application pairing proof separate from the Relay claim. Persist approval locally and use a fresh connection for ordinary service. Review exhaustive switches for the new Relay completion events and errors. See the [SDK contract](rfcs/0003-zig-sdk-contract.md) and [managed Relay guide](rfcs/0004-relay-and-path-selection.md#host-managed-contact-permissions).

### Deploying matching builds

**Upgrade or roll back the Relay and its clients together.** Octoii Net maintains one current implementation with zero compatibility layers or downgrade paths. Public APIs, configuration, handshake requirements and frame layouts may change in place. Both Relay protocol identifiers (`octoii-relay.v1` and `octoii-relay-control.v1`) stay fixed at v1. Matching identifiers alone do not guarantee interoperability across releases. Use the [current Relay contract](rfcs/0004-relay-and-path-selection.md#relay-v1-contract) and test both ends of the deployment together.

For a minimal self-hosted Linux VPS, verify the `CGO_ENABLED=0` static ELF64 `linux-amd64` or `linux-arm64` binary against `SHA256SUMS` and `manifest.txt`, provision only the Host key via `-managed-host-file` with TLS 1.3 credentials, and follow the empty-table startup, health-check, and graceful `SIGTERM`/`SIGINT` upgrade and rollback steps in the [minimal VPS deployment guide](rfcs/0004-relay-and-path-selection.md#35-minimal-provision-host-once-linux-vps-deployment).

### Local path policy

- For Relay-only operation, set `.path_policy = .{ .allow_direct = false }`, leave `listen_address` unset and attach a Relay. The endpoint exports its identity only.
- To require an interface on Darwin or Linux, set `required_interface` to its local name. Notify the endpoint with `networkChanged()` after network changes and resume. A missing or denied interface must not trigger a less restrictive retry. The current ICE backend cannot enforce this constraint.
- Handle path errors in exhaustive switches. Both `InitError` and `ConnectError` include `InterfaceNotFound` and `InterfacePinDenied`. Initialization also includes `InvalidPathPolicy` and `UnsupportedPathPolicy`. Path controls can return `PathPolicyDenied`.

---

## RFCs

All design specifications, wire formats, operational guides, and verification contracts live alongside this README and are distributed inside the Zig package.

| RFC | Title | Status | Summary |
| --- | --- | --- | --- |
| [RFC-0001](rfcs/0001-architecture-and-trust.md) | Architecture, Trust Model, and Isolation Boundaries | Active | Identity pinning, hybrid PQ option, four-layer failure isolation, honest delivery semantics, and integration modes. |
| [RFC-0002](rfcs/0002-addressing-and-pairing.md) | Portable Peer Addressing, Enrollment, and Pairing | Active | `PeerAddress` (`octoii1_`) v1 wire format, privacy-conservative export, enrollment vs. temporary dialing, revocation, and pairing isolation. |
| [RFC-0003](rfcs/0003-zig-sdk-contract.md) | Zig SDK Public Contract, Resources, and Error Semantics | Active | Build options, runtime ownership, ALPN generation fencing, directional stream semantics, `StreamClass`, `Limits`, and error recovery. |
| [RFC-0004](rfcs/0004-relay-and-path-selection.md) | Blind WSS Relay Protocol, Operations, and Path Selection | Active / Experimental | `octoii-relay.v1` and `octoii-relay-control.v1` wire formats & golden vectors, Host-managed contacts & single-use invitations, coordinated upgrade/rollback, self-hosting CLI flags & Go embedding, authenticated direct probes, and opt-in `libjuice` ICE. |
| [RFC-0005](rfcs/0005-verification-and-roadmap.md) | Verification Methodology, Release Hygiene, and Evolution Roadmap | Living | Measurement rules, pinned dependencies, verification targets, release hygiene, and upcoming capability gates. |
| [RFC-0006](rfcs/0006-endpoint-reactor.md) | Per-Endpoint Single-Reactor Execution Model | Active in 0.2.0 | Single-writer per-Endpoint Reactor unifying Direct, steady-state Relay WSS, and ICE wakeups; multi-socket nearest-deadline wait; strict callback isolation; non-blocking cancel; and quantitative gates. |
| [RFC-0007](rfcs/0007-reactor-library-evaluation.md) | Reactor and Protocol Library Evaluation | Research | Cross-thread wake measurements, protocol ownership and criteria for adopting a dependency. |
| [RFC-0008](rfcs/0008-long-term-architecture.md) | Long-Term Architecture | Design direction | Core ownership, Sans-I/O, dependency decisions and adoption criteria. |
| [RFC-0009](rfcs/0009-deterministic-protocol-core.md) | Deterministic Protocol Core | Active (0.3.0) | Explicit time, bounded actions, Relay recovery, partitioned endpoint progress, and deterministic virtual-clock replay. |

---

## License

Licensed under the terms in [LICENSE](LICENSE).
