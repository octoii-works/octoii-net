# Connect two devices and verify a reply

This guide uses the synchronous Zig API. Start with both peers on one machine, then adapt identity storage, addressing and recovery for your application. The example sends a one-byte request and expects a one-byte reply.

## Add the library to a Zig application

Use Zig 0.17.1 and the OpenSSL 3.5+ development files for your target platform. Extract the package into `vendor/octoii-net` in your application. Add this entry to `.dependencies` in your application's `build.zig.zon`.

```zig
.octoii_net = .{ .path = "vendor/octoii-net" },
```

In your build function, import the module into your existing executable `exe`. Pass the same `target` and `optimize` values you use for the application.

```zig
const dep = b.dependency("octoii_net", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("octoii_net", dep.module("octoii_net"));
```

For a custom OpenSSL installation, add `.@"openssl-prefix" = "/path/to/openssl"` to the dependency options. Static linking also requires `.@"static-openssl" = true` and static archives for the target. To enable experimental ICE, set `.@"libjuice-prefix"` to the target's libjuice installation directory. The default build has no libjuice dependency.

## Run a request and reply over loopback

Save this program as your application entry point. Both endpoints live in the same process, so the example can exchange their expected public keys directly. In a deployed application, obtain the expected identity from a trusted pairing record.

```zig
const std = @import("std");
const net = @import("octoii_net");

const service = "example.echo/v1";
const limit = net.IoOptions{ .timeout_ms = 3000 };

fn admit(ctx: ?*anyopaque, peer: net.PeerId, protocol: []const u8) net.AdmissionDecision {
    const expected: *const net.PeerId = @ptrCast(@alignCast(ctx.?));
    return if (peer.eql(expected.*) and std.mem.eql(u8, protocol, service))
        .admit
    else
        .deny;
}

fn expectByteAndEnd(stream: *net.Stream, expected: u8) !void {
    var buf: [1]u8 = undefined;
    if (try stream.readWithOptions(&buf, limit) != 1) return error.MissingByte;
    if (buf[0] != expected) return error.BadReply;
    if (try stream.readWithOptions(&buf, limit) != 0) return error.TrailingBytes;
}

pub fn main(init: std.process.Init) !void {
    var client = try net.Endpoint.init(.{ .identity = net.Identity.generate(init.io) });
    defer client.deinit();
    var allowed = client.peerId();
    var host = try net.Endpoint.init(.{
        .identity = net.Identity.generate(init.io),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer host.deinit();
    try host.registerProtocol(service, .{ .admission_fn = admit, .admission_ctx = &allowed });

    const expected = host.peerId();
    var storage: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const ticket = try (try host.address()).encode(&storage);
    const dest = try net.PeerAddress.decode(ticket);
    if (!dest.peer_id.eql(expected)) return error.IdentityMismatch;

    var outgoing = try client.connectAddressWithOptions(dest, service, limit);
    defer outgoing.close();
    var incoming = try host.acceptConnectionWithOptions(service, limit);
    defer incoming.close();

    var request = try outgoing.openStream();
    defer request.close();
    try request.writeAllWithOptions("Q", limit);
    try request.finishWrite();

    var reply = try incoming.acceptStreamWithOptions(limit);
    defer reply.close();
    try expectByteAndEnd(&reply, 'Q');
    try reply.writeAllWithOptions("A", limit);
    try reply.finishWrite();
    try expectByteAndEnd(&request, 'A');
    std.debug.print("reply verified\n", .{});
}
```

The client writes the first byte before the host waits for a new stream. Sending FIN ends only the sender's half of the stream. The host can still reply in the opposite direction. Each call that takes `limit` gets its own three-second timeout. If the entire operation has one deadline, pass the remaining time to each call.

## Move to separate devices

**Keep the identity across restarts.** The example generates new keys on every launch. For a long-lived device, protect the private key and restore the same identity when the application starts. If you use `Identity.fromSeed`, keep the seed secret. Keep private keys, approval records and invitation credentials out of address tickets.

**Share a reachable address.** Bind the listener to a specific address. A loopback address always points back to the device reading it. A wildcard listener, a synthetic Relay listener or an endpoint without a listener may export only an identity. The library does not select a network interface to advertise on your behalf.

**Keep addresses and invitations separate.** A `PeerAddress` carries up to eight numeric direct addresses and one Relay hint. Each can have its own UTC expiration time. Use the library to encode and decode `octoii1_` tickets. A decoded value owns its data. A hint cannot configure a new Relay or change certificate trust. Set the invitation's lifetime, use count, intended recipient and approval process separately.

**Choose the dial method.** For an enrolled peer, call `connect(peer_id, alpn)`. Use `connectAddress` for a temporary address. This leaves the enrollment record unchanged. Fetch a new address if all explicit candidates have expired. Use `updatePeerCandidates` to refresh an existing record. A successful `enrollPeer` can lift a revocation, so reserve it for an explicit trust decision.

**Wait for the service to respond.** The server can still deny admission after the client completes its handshake. Verify an application response before showing the service as available. If multiple services share a protocol, check the exact service binding as well as the negotiated application protocol (ALPN).

## Handle backpressure, cancellation and shutdown

| Observation | What the application should do |
| --- | --- |
| `writeWithOptions` returns a positive count | Advance by that many bytes. The peer may not have read them yet. |
| `writeAllWithOptions` fails partway through | A prefix may have been submitted. Check progress by request ID before retrying. |
| A read into a nonempty buffer returns zero | The peer finished sending in this direction. A zero-length buffer cannot establish EOF. |
| You need to abandon one direction | Use `resetWrite` to abort sending or `stopRead` to stop receiving. Agree on application error codes with the peer. |
| `Canceled` or `DeadlineExceeded` | The local wait ended. The remote operation may still have run. |
| `ResourceExhausted` | Inspect `budgetSnapshot()`, limit concurrency and release resources before retrying. |
| `ConnectionLost` | Recheck reachability and resume from the last application-confirmed position. |
| `NoRoute` | Check address expiry, the expected identity and local Relay bindings. |
| `IdentityMismatch` or `PeerRevoked` | Stop dialing and review the identity or approval record. Never silently replace the binding. |

Use a separate stream for each operation. Serialize message writes when several tasks share a stream. Stream classes guide local resource allocation. They cannot guarantee network bandwidth. A separate connection can isolate a stalled file transfer from interactive flow control, though both connections still compete for the same physical link.

### Scope a revocation

To close an invitation, unregister its temporary protocol and end any pairing connections already handed to the application. Existing connections for ordinary services remain their owners' responsibility. To withdraw access to one service, reject new requests for that service and close its connections.

`revokePeer` affects every protocol for that identity on the current endpoint. Persist the application's denial first, then revoke the peer on each affected endpoint. If recording an unknown peer fails with `OutOfMemory`, the endpoint still cleans up current connections but may be unable to block future handshakes. Keep the application denial in force and retry. Restore denials before accepting traffic after a restart.

### Assign ownership

Give each connection and stream one owner responsible for closing it. Copying a Zig value does not create independent ownership. Coordinate concurrent tasks before closing a handle. Stop reading its metadata once closed. Finish streams and connections before destroying their endpoint.

`shutdown()` waits for internal work. Calling it or `deinit()` from an admission or connection callback can deadlock. Keep callback contexts alive until their work has ended. With `initWithRuntime`, keep the borrowed I/O runtime and allocator alive until `deinit()` returns. Keep synchronous calls off a UI thread that must remain responsive.

## Use a Relay or an existing VPN

Relay and ICE interfaces are experimental. Configure the trusted server address, certificate name and peer bindings at both ends. The default draft1 protocol uses a stable registration. For simultaneous client processes sharing an identity, use draft2 temporary dialers and a compatible listener. Each identity gets one stable listener per Relay.

The optional `negotiateIce` operation exchanges candidates on a stream of an authenticated connection. The default scope is IPv4 loopback. For other networks, specify the bind address, permitted prefixes and any STUN settings. Inspect `pathStatus()` to see which path Net is using. The host calls `networkChanged()` when the network changes. Reconnecting to the Relay does not restore lost application operations.

A direct path to a VPN address tells you that Net sent traffic to that address. It does not reveal whether the VPN used a third-party relay or prove that the OS restricted traffic to a particular interface.
