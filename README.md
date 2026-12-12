# Octoii Net

**Peer identity, pairing, and encrypted application networking.**

An application can enroll a device once and reach it as its address changes.
Octoii Net is designed to authenticate the peer, find a usable path, and
carry application data without a virtual network interface or system route changes.

## Components

- **Identity and trust** binds device keys to locally approved peers. Optional
  cryptographic operations verify signatures and protect short secrets for
  a specific recipient without opening a network connection.
- **Net SDK** establishes encrypted application connections, serves reliable
  streams, and negotiates optional datagrams. It reports when a path change
  preserves the connection and when the application must reconnect.
- **Relay Server** forwards encrypted packets when peers cannot connect directly.
  Operators can self-host it. The relay can observe routing metadata and traffic
  patterns, but endpoint traffic keys stay on the devices.

This repository targets two deliverables, an embeddable SDK and a standalone
relay. Applications decide what a connected peer can do. They also own storage
formats, group membership, key rotation, and synchronization.

## Embedding the SDK

Each application can own an endpoint without a system daemon or account.
Services in one process can share an endpoint and admit peers separately
for each application protocol.

The proposed Zig API keeps allocation and I/O setup inside the endpoint.

```zig
var endpoint = try net.Endpoint.init(config);
defer endpoint.deinit();
```

Hosts that manage their own runtime can opt into `initWithRuntime`.
Both modes enforce the same resource limits. Close streams and connections
when finished. After `shutdown()` you can still close outstanding handles.
`deinit()` reclaims the remaining state and invalidates every child handle.
Do not use or close those handles after it returns. See the
[SDK runtime decision](docs/adr/0001-sdk-runtime.md) for stream examples
and shutdown rules.

## Draft RFCs

1. [Endpoints and authenticated connections](docs/rfcs/0001-endpoints-and-connections.md)
2. [Adaptive paths and blind relay](docs/rfcs/0002-paths-and-relay.md)
3. [Device trust and cryptographic operations](docs/rfcs/0003-device-trust.md)
4. [Embedding and resource ownership](docs/rfcs/0004-endpoint-embedding.md)

## Status

The Zig SDK is a prototype. Run `zig build test` with Zig 0.17.1 and OpenSSL
3.6.3 to exercise authenticated QUIC connections over loopback. If OpenSSL
is outside the default paths, pass `-Dopenssl-prefix=/path/to/openssl`.

The SDK includes a native Zig WSS client for the [standalone Go
relay](relay/README.md). Both use the experimental `octoii-relay.draft1`
profile. Run `zig build exp-relay-switch` with Go 1.26+ to test both
transports and relay failure against a separate relay process.

## Sharing one relay registration

An endpoint can initiate and accept connections through one authenticated
WSS connection. Call `attachRelayPeers` once before traffic starts. The local
endpoint needs a listener, an ALPN admission policy and a trusted key for
each remote endpoint. The relay operator must allow the endpoint keys.

```zig
const peers = [_]net.RelayPeer{
    .{ .remote = b_key, .listen_address = b_listener, .dial_address = b_source },
    .{ .remote = c_key, .listen_address = c_listener, .dial_address = c_source, .initial = .direct },
};
for (peers) |peer| {
    try endpoint.enrollPeer(peer.remote, &.{.{ .address = peer.listen_address }});
}
try endpoint.attachRelayPeers(relay_config, &peers);
var conn = try endpoint.connect(b_key, "example/v1");
defer conn.close();
```

Both addresses describe the **remote** peer. Use its listening address
when dialing and its outgoing UDP source address when accepting. For a
relay-only pair these can be distinct logical addresses that never receive
UDP. Use unique addresses within each role. All listening addresses must
use one IP family, and outgoing source addresses must match the family of
the local listener. The [three-endpoint example](experiments/relay/mesh.zig) uses
`prepareOutbound` to learn the source port on loopback.

After both hosts have verified and coordinated a route change, use
`try endpoint.selectPeerPath(c_key, .relay)` to move only C's traffic.
A global `selectPath` is ambiguous with several peers. The SDK does not
perform ICE, automatic route validation or relay re-registration.

Run `zig build exp-relay-mesh` for simultaneous dials, independent path
selection, revocation and relay shutdown. See the
[transport experiments](experiments/README.md) for test conditions.

## Single-peer compatibility API

Use a dedicated endpoint for each side of a pair. The host supplies a
resolved relay address and its TLS service name. Both endpoint keys must
be allowed by the relay. The listener still requires its own ALPN admission
policy. See the [two-endpoint example](experiments/relay/endpoints.zig).

```zig
try endpoint.attachRelay(.{
    .address = relay_address,
    .server_name = "relay.example.org",
    .ca_file = ca_path, // null uses OpenSSL's default trust paths
}, .{
    .role = .dialer,
    .remote = peer_key,
    .logical = peer_address,
});
try endpoint.enrollPeer(peer_key, &.{.{ .address = peer_address }});
var conn = try endpoint.connect(peer_key, "example/v1");
defer conn.close();
```

Call `attachRelay` before connecting. The other side uses `.listener` with
a configured listen address and the dialer's key and logical address.
The logical tuple is local routing metadata. A relay-only pair can use
unreachable tuples. To also use direct UDP, provide actual peer tuples
from the start. `prepareOutbound` exposes the bound port for local tests.
A wildcard bind address does not tell you the public address.

The initial path defaults to `.relay`. Only call `selectPath(.direct)` or
`selectPath(.relay)` after the host has verified the route and coordinated
the change with the peer. This API binds one peer and one direction.
Use a new endpoint to register again after relay loss.
[Experiment details](experiments/README.md) cover limits and failure cases.

## License

[MIT](LICENSE)
