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

The [standalone Go relay](relay/README.md) serves the experimental
`octoii-relay.draft1` protocol. Run `zig build exp-relay-switch` with Go
1.26+ to test a live QUIC stream across UDP and WSS on loopback. The
[transport experiments](experiments/README.md) supply the WSS client bridge
and select routes explicitly. Native SDK relay dialing and automatic route
selection remain pending. The wire profiles are drafts.

## License

[MIT](LICENSE)
