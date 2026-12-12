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
Both modes enforce the same resource limits. See the
[SDK runtime decision](docs/adr/0001-sdk-runtime.md) for stream examples
and shutdown rules.

## Draft RFCs

1. [Endpoints and authenticated connections](docs/rfcs/0001-endpoints-and-connections.md)
2. [Adaptive paths and blind relay](docs/rfcs/0002-paths-and-relay.md)
3. [Device trust and cryptographic operations](docs/rfcs/0003-device-trust.md)
4. [Embedding and resource ownership](docs/rfcs/0004-endpoint-embedding.md)

## Status

Design stage. No SDK, relay binary, or production cryptographic profile is
available yet. The first milestone is an authenticated direct connection
between two enrolled peers.

## License

[MIT](LICENSE)
