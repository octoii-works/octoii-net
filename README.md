# Octoii Net

**A networking component for interactive applications that connect devices, such as Ark.**

When you use a phone to control a computer at home, three questions matter. Is this still the computer you paired with? Will the terminal respond during a file transfer? If the network drops, did the last command run?

Octoii Net authenticates the device by its public key and carries independent streams over an encrypted connection. It tells the application when a connection is lost. To answer the last question, the application needs request IDs and acknowledgments. Octoii Net never replays a command on your behalf.

## How a connection works

Suppose you select `studio/ark` on your phone.

1. **Find the service.** Ark looks up the expected computer identity, application protocol and address in its local records. On an existing VPN, it can resolve names such as MagicDNS names through the operating system. An optional Octoii Control Plane directory is planned as another source of this information.
2. **Reach the device.** Dial a known address directly or configure both ends to use the same self-hosted Relay. A public key alone gives you no route to the device.
3. **Check permissions.** The computer verifies the connecting device. Ark decides whether it may open a terminal. The same phone can have permission to sync files without permission to run commands.
4. **Run the operation.** Terminals, logs and file transfers can each use a separate stream. If a stalled transfer exhausts connection-wide flow control, the application can isolate bulk traffic on a second connection.

## Choose how to connect

You can use the Zig library inside your application or run it in a separate process you own. Both use the same networking implementation. Neither requires an Octoii account, a virtual network interface or a resident local proxy.

| Goal | Approach |
| --- | --- |
| Connect two native applications | Follow the [handbook](HANDBOOK.md) to authenticate a peer and exchange a request and reply. |
| Connect a CLI and a GUI to the same computer | Give each process its own endpoint and protect the shared device identity. For relayed connections, use the draft2 dialer role. |
| Connect preconfigured devices through an intermediary | Run the standalone Go Relay and configure peer routes and certificate trust at both ends. |
| Reach an existing HTTP server without changing it | A forwarding tool for a single fixed destination is planned. The project does not yet ship a general forwarding command. |

A service directory, hosted coordination and a shared local Agent are optional directions. The current Relay requires advance registration of peer keys. Pairing a previously unknown phone over a network that blocks direct UDP still requires provisioning beyond scanning an invitation.

## Try it from a source checkout

Use Zig 0.17.1 and OpenSSL 3.5 or later with QUIC server support. From the repository root, run

```sh
bash experiments/consumer/run.sh --minimal
```

This standalone consumer starts two loopback endpoints through the public API, exchanges an address, checks both sides of a request and reply, and verifies resource cleanup. It uses test identities. The experiment requires a full checkout. The Zig source package includes the library and user documentation.

- [Handbook](HANDBOOK.md) for application integration, a runnable example and error handling
- [Engineering guide](https://github.com/octoii-works/octoii-net/blob/main/docs/engineering.md) for design decisions, verification and packaging
- [License](LICENSE)
