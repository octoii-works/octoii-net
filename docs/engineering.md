# Maintaining connections across devices

The [project overview](../README.md) describes the user experience. The [handbook](../HANDBOOK.md) walks through one request and reply. This guide explains how to isolate failures, test transport changes and verify a release.

## Identify the scope of a failure

A computer may run a terminal client, a GUI and a service at the same time. They can share a device public key while each process starts and stops independently. Trace a failure at the narrowest relevant scope.

| Scope | What to check |
| --- | --- |
| Device approval in an application | The host persists the decision. Refreshing an address must preserve revocation. Reapproval must match the intended device and current invitation. |
| Service on an endpoint | Check how the application stops new connections, cancels pending admissions and closes connections it already owns. These are separate actions. |
| Path to a peer | Several connections can share a path. When one closes, surviving connections must still validate the path with their own authentication material. |
| Stream for one operation | Reads, writes, half-closes and cancellation are directional. The application checks the outcome of the operation when transport ends. |

When applications need independent revocation, prefer separate endpoints and approval records. If both also need to listen on the same Relay, decide who owns the stable listener. Use distinct application identities for independent publishers or designate a single owner. Starting another process does not grant another listener slot.

## Test the design against three failures

### A device changes address

The user still intends to reach the previously approved service. Discard expired candidates and treat each new IP address as a possible route. Never deliver an operation to a peer whose identity differs from the expected one. If the application requires a specific interface, verify actual ingress and egress, including probes and reconnects. An IP prefix match alone cannot establish that guarantee.

A configured connection may switch paths. Once ICE finds a candidate, authenticated probes must validate it. Check the path and switch count at both ends, along with byte offsets on the original stream. A single fast reply cannot prove that the connection remained direct throughout a measurement window.

### A file transfer stalls the terminal

Measure terminal echo latency at idle and during sustained transfer. Check that senders remain active throughout sampling and the server actually receives file data during that window. Then pause the receiver and compare a shared connection with a dedicated transfer connection. When the receiver resumes, verify every previously submitted byte.

Record successful sample counts, timeouts, p50, p95, p99, maximum latency and useful throughput. Use nearest-rank percentiles. For small samples, p99 often equals the maximum. Separate connections isolate connection-level flow control but share the available bandwidth.

### The Relay restarts

The stable listener accepts contacts. Each draft2 dialer process gets a temporary return route. The Relay identifies the sender from the authenticated session and restricts replies to listener leases the dialer has contacted. Temporary IDs are meaningful only in the associated session. The recipient must still authenticate the inner connection's device identity.

Disconnect the Relay and observe relayed connections separately from validated direct connections. The former can fail while the latter continue. After registration resumes, old callbacks, pending admissions and packets must never enter the new session. A dialer still using a direct path that lost its original Relay may get `NoRoute` on a new dial to that peer. Wait for the old connection to end before opening a replacement.

## Run local checks

Run these checks serially from the repository root. Use Zig 0.17.1 and Go 1.26 or newer. See [deps.env](../experiments/release/deps.env) for pinned sources and checksums. Consumers need matching OpenSSL headers and both ssl and crypto libraries for their target.

| Question | Command |
| --- | --- |
| Can an application use only the public package? | `bash experiments/consumer/run.sh --minimal` |
| Do errors, cancellation and ownership match the contract? | `bash experiments/consumer/run.sh --contract` |
| Do core and acceptance tests pass? | `zig build test --summary all` |
| Does the optimized build behave the same way? | `zig build test -Doptimize=ReleaseSafe --summary all` |
| Does closing an invitation leave regular access intact? | `zig build exp-pairing-isolation` |
| How do flow control and link congestion differ? | `zig build exp-impairment -Doptimize=ReleaseSafe` |
| Can paths switch and recover from a Relay outage? | `zig build exp-relay-switch` and `zig build exp-relay-recovery` |
| Can processes share an identity? | `zig build exp-multi-process` |
| Do repeated creation, cancellation, revocation and teardown release resources? | `bash experiments/soak/run.sh --mode short` |

The pairing experiment uses real loopback QUIC. A fixture simulates approval, ticket exchange and application responses. Relay integration tests run the Go server in a separate process. The default build can skip tests that require libjuice. For ICE coverage, set `JUICE` to the installation prefix containing the target headers and static library.

```sh
zig build test -Doptimize=ReleaseSafe -Dlibjuice-prefix="$JUICE" --summary all
zig build exp-multi-process-impair -Doptimize=ReleaseSafe -Dlibjuice-prefix="$JUICE"
bash experiments/consumer/run.sh --ice --libjuice-prefix "$JUICE"
```

Impairment experiments simulate delay, bandwidth limits, packet loss and black holes. Count QUIC packets actually forwarded in each direction separately from probes and STUN. Simulated port mapping cannot establish real-world NAT traversal success. For a two-device trial, record both operating systems, interfaces, address families and network restrictions. Measure time to first use, interruption during network changes, reconnect outcomes and effects on other devices.

## Run a standalone Relay

For a quick self-test, run `zig build exp-relay-switch`. To start the server yourself, prepare a server certificate chain, private key and allowlist. Put one 64-character hexadecimal Ed25519 public key per line in the allowlist. Include both the listener and the dialers. This example binds only to loopback.

```sh
cd relay
go vet ./...
go test -race -count=1 ./...
go build -o ./octoii-relay ./cmd/octoii-relay
./octoii-relay -listen 127.0.0.1:8443 -tls-cert server.pem -tls-key server.key -allow-file peers.txt
```

Set `RelayConfig.address` to the service address and `server_name` to a name covered by the certificate. For a private CA, set `ca_file`. The default path is `/relay`. Bind peer routes on both endpoints. For duplicate registrations, identify the existing listener process. For access denials, check the Relay allowlist, endpoint routes and application admission separately.

## Decide when a capability is ready

Verify one capability at a time. The following are acceptance criteria for future work. Document a guarantee only after the relevant tests pass.

| Requirement | Evidence needed |
| --- | --- |
| A single host event loop | An independent application wakes and drains bounded batches of coalesced events. Saturation, revocation, handle reuse and cancellation races preserve terminal results. Host calls never wait for engine locks, network I/O or cleanup. Measure idle host and internal wakes separately. |
| Shared implementation | Synchronous and event-driven calls use the same dial, admission and cleanup logic. Run identical consumers and fault cases before and after migration. |
| Restricted paths | Relay-only mode emits no direct probes. Private-only mode enforces the actual interface after network changes and resume. Reject unsupported restrictions explicitly. |
| First contact across the internet | With direct UDP blocked, one stable listener can receive an expiring invitation for a specific device. Execution stays closed until approval is durable. Lost acknowledgments, restarts and repeated revocations cannot restore old permissions. |
| An existing application without a library dependency | First connect an unmodified TCP client to one fixed service. Verify local caller isolation, destination binding and backpressure before considering a shared Agent. |

## Verify a release

On Linux, run `bash experiments/linux/run.sh --mode full --build-openssl --with-ice --with-soak`. On Apple Silicon, `bash experiments/linux/vz_arm64.sh --mode full` prepares dependencies and runs an isolated ARM64 Linux virtual machine. It uses a committed snapshot by default. Report virtual machines, bare metal and cross-link checks separately. Compilation alone provides no runtime evidence.

Run the following rehearsal against a clean commit. The output directory must be empty and outside the repository. The rehearsal creates local artifacts without publishing a release.

```sh
out=$(mktemp -d)
bash experiments/release/rehearsal.sh --ref HEAD --out "$out"
bash experiments/release/rehearsal.sh --verify-bundle "$out" --ref HEAD
```

Confirm that the Zig package includes the README, handbook, license and library sources while excluding this guide and the experiments. Check the hashes from independent builds, the external consumers, the Relay smoke test and rejection of damaged bundles. Checksums establish consistency. Verifying provenance also requires a trusted distribution channel.
