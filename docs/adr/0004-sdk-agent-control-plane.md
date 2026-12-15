# ADR 0004 — One networking component, multiple ways to connect

**Decision accepted.** The Zig SDK and standalone Relay exist today. This
decision sets the direction for a local Agent, CLI forwarding and integration
with Octoii Control Plane. It defines no new public API or wire version.

## Decision

Octoii Net is a networking component for interactive, cross-device applications
like Ark. These applications need stable device identities, responsive control
streams during bulk transfers and predictable recovery after network changes.

Keep one implementation of device authentication, connection management,
path selection and stream transport. A developer can access this core through
the Zig SDK, a local process or a forwarding tool for an existing service.
Each approach can work with local configuration alone.

Two choices are independent. **Where does the networking core run?** In the application
or in a separate process. **Where do names and network policy come from?**
Local configuration or an optional Control Plane client. Either combination
can use direct connections or an explicitly configured Relay.

| Owner | Responsibilities |
| --- | --- |
| Networking core | Identity, PeerAddress, Endpoint, Connection and Stream. Authenticate the expected peer, enforce transport limits and report path changes and terminal errors. |
| Application, such as Ark | Local aliases, durable device approval, invitations, operation permissions, session recovery and decisions about retrying application work. |
| Optional local Agent | Own SDK handles, authenticate local callers, enforce per-caller service access and account for local resources. |
| Optional CLI | Make an individual service available or forward a local port to it. A short-lived command can use the SDK directly. |
| Optional Control Plane client | Resolve scoped device and service names, synchronize policy and report freshness, relay choices and reachability. |
| Standalone Relay | Route encrypted packets between permitted peers. Maintain listener and return routes. Keep application payload keys on the endpoints. |

The core must continue to work without an official account, global directory,
background Agent or system VPN. Keep account login, subscriptions, billing,
RPC and command execution outside the transport.

## Example — reaching studio/ark

1. A local profile or authorized directory lookup resolves the name within
   the caller's namespace. The result identifies the expected `PeerId`, the
   service protocol `ark/v1`, and expiring contact hints. Ark can resolve
   DNS or MagicDNS through the OS and supply numeric candidates.
2. Check the result against the locally approved device and service. A change
   of address can preserve the binding. A change of identity requires explicit
   approval. Neither a directory entry nor a portable ticket grants execution.
3. The client passes a [PeerAddress](../api.md) and ALPN to the SDK. An
   identity alone needs an enrolled route or another permitted way to reach
   the device. Otherwise return `NoRoute`. A Relay hint selects an existing
   binding and cannot install a server or alter TLS trust.
4. The endpoint authenticates the peer. The Host admits the protocol and
   checks each operation. A short-lived `ark-pair/v1` invitation can request
   approval. After approval the client opens a fresh `ark/v1` connection.
5. Application bytes travel directly or through the chosen Relay. The
   directory stays out of the data path. If a connection is lost, report
   the loss and leave any retry of a side effect to the application.

Names are conveniences. Multiple services may use the same ALPN, so a
forwarder must authorize the exact service binding independently of ALPN.
For an existing HTTP server, the provider explicitly maps a service such as
`studio/docs` to one local target. The client binds a loopback port by
default. The remote caller cannot select a different destination or port.

## Boundaries for the optional components

- **Local Agent.** Use OS-protected IPC such as a Unix domain socket or
  Windows named pipe. Scope handles, budgets and cancellation to the caller.
  Share a connection only when identity, permissions, service, protocol and
  path policy all match. If the OS cannot distinguish clients that need
  separate privileges, require separate authorization or isolation. Closing
  one client must leave unrelated streams usable.
- **Independent processes.** Preserve direct SDK use by CLI, GUI and Server
  with one device identity. Coordinate ownership of the single stable Relay
  listener. Outbound processes can use draft2 temporary return routes without
  taking that listener. See [RFC 0002](../rfcs/0002-paths-and-relay.md).
- **Control Plane.** Keep service lookup separate from live rendezvous.
  Publish only authorized records, with revision and expiry. Exclude private
  keys, invitation secrets, local handles and temporary Relay route IDs.
  Report stale or unavailable state. Local revocation wins over cached or
  delayed updates. Managed access that requires fresh policy fails closed
  when its authorization expires. Independently configured local access
  continues under its own policy.
- **Deployment.** Allow an operator to run the Relay alone. Plan for
  self-hosted and managed services to use the same contact and admission
  contracts with explicit service addresses and TLS trust. Keep rendezvous,
  packet forwarding and optional STUN separately configurable. A signaling
  service alone cannot carry traffic when direct UDP is unavailable.

## Implementation and acceptance order

1. **6B.5** — Run a public SDK consumer on a single host event loop.
   Measure idle wakes, time to first response, interactive tail latency
   under bulk traffic and resource recovery after cancellation and shutdown.
2. **6C** — Apply [local path restrictions](0003-path-policy-and-scope.md)
   before sending, including discovery, reconnect and network changes.
   Remote policy may narrow local permissions. Distinguish dialing a VPN IP
   from enforcing an interface and from knowing the VPN's underlying path.
3. **6D** — Prove [self-hosted first contact](../rfcs/0005-self-hosted-relay-pairing.md)
   with direct UDP blocked. Test approval, invitation closure, Host restart,
   route restoration and revocation. Current static Relay admission requires
   preconfigured peers.
4. **6E and 6F** — Test real LAN, VPN, NAT and mobile transitions separately
   from simulations. Optional Nearby discovery supplies candidate addresses
   under the same local constraints.
5. **Agent, CLI and directory** — Demonstrate the same service with an
   embedded client and an unmodified TCP application. Verify caller isolation,
   bounded backpressure, stale directory updates, identity replacement,
   offline local operation and revocation during active traffic. Compare
   cold-start and steady-state latency against the embedded SDK.

These milestones are acceptance criteria. They do not claim platform support
or measured performance for planned components.
