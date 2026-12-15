# ADR 0003: Endpoint-Level Path Policy, Direct/Relay Scopes, and Fail-Closed Boundaries (Stage 6C Design)

- **Status**: Proposed design contract (Stage 6C; **no enforcement code or inert policy switches shipped in Stage 6A**)
- **Baseline**: `v0.1.0` + Stage 6A (`PeerAddress`)

## 1. Context and Problem

Applications embedding `octoii_net` operate across distinct network postures:
- **Relay-only / stealth endpoints** that must never emit peer-to-peer UDP, ICE, or STUN packets.
- **Private-only / LAN / VPN endpoints** that must use only approved private/VPN IP ranges or an operator-selected interface and must never fall back to an implicit Relay or leak onto unrelated public interfaces.
- **Mixed direct + Relay endpoints** where individual calls (e.g., an unverified pairing flow or sensitive background protocol) need to narrow the endpoint's permitted paths without widening them.

Today (through Stage 6A), `ClientEngine` creates one shared wildcard UDP socket per IP family (`0.0.0.0:0` and `[::]:0`), `ListenerEngine` binds the caller's configured `listen_address`, and `IceConfig` enforces route-local CIDR allowlists only for opt-in ICE. Stage 6A `PeerAddress` tickets carry untrusted contact hints and **cannot** grant path capabilities.

## 2. Design Principles

1. **Immutable endpoint-level policy**: Path permissions are configured once at `Endpoint.init` / `Endpoint.initWithRuntime` and remain immutable for the endpoint's lifetime. No remote ticket, peer message, Relay frame, or ICE SDP can widen the endpoint policy.
2. **Monotonic per-call narrowing only**: A per-call option (or protocol-level rule such as `ProtocolConfig.allow_direct_ice`) may strictly *narrow* the endpoint's permitted paths (e.g., disabling direct UDP or disabling Relay for a single call), never widen them.
3. **Single local decision point across every transport surface**: Every subsystem must consult the exact same immutable policy before creating sockets or transmitting packets:
   - Candidate selection and filtering (`connect*`, `connectAddress*`, enrolled candidates, explicit tickets)
   - Client and listener UDP socket creation/binding (`ensureClientEngine`, `ListenerEngine` bind)
   - Listener ingress acceptance (dropping or rejecting inbound datagrams on disallowed carriers/interfaces)
   - Per-packet egress (direct UDP, path probes, Relay WSS TCP/TLS, and ICE candidates/checks)
   - Reconnect, OS sleep/wake resume, and `networkChanged()` transitions
   - Optional local discovery (future Stage 6F), ICE gathering/selection, and STUN probes
4. **Clear host vs SDK separation**: DNS resolution, application-level peer discovery, and VPN tunnel establishment remain host responsibilities outside the SDK.

## 3. Proposed Policy Model (Future Stage 6C — Not Implemented in 6A)

An endpoint's immutable `PathPolicy` separates two orthogonal dimensions:

1. **Direct UDP Scope**:
   - `disabled` (Relay-only): forbids creating peer UDP client/listener sockets for direct peer traffic, forbids ICE (`error.IceUnavailable` / `error.PolicyDenied`), and forbids STUN probes. **Zero peer UDP, ICE, or STUN packets may be emitted.**
   - `loopback_only`: restricts direct UDP (and any ICE) to `127.0.0.0/8` and `::1`.
   - `private_cidrs`: permits only caller-specified CIDR prefixes (e.g., RFC 1918 LAN, RFC 6598 CGNAT/Tailscale `100.64.0.0/10`, ULA `fc00::/7`, or application-resolved VPN prefixes) with explicit IP family allowlists.
   - `unrestricted_direct`: permits any valid non-multicast/non-unspecified numeric IP (subject to existing `PeerAddress` validation).
   - Optional **strict interface constraint** (opt-in, separate from CIDR matching): binds sockets to a specific OS interface/index where supported by the OS.
2. **Relay Scope**:
   - `disabled` (private-only / direct-only): `attachRelay` and `attachRelayPeers` fail closed; no implicit Relay attachment or WSS traffic is ever created.
   - `explicit_only`: permits only caller-attached Relay services (and `PeerAddress.RelayHint` selectors matching an already-attached service), never implicit discovery or fallback.

A Relay may itself be reachable only through a VPN. Apply the Relay scope
independently to its TCP socket, including each reconnect. Check the numeric
destination, local source and any required interface before transmitting.
Certificate validation remains mandatory. Never use a ticket to change the
configured service name, trust roots, allowed interfaces or STUN destinations.
If a shared socket or existing ICE route cannot honor a narrower request for
its entire lifetime, reject the request before sending. Use separate endpoints
for incompatible scopes. Preserve the one-listener limit per Relay domain.

Distinguish an unsupported platform constraint from a denied candidate, an
unavailable interface and a missing route. Exact error names remain open.
The present SDK can open a direct-capable socket when attaching a Relay.
A matching 6A Relay hint selects a local binding, whose active path may
already be direct. Only future 6C enforcement can guarantee Relay-only use.

## 4. Routing Reality: System Routing vs Strict Interface Enforcement

- **Ordinary VPN IPs**: When an application resolves a peer's VPN IP (for example WireGuard or Tailscale) and passes it in `PeerAddress` or `enrollPeer`, the OS chooses the route. Net does not establish a VPN or modify routes. Reachability alone says nothing about which interface carried the traffic.
- **Why CIDR matching alone is NOT interface enforcement**: A destination IP matching a CIDR prefix does not guarantee the OS kernel will route packets out of a specific physical or virtual interface—especially when `ClientEngine` shares wildcard sockets (`0.0.0.0:0` / `[::]:0`) across peers and OS routing tables change during Wi-Fi/cellular/VPN handovers.
- **Fail-closed strict-interface semantics**:
  - When strict interface binding is requested and the OS/privilege level cannot enforce it (e.g., unsupported socket option or missing privilege on a platform), endpoint initialization or dial **must fail closed** rather than silently falling back to an unbound wildcard socket.
  - When a bound interface disappears, loses its address, or is replaced with a different interface index, active direct sockets must stop transmitting on the old binding and fail closed (`ConnectionLost` / `NoRoute`), never silently spilling packets onto another interface.
  - When every candidate in a call is denied by policy, the call fails closed immediately (`error.NoRoute` or a dedicated policy error when 6C introduces it) with **zero packets transmitted**.

## 5. Proposed Platform Validation Targets (No Enforcement Claimed in 6A)

Stage 6C will evaluate and document exact OS socket primitives separately per platform without over-claiming cross-platform parity:
- **macOS (`arm64`)**: `IP_BOUND_IF` / `IPV6_BOUND_IF` + explicit local source IP bind.
- **Linux (`arm64` / `x86_64`)**: `SO_BINDTODEVICE` (where permitted) vs source-IP bind + routing-table caveats (must fail closed if strict interface binding cannot be enforced without `CAP_NET_RAW`/sufficient privilege).
- **Windows**: `IP_UNICAST_IF` / `IPV6_UNICAST_IF` + explicit local bind.

## 6. Future Stage 6C Acceptance Gate (Packet-Observation Verification)

Before Stage 6C is considered complete, automated tests must observe actual socket/packet counters (loopback/local proxy and platform-specific fixtures) and prove:
1. **Relay-only zero leakage**: A relay-only endpoint produces **0** direct peer UDP, **0** ICE, and **0** STUN datagrams across `connect*`, `connectAddress*`, `networkChanged()`, reconnect, and rejected ICE calls.
2. **Private-only zero fallback**: A private-only endpoint rejects `attachRelay*`, ignores external/public candidates in decoded `PeerAddress` tickets, and emits **0** packets to disallowed prefixes or unrelated interfaces.
3. **All-candidates-denied fail-closed**: Returns immediately with zero socket creation or packet transmission and zero budget drift.
4. **Dynamic hazard coverage**: Interface disappearance/replacement mid-connection, concurrent in-flight candidate races across mixed-scope tickets, and simulated suspend/resume + `networkChanged()` transitions never leak a single packet onto a forbidden path.
5. **No inert switches in 6A**: Stage 6A deliberately adds **zero** `PathPolicy` fields or unimplemented flags to `Config` or `IoOptions`.
