# RFC 0002 · Adaptive paths and blind relay

**Status** — Draft for review. Direct connectivity in [RFC 0001](0001-endpoints-and-connections.md) can ship independently. Relay framing below is a design proposal for an interoperability experiment.

## 1. What a path change means

A route carries encrypted endpoint packets. An application stream and a route have different lifetimes. The application must be able to tell these events apart:

| Event | Application-visible result |
|---|---|
| A validated route replaces the current route on the same QUIC connection | Keep existing streams and offsets. Recompute the datagram size limit. |
| All routes fail or validation exceeds the loss deadline | Fail outstanding operations. Report connection loss exactly once. |
| A subsequent dial reaches the same key | Publish a fresh connection after authentication and admission. No implicit byte replay. |

Only claim migration when the underlying connection demonstrably survives. [QUIC path validation and migration](https://www.rfc-editor.org/rfc/rfc9000.html#section-9) constrain which changes can be made. In particular, a new connection through a relay does not preserve an existing stream. Never synthesize successful continuity.

## 2. Candidate policy

1. Apply the caller's network policy before probing. Respect disabled discovery, metered-network limits, relay restrictions and direct-only or relay-only choices. Do not broadcast stable peer identifiers by default.
2. Race a bounded set of permitted IPv4 and IPv6 candidates. Prefer recent successes, but expire stale hints. An existing overlay counts as ordinary IP reachability. Use a total dial deadline rather than adding one full timeout per candidate.
3. When enabled, start relay and traversal attempts with bounded staggering. [ICE](https://www.rfc-editor.org/rfc/rfc8445.html) checks candidate pairs. It requires an authenticated signaling path to exchange credentials and candidates. A relay can bootstrap that path. Without signaling, skip traversal and report the limitation.
4. Use the first admitted connection. While it is healthy, compare validated alternatives using loss, delay, jitter, network cost and recent stability. Require sustained improvement and a minimum dwell time. Bypass the dwell time on failure, never on identity mismatch.
5. On interface change or wake, discard obsolete probes and revalidate. Bound retries with jitter and backoff. Stop on cancellation or revocation. Do not keep inactive interfaces awake solely to collect statistics.

The first implementation uses one active data path. Simultaneous probes do not imply packet striping. Record path kind, change reason and aggregate performance locally. Avoid logging peer lists, tokens, raw addresses and application bytes by default.

## 3. Relay trust and addressing

The SDK and standalone relay share a public wire contract. Neither needs the other's runtime. Operators must be able to run a relay using local credentials and a local admission policy.

Each endpoint makes an outbound authenticated connection to a relay. A relay has a routing table keyed by the authenticated client identity within one configured routing domain. Both peers must be reachable in the same domain for this profile. There is no cross-domain federation or offline mailbox.

The relay terminates the outer connection. Endpoints retain exclusive control of the inner QUIC session keys. Relay admission only allows forwarding. Even a valid relay assertion about the sender cannot replace inner authentication. An operator can observe peer keys, source addresses, sizes and timing, drop packets, replay them or deny service. Endpoints must tolerate these actions.

## 4. Proposed minimal relay profile

Use a secure [WebSocket](https://www.rfc-editor.org/rfc/rfc6455.html) endpoint with a configured URL and explicit subprotocol `octoii-relay.draft1`. Validate the relay service certificate against its configured name. Authenticate the client using mutual TLS with the endpoint key binding in RFC 0001. Bind the routing domain to the configured service. Reject unauthorized clients before registration. This candidate requires a service that can verify client certificates. A TLS terminator, if used, is part of the trusted relay boundary for routing and admission.

One binary WebSocket message carries one frame. Disable message compression. Count bytes over the entire message before reassembly. The draft cap is 65,536 bytes including the header. Use WebSocket control frames for keepalive and closure. Do not create a second RPC layer.

| Direction | First byte | Remaining bytes |
|---|---|---|
| Relay to client | `01` | Empty. Registration succeeded. |
| Client to relay | `02` | Destination peer key (32 bytes), then one opaque UDP payload (1–65,503 bytes) |
| Relay to client | `03` | Authenticated sender key (32 bytes), then the unmodified payload |
| Relay to client | `04` | Destination key (32 bytes). Route unavailable. |

All first-byte values are hexadecimal. A payload may contain coalesced QUIC packets. The frame ceiling does not imply that the path accepts that size. Reject text, empty messages, invalid direction, unknown types and incorrect lengths. The client waits for `01` before sending. Registration and all waiting states have finite deadlines.

For a send to B on A's authenticated link, look up B in the same domain. If permitted, deliver `03 || A || payload`. Never trust a source supplied inside the payload. If B is absent or routing is denied, use the same rate-limited unavailable indication. Do not provide a public listing endpoint. Reject a second registration for the same key while the first lease is live. Expire dead leases and fence late callbacks so they cannot delete a replacement registration.

Cap pending upgrades, live peers, concurrent probes, queued bytes, message rates and aggregate egress. Bound queues by age as well as bytes. Under pressure drop whole payloads or close a persistently slow link. Never spool packets to disk. A stream-based outer route can introduce head-of-line blocking. Advertise optional application datagrams only when the effective route meets the application's negotiated requirements.

## 5. Validation and open decisions

- With UDP blocked and the relay reachable, establish a new authenticated endpoint connection. Confirm that a relay trace contains no application plaintext or endpoint traffic keys.
- Restore direct reachability during a long transfer. Assert either continuous stream offsets on the same connection or explicit loss followed by fresh admission. Detect duplicate sends.
- Test stale callbacks, duplicate registration, disabled relay policy, denied peers, malformed fragments, relay restart, quota exhaustion and cancellation during traversal.
- Test tiny and shrinking path limits. An oversize application datagram fails locally. A route that cannot carry the required QUIC handshake payload is ineligible.
- Compare real deployments with and without outer mutual TLS support. Decide whether a separate admission profile is justified. Measure probing budgets, battery impact, switching thresholds and traffic leakage before selecting defaults.

The draft subprotocol is experimental. A change to its framing or authentication requires a new identifier. Do not claim relay or traversal support based on a direct-only demo.

### 4.1 Multi-instance relay extension (`octoii-relay.draft2`)

To support multiple independent processes on the same device sharing one long-term Ed25519 device identity (e.g., an optional local listener alongside CLI and GUI dialers, with single-device pairing), the relay and SDK optionally negotiate the explicit subprotocol `octoii-relay.draft2` alongside the unchanged `octoii-relay.draft1`:

- **Explicit upgrade negotiation**: Clients requesting `octoii-relay.draft2` MUST send `Sec-WebSocket-Protocol: octoii-relay.draft2` (never combined ambiguously with `octoii-relay.draft1`) and MUST send `X-Octoii-Relay-Role: listener` or `X-Octoii-Relay-Role: dialer`. Missing/duplicate/invalid roles or ambiguous subprotocols are rejected with HTTP `400`; silent downgrade is forbidden.
- **Session model**:
  - **Stable listener (`role = listener`, `route_id = 0`)**: At most one active stable listener per `PeerId` across both `draft1` and `draft2` (a duplicate listener is rejected with HTTP `409 Conflict` without evicting ephemeral dialers). A `draft2` stable listener may also initiate outbound sends to `dst_route_id = 0` (acting as both listener and dialer on one WSS link).
  - **Ephemeral dialer (`role = dialer`, `route_id != 0`)**: Multiple concurrent ephemeral dialers may share the same `PeerId` without evicting the stable listener or each other. Each receives a per-relay-process monotonic non-zero `uint64` `route_id` in `0x01`. `route_id` is **not** globally unique across relay restarts: on WSS disconnect/restart, endpoints clear all Relay queues, unpromoted/Relay-only ephemeral routes, and in-flight/undelivered handshakes for the lost WSS generation, while permanently fencing any already-delivered validated `.direct` ICE connection from future WSS generations (no silent re-attachment; explicit `ConnectionLost` without replay if direct subsequently fails).
- **Framing** (65,536-byte cap, compression disabled, big-endian 8-byte `route_id`):

| Direction | First byte | Remaining bytes |
|---|---|---|
| Relay to client | `01` | Assigned `route_id` (8 bytes BE; `0` for `listener`, non-zero for `dialer`). |
| Client to relay | `02` | Destination peer key (32 bytes), `dst_route_id` (8 bytes BE), opaque payload (1–65,495 bytes). |
| Relay to client | `03` | Authenticated sender key (32 bytes), `src_route_id` (8 bytes BE), unmodified payload. |
| Relay to client | `04` | Destination peer key (32 bytes), `dst_route_id` (8 bytes BE). Route unavailable. |

- **`route_id` is location, NOT authorization**:
  - `dst_route_id == 0` addresses a peer's stable listener (`draft1` or `draft2`) subject to `AllowRoute`.
  - Non-zero `dst_route_id` is accepted **only** from an active `draft2` `listener` whose exact `(listener_peer_id, listener_lease_id)` was previously contacted by that ephemeral dialer (`dst_route_id == 0`), AND still passes `AllowRoute`, active ready session checks, and matching authenticated `PeerId`. Unrelated allowed peers, other dialers guessing `route_id`, old listeners, and replacement listeners (new lease ID) are rejected with rate-limited `0x04` and never inherit prior return permissions. The per-dialer return-route authorization set is bounded (`MaxReturnRoutesPerDialer`) and cleared on session close.
- **Per-`PeerId` aggregate quotas**: `MaxSessionsPerPeer`, aggregate `MaxQueuedBytesPerPeer`, and inbound/unavailable rate limiters are enforced across all sessions of a `PeerId`.
- **Compatibility matrix**:
  - `draft1` <-> `draft1`: unchanged (`route_id = 0`, payload up to `65,503` bytes).
  - `draft2 listener` (`route_id = 0`) <-> `draft1 listener` (`route_id = 0`): interoperates transparently, subject to the **destination** protocol's 65,536-byte frame cap (`draft1 -> draft2` supports payloads up to `65,495` bytes; `65,496–65,503`-byte payloads from `draft1` to `draft2` are rejected cleanly with `0x04` to the sender without truncating or disconnecting either session).
  - `draft2 dialer` (`route_id != 0`) -> `draft1 listener`: fails closed with `0x04` (`draft1` cannot carry non-zero return `route_id`).
- **SDK server isolation & scope boundaries**:
  - On the server SDK, each active `(PeerId, route_id != 0)` owns an isolated QUIC receive context (`DgramPair` + `SSL_new_listener`), verifying inner authenticated QUIC `PeerId == outer Relay PeerId` and active WSS generation, never leaking outgoing datagrams onto the UDP socket.
  - **Route lifetime (Relay liveness applies ONLY while on `.relay`).** Incomplete handshakes use `Limits.dial_timeout_ms`. The listener retires unused temporary routes after 2 seconds of inactivity. On an established ephemeral route whose **active path is `.relay`**, it sends authenticated Relay liveness probes after 5 seconds of silence. The 2.5-second reply deadline includes one retry and starts when the first authenticated challenge has been written to WSS. Local queueing does not start this deadline. When an ephemeral route's active path is `.direct`, Relay liveness probes are paused and direct ICE probes monitor liveness exclusively over the ICE carrier (Relay liveness resumes upon fallback to `.relay` when Relay is healthy). Relay probes do not extend the underlying QUIC idle timeout (about 30 seconds in the tested OpenSSL configuration).
  - **Control budget.** Each temporary dialer binding and each server-side temporary route reserves 1,200 bytes within `Limits.max_queued_bytes` for one control packet. Allow additional space for QUIC traffic. The dialer returns `error.ResourceExhausted` from `attachRelay` if it cannot reserve the slot. It discards pending packets on link loss but keeps the reservation across WSS reconnects until the binding is torn down. The listener drops an incoming packet if it cannot allocate a new route and refunds the slot when the route is removed, including on WSS generation loss. `BudgetSnapshot.queued_bytes` includes these reservations even when idle. `draft1` uses no such reservation.
  - **Per-instance ICE on ephemeral `draft2` routes (Stage 5F Batch 2)**:
    - Requires the opt-in ICE backend (`-Dlibjuice-prefix=...`; default zero-ICE builds return `error.IceUnavailable` with zero `juice_*` symbols). Static `automatic` path probing remains rejected (`error.InvalidRoute`) on `draft2` ephemeral dialers because they have no static direct UDP tuple.
    - Each server-side `EphemeralRelayRoute` inherits the peer's `IceConfig` (`RelayBinding.ice` or `RelayPeer.ice`) and owns its own independent ICE agent, carrier, `ice_epoch`, probe state, and `pathStatus()` strictly scoped to `(PeerId, route_id, WSS generation)`. Sibling instances sharing a `PeerId` never share ICE agents, carriers, or TLS probe exporter keys (`EXPORTER-octoii-net-direct-check-v1`).
    - Within the **same** ephemeral route, multiple connections (e.g. primary + bulk) follow the Stage 4B rules: exact same ALPN required, `ProtocolConfig.allow_direct_ice` enforced atomically at admission and ICE installation, and dynamic `registerProtocol(allow_direct_ice = false)` detaches that route's ICE carrier back to Relay. Sibling ephemeral routes of the same `PeerId` remain independent.
    - **Strict probe separation**: Relay liveness probes (`5 s` quiet / `2.5 s` timeout) traverse only Relay (`0x02`/`0x03`) while the route's active path is `.relay`; direct ICE probes traverse only the ICE carrier and never Relay. Promoting to `.direct` pauses Relay liveness probes; falling back to `.relay` (when Relay is healthy) resumes them cleanly.
    - **WSS disconnect / `0x04` while `.direct`**: An already-delivered validated `.direct` ephemeral connection (`active == .direct` with an active ICE carrier and `published == true`) survives Relay WSS disconnect/restart and Relay `0x04` (both server-side `0x04(peer, route_id != 0)` and dialer-side `0x04(target, 0)`) uninterrupted; any pending, in-flight, or unaccepted/queued handshake from the lost generation is fenced and never published onto a new generation. The surviving route's Relay leg is permanently fenced (`relay_failed = true`, `wss_gen = 0`, control slot refunded on the server; `direct_relay_lost = true` on the `draft2` dialer) so it can **never** silently re-attach to a future WSS generation or collide with fresh dialers on generation `N+1`. While `direct_relay_lost` is active on a `draft2` dialer `Endpoint`, new `connect*` calls to the same peer on that `Endpoint` fail closed with `error.NoRoute`. If the direct ICE path later fails (`direct_timeout`, policy drift, or `networkChanged` failure), the connection terminates explicitly with `error.ConnectionLost` (no automatic replay onto generation `N+1`), the route is reclaimed with zero residual timers or budget, and the same `Endpoint` can immediately dial fresh on generation `N+1`. Stale/delayed `0x04` frames from a superseded WSS generation are ignored and never pollute a new lease.
    - **Single-side `networkChanged` & re-negotiation**: Calling `networkChanged()` on one dialer detaches only that dialer's ICE carrier back to `.relay`; the server-side ephemeral route independently detects direct probe timeout (`reason = .direct_timeout`) and falls back to `.relay` without disturbing sibling instances, keeping existing streams byte-continuous. Calling `Connection.negotiateIce` on a fresh bidirectional stream after `.direct_timeout` retires the dead timed-out agent and upgrades that instance back to `.direct`.

## 6. Optional ICE signaling proposal

**Draft only.** This section describes a relay-first extension between
endpoints. The record layout in §6.1 is experimental. Existing
applications and the relay subprotocol in §4 remain unchanged.

1. Establish an authenticated, admitted connection under the requested
   application ALPN. Both peers must permit traversal and explicitly agree
   through their application protocol on a dedicated bidirectional stream.
   Without agreement keep the current path. Never reserve an application
   stream by position or inspect arbitrary stream contents for a signature.
2. Bind one attempt to that connection and stream. The application dialer
   requests traversal. The listener returns an offer or declines. The
   dialer returns an answer or declines. These roles concern signaling only.
   The first profile uses complete candidate sets, one offer and one answer.
   A new attempt uses a fresh stream and credentials. Ignore stale results.
3. Use the bounded records in §6.1 on the designated stream.
   Bound input before allocation. Reject unexpected ordering, unsupported
   versions, malformed records and trailing data. Keep credentials and
   candidates out of logs and relay metadata. Filter remote addresses
   against local network policy before starting checks.
4. ICE selection alone cannot authorize a path. Require fresh authenticated
   checks bound to the admitted connection and local attempt, including a
   1200-byte payload check. Keep application traffic on the current path
   until validation. Opposite directions may validate at different times.
   A candidate address never grants identity, admission or resource access.
5. Failure of traversal alone leaves a working relay connection usable.
   Cancellation, revocation or a network change invalidates pending checks.
   Apply §1 if the connection itself is lost. A later connection requires
   fresh admission and cannot reuse control messages from an earlier one.

The [SDK proposal](../adr/0002-optional-ice.md) separates local resource
policy from the peer contract. The [loopback experiment](../../experiments/ice/README.md)
uses a temporary probe tag. The direct probe wire format remains open.

### 6.1 Experimental control records

Each record contains a one-byte version (1), a one-byte type, an unsigned
two-byte big-endian payload length and exactly that many payload bytes.
The length excludes the four-byte header. Read across arbitrary QUIC stream
boundaries. Reject unknown types and versions without automatic downgrade.

| Type | Sender | Payload | Next action |
|---|---|---|---|
| 1 request | Dialer | Empty | Wait for offer or decline |
| 2 offer | Listener | Description | Listener sends FIN and waits for answer or decline |
| 3 answer | Dialer | Description | Dialer sends FIN |
| 4 decline | Either, in place of offer or answer | Empty | Sender sends FIN |

The receiver of an offer, answer or decline checks for FIN before using the
record. If the listener declines, the dialer responds only with FIN. Treat
early FIN, a second terminal record, trailing bytes or a missing FIN at the
deadline as failure. The same deadline covers all record reads and writes.
The application closes the stream on all outcomes. A retry needs a fresh
stream. This exchange does not acknowledge path promotion.

The loopback profile carries 1–4095 bytes of ICE description text, with
no NUL or fixed-size padding. Include one nonempty `a=ice-ufrag:`, one
nonempty `a=ice-pwd:` and 1–16 nonempty `a=candidate:` lines. The adapter
must validate syntax and address policy before use. Envelope checks alone
do not establish candidate validity. Full SDP interoperability, extensions
and policy for non-loopback addresses remain open.

Example headers in hex are `01 01 00 00` for a request, `01 02 01 00`
for an offer with 256 bytes, and `01 04 00 00` for a decline. This version
applies only inside the agreed stream. It changes neither application ALPN
nor the relay's WebSocket framing.
