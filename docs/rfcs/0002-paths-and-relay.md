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
