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
