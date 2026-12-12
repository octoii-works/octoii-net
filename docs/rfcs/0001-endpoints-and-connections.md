# RFC 0001 · Endpoints and authenticated connections

**Status** — Draft for review. This document proposes the first direct connection profile. It reserves no public protocol identifiers. No interoperable implementation is claimed.

## 1. Scope

An application asks to reach a particular peer using one application protocol. It can use a new IP address without changing the peer it trusts. The same endpoint can accept connections for several protocols. Each connection negotiates exactly one protocol.

The SDK owns connection establishment, authentication, flow control, path changes and termination. The application owns enrollment, service discovery policy, authorization of operations, message boundaries and recovery after disconnection. No virtual interface, system route, DNS override, shell access or generic port exposure is required. The relay is an optional deployment described in [RFC 0002](0002-paths-and-relay.md).

[RFC 0004](0004-endpoint-embedding.md) defines endpoint ownership, buffer lifetimes and shutdown for embedded applications.

**Example.** A laptop has already enrolled a workstation. It knows two addresses for that workstation. The laptop can race the two addresses, but it must prove the same workstation identity on either path before sending a request. The workstation can admit file transfer and reject an interactive shell for the same laptop.

## 2. Identities and trust inputs

| Value | Scope | Contract |
|---|---|---|
| Peer identity | One endpoint signing key | Proposed direct profile uses the 32 raw bytes of an Ed25519 verification key. |
| Address candidate | One possible route | Contains an address, origin and expiry. A candidate may expire without revoking a peer. |
| Application protocol | One connection | An application-owned, nonempty ALPN byte string of at most 255 bytes. Comparison is byte exact. |
| Connection handle | One authenticated connection | Local and opaque. Never use a handle, source IP or QUIC connection ID as a principal. |

The caller supplies the expected peer key through the enrollment boundary in [RFC 0003](0003-device-trust.md). Enrollment UX and root storage are outside this RFC. Discovery hints cannot create trust. Key replacement requires an explicit trust update. A new key cannot inherit authority by presenting a familiar name.

The caller registers a separate admission policy for each ALPN. Missing policy, no handler, expired trust, denial and policy timeout all fail closed. An admission decision covers the authenticated peer and negotiated ALPN only. Data decryption keys and application privileges are separate decisions.

## 3. Direct connection profile

Use [QUIC v1](https://www.rfc-editor.org/rfc/rfc9000.html) over UDP with [TLS 1.3 for QUIC](https://www.rfc-editor.org/rfc/rfc9001.html). Both peers authenticate during the handshake. Use [ALPN](https://www.rfc-editor.org/rfc/rfc7301.html) to select the requested application. Do not add an independent application handshake to prove possession of the same key.

Proposed certificate binding for interoperability testing:

1. Each side presents a single self-signed X.509 leaf with an Ed25519 subject key, a valid time interval, digital signature usage, and the appropriate client or server authentication usage. Reject malformed certificates, unsupported critical extensions, CA certificates and invalid self-signatures.
2. Verify the TLS transcript and CertificateVerify through the TLS stack. Extract the public key according to [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html). The dialer requires an exact match to the enrolled peer key. The listener evaluates the authenticated client key against its admission policy. This profile uses pinned keys, not public DNS names, as the peer identity.
3. Negotiate the requested ALPN on both ends. No default handler or fallback protocol is allowed. Reject early application data. Disable session resumption in the first profile until fresh admission and revocation tests cover it.
4. Publish the connection to local application code only after the handshake and local admission succeed. Local readiness does not prove that the remote application accepted an operation.

Hybrid key exchange may be required by local policy. If required, a classical-only handshake fails. Key exchange and certificate authentication are separate security properties. This draft makes no post-quantum authentication claim.

## 4. Lifecycle and failure

| State | Permitted work | Exit |
|---|---|---|
| Dialing | Select allowed candidates within one deadline and concurrency budget | Start handshake or fail |
| Authenticating | Verify identity, protocol and admission | Publish one winner or fail |
| Ready | Open or accept streams, validate candidate paths | Drain, revoke or lose connectivity |
| Draining | Refuse new work and finish accepted work within a deadline | Close or abort |
| Closed | Return the terminal cause to all waiters | Terminal |

The dialer selects at most one winner per dial attempt and closes losing attempts. A listener can observe multiple authenticated connections from one peer. Applications must not infer exactly-once execution from a connection event. Canceling a dial releases all its probes and pending streams.

Policy revocation must invalidate pending admissions, prevent new streams and terminate matching connections, including those currently changing paths. Recheck policy at publication to close the race with revocation. No buffered application data may be newly dispatched after local revocation takes effect. Already delivered bytes cannot be recalled.

Expose distinct local outcomes for cancellation, deadline, no route, identity mismatch, protocol mismatch, admission denial, resource exhaustion and connection loss. Do not send detailed policy reasons to unauthenticated peers. Never respond to an authentication failure by weakening trust or changing the requested ALPN.

## 5. Data delivery

- **Streams.** Support unidirectional and bidirectional QUIC streams. Each direction carries ordered bytes with independent completion. FIN follows the last byte. A reset reports abnormal termination. Stopping a reader must unblock its producer through cancellation or flow control. No ordering is implied between streams.
- **Scheduling.** Applications may suggest latency-sensitive, interactive or bulk service. Endpoints enforce fair progress and reserve capacity for control. A priority hint confers no privilege. All traffic shares congestion limits.
- **Optional datagrams.** Only offer [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html) when negotiated and supported by the active route. Preserve message boundaries. Loss, duplication and reordering must be tolerated by consumers. Report current send size and reject oversize messages without implicit fragmentation. Never substitute a reliable stream. Application headers, sequencing and codecs remain opaque.
- **Bounds.** Every endpoint supplies finite defaults for handshake, admission, stream, queue-byte and per-peer limits. Applications may override these limits within supported bounds. Charge before allocation. Under pressure apply stream backpressure, drop expired datagrams and reject new work before evicting unrelated peers. A stalled reader may not cause unbounded buffering.

## 6. Release gates

A direct-only prototype must run between two independently started endpoints without a relay, discovery service or account. Capture outcomes and peak memory for each case.

| Exercise | Required observation |
|---|---|
| Two ALPNs, one listener | Only the negotiated handler receives bytes. Unknown protocol fails. |
| Correct address, wrong key | No application dispatch, no trust update. |
| Valid client, denied protocol | No handler invocation or detailed policy disclosure. |
| Revoke during handshake and during bulk transfer | No late publication. Pending I/O wakes with a terminal cause. |
| Simultaneous dials and cancellation | One local winner per dial. No orphan probes or duplicate application sends. |
| Half-close one direction | Reverse traffic drains correctly. Reset remains distinguishable from FIN. |
| Slow reader plus interactive stream | Queue and stream counts stay within configured bounds. Both eligible streams make progress. |

Before freezing this profile, publish certificate fixtures, negative cases, a cross-implementation handshake transcript and measured limit defaults. Certificate representation, required hybrid groups and enrollment UX remain review items. Language, ABI, libraries and packaging belong in implementation decisions.
