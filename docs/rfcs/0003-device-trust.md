# RFC 0003 · Device trust and cryptographic operations

**Status** — Draft for review. Defines the boundary between enrollment,
transport authentication, and optional cryptographic operations. No new
wire identifiers, storage formats, or permanent algorithm assignments.

## 1. Three separate decisions

| Question | Decision owner | Result |
|---|---|---|
| Which key belongs to the intended device? | Local enrollment policy | Trusted peer binding |
| Did this endpoint prove possession of that key for this connection? | [Connection profile](0001-endpoints-and-connections.md) | Authenticated peer and application protocol |
| May this peer read data or perform an operation? | Application | Decision scoped to the requested operation |

Knowing a display name, network address, discovery result, or relay account
is insufficient to authorize any of these steps. A relay may deny forwarding.
It cannot enroll a peer or confer application permissions.

## 2. Enrollment and key changes

The application controls how a user verifies a peer. The minimum direct
profile accepts an explicitly provisioned peer public key. An interactive
pairing design must additionally bind both peers, their roles, intended
application, key purposes, and fresh challenges to a user-verified transcript.
This draft does not specify a pairing code format.

1. A discovered candidate remains untrusted. Limit pending candidates and
   expire pairing attempts on a monotonic deadline.
2. Verify possession of the candidate key and authenticate the binding through
   an independent trusted channel. For manual provisioning, compare the full
   fingerprint through that channel. Never approve a short display label alone.
3. Commit the verified binding only after local policy accepts it. Concurrent
   attempts must not overwrite a conflicting binding. A repeated confirmation
   of the same binding may be idempotent.
4. On replacement, require independent approval of the new key. Invalidate
   pending admissions and connections for the replaced key. Never copy
   application roles, group keys, or storage permissions to its replacement.
5. On revocation, fence in-flight handshakes before notifying applications.
   Reject new use of the revoked binding even if a discovery cache still lists it.

A host may store several purpose-specific keys under a local device label.
The label is never a wire identity. In the proposed direct profile a changed
transport key means a different peer identity.

## 3. Optional cryptographic operations

Applications may use the following operations independently of discovery,
network access, relay credentials, or a running endpoint. Callers supply
trusted key references, context bytes, and cryptographic randomness as needed.

| Operation | Required inputs | Success means |
|---|---|---|
| Sign or verify | Exact profile, purpose, application domain, key and message | A signature covers those exact inputs |
| Seal or open a short secret | Exact profile, recipient key, application domain, context and associated data | The recipient can authenticate and recover the secret under the specified profile |

Use separate keys for endpoint authentication, application signing and
recipient encapsulation. Reject wrong-purpose keys and ambiguous encodings.
Never expose an unrestricted signing interface to remote callers. Treat
authentication failure as terminal for the selected profile. Failed opens
release no partial output. A successful base-mode envelope open alone does
not identify its sender.

For offline confidentiality, prioritize [ML-KEM](https://doi.org/10.6028/NIST.FIPS.203)
and for durable signatures prioritize [ML-DSA](https://doi.org/10.6028/NIST.FIPS.204).
ML-KEM-768 and ML-DSA-65 are candidates. Require a reviewed envelope construction,
precise domain separation, bounded inputs and independent vectors before enabling
a profile. Never silently fall back to a classical-only profile. The experimental
transport identity in RFC 0001 makes no post-quantum authentication claim.

## 4. Application boundary

A storage application chooses its authority, membership revisions, epoch
secrets, recipient set, record encoding, rollback checkpoints and recovery
policy. Net can verify signatures and seal a key for each recipient. It cannot
decide which devices deserve that key or whether a signed record is current.
A transport revocation cannot erase plaintext or keys already held by a device.

## 5. Acceptance cases

- Change a peer address while retaining its key. Admission still requires the
  same peer proof. Substitute a different key at the old address and reject it.
- Replay a pairing confirmation for a different peer, protocol or expired
  attempt. No new trust binding may be stored.
- Revoke while a relay path is being validated. The attempt cannot publish
  a connection after the revocation fence.
- Change any purpose, domain, recipient, profile or associated data. The
  corresponding cryptographic operation must reject the substitution.
- Verify a signed message and open a recipient envelope with network access
  disabled. Neither operation creates a paired peer or grants service access.
