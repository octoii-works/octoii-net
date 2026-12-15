# RFC 0005: Self-Hosted Relay First-Pairing and Dynamic Peer Routes (Stage 6D Design)

- **Status**: Proposed design contract (Stage 6D; **not implemented in Stage 6A**)
- **Baseline**: `v0.1.0` + `octoii-relay.draft1` / `octoii-relay.draft2` (RFC 0002) + Stage 6A (`PeerAddress`)

## 1. Current Limits of `octoii-relay` (`draft1` and `draft2`)

The existing standalone Go Relay (`relay/`) intentionally keeps operational state minimal:
- **Static peer allowlist**: Allowed client/host Ed25519 `PeerId`s are loaded from a static `-allow-file` at process startup. An unknown device cannot reach a Host through the Relay until the operator edits the allowlist and restarts the Relay.
- **Preconfigured peer slots**: SDK endpoints (`attachRelay` / `attachRelayPeers`) fix their peer route list at attachment time.
- **Single stable listener**: `draft2` supports one stable listener (`route_id = 0`) plus multiple concurrent ephemeral dialers (`route_id != 0`) per `PeerId`, all subject to the same static allowlist.

These limits make **first-time pairing across UDP-blocked / double-NAT networks** impossible without manually pre-provisioning the new device's public key onto the Relay first.

## 2. Design Goals and Non-Goals

- **Preserve `draft1` and `draft2` unchanged**: Any new capability MUST be negotiated via an explicit WebSocket subprotocol extension (e.g., `octoii-relay.draft3` or explicit extension negotiation) so `draft1` and `draft2` clients/servers remain 100% wire-compatible.
- **Separate Host listen permission from device contact permission**: The self-hosted Relay operator provisions only the **Host** identity (or a small operator-configured Host set) with permission to register a stable listener and manage its own bounded device authorizations. A device's right to contact Host `H` is scoped strictly to `H` and never grants the device permission to listen as `H`, contact another Host `H2`, or authorize application execution.
- **Zero centralized dependencies**: No user accounts, vendor SDKs, central directories, or billing/control-plane services. A single self-hosted `octoii-relay` binary remains sufficient.

## 3. Scoped Temporary Pairing Ingress (Unknown Device First Contact)

1. **Bounded, expiring, single-use Host ingress**:
   - A provisioned Host `H` asks its attached Relay to open a temporary pairing ingress slot bound to `H`'s active Relay lease:
     * Bounded lifetime (e.g., short UTC/monotonic TTL enforced by both Host and Relay).
     * Single-use, with bounded byte and packet rates. Atomically reserve the slot for one authenticated device and attempt ID. Retries of the same claim are idempotent. Reject competing claims. Approval, rejection, cancellation, lease loss or expiry retires the slot. A subsequent attempt requires a fresh invitation.
     * Scoped strictly to reaching `H` (the Relay forwards packets from that temporary ingress **only** to `H`'s pairing route and **only** while the slot is open).
   - The Relay issues (or binds to) an opaque short-lived **Relay pairing capability token** separate from the public `PeerAddress`.
2. **Application invitation composition**:
   - The Host application combines its public `PeerAddress` (carrying `H`'s `PeerId`, optional direct hints, and the Relay's numeric `RelayHint`) with the separate pairing capability token and application-level pairing proof/SAS data into an **application invitation** (never stored inside `PeerAddress` itself).
3. **Inner pairing ALPN & zero Relay execution authority**:
   - The unknown device authenticates its own Ed25519 key in the inner QUIC/TLS 1.3 handshake and connects using a dedicated **pairing-only ALPN** (distinct from execution ALPNs).
   - The Relay authenticates the outer device key and binds the temporary route to that key and Host lease. The Host SDK checks that the inner peer matches this key and restricts the route to the pairing ALPN before application dispatch. This restriction still applies if the device is later approved. Relay routing grants no execution rights.
   - The Host enforces the pairing ALPN in its `admission_fn`, rejecting any execution ALPN from an unapproved peer even if packets arrive through the pairing ingress.

## 4. Approval, Connection Separation, and Same-Route ALPN Rules

1. **Identity verification and authoritative approval**:
   - Over the pairing connection, the application verifies the device's `PeerId` (e.g., out-of-band SAS/QR verification and explicit Host user approval) and persists the authoritative device relationship in Host application storage.
2. **Mandatory teardown and fresh execution connection**:
   - Once approved (or rejected), the pairing connection MUST be closed and the pairing ingress retired.
   - Subsequent application work opens a **fresh connection** on the execution ALPN using the Host's newly authorized steady-state route—never upgrading a pairing connection in place, and always honoring existing same-route ALPN isolation rules (RFC 0002 / ICE 4B).

## 5. Dynamic Peer Routes and Versioned Lease Synchronization

To allow an approved device to reconnect without the pairing invitation (and without restarting the Relay or Host):

1. **Versioned desired peer set per Host lease**:
   - The Host maintains a monotonically increasing `desired_rev: u64` describing the bounded set of authorized device `PeerId`s permitted to contact Host `H` over the Relay.
   - The Relay maintains `applied_rev: u64` scoped to Host `H`'s active WSS lease and acknowledges every applied revision back to the Host so the Host can observe exact convergence (`applied_rev == desired_rev`).
2. **Atomic, idempotent updates without disrupting unaffected peers**:
   - The first implementation uses bounded full snapshots. Sync frames carry `(lease_gen, rev)` and are applied atomically and idempotently.
   - Adding or removing device `D2` MUST NOT evict or disrupt existing sessions for unaffected device `D1`.
3. **Failure, concurrency, and recovery semantics**:
   - **Simultaneous claims / duplicate listeners**: Preserves `draft2`'s single-stable-listener invariant per Host `PeerId` (`409 Conflict` / `DuplicateRegistration`).
   - **Lost acknowledgements & retries**: A repeat of the same snapshot at the same revision returns the same acknowledgement. Reject different content at the same revision. Ignore acknowledgements for other leases and stale revisions. If sync fails after local approval, retain approval and expose pending reachability. Retry without another scan. A fresh device session presents its authenticated identity and target Host, without the spent invitation. The Relay checks current membership for that target before forwarding.
   - **Failed sync & Relay restart**: On WSS disconnect or Relay restart (new `lease_gen`), the Relay starts with an empty dynamic device table (`applied_rev = 0`) and the Host performs a **full-state restoration** of its authoritative desired peer set before resuming normal steady-state routing. No stale authorization from an old lease survives silently.

## 6. Invitation Closure vs Device Revocation

1. **Closing or expiring an invitation**:
   - Affects **only** pending/unapproved pairing work tied to that invitation slot. It NEVER terminates already-approved devices or execution connections.
2. **Device revocation**:
   - **Local enforcement first**: First persist the denial and block application admission and execution on every Host endpoint. Then call `try endpoint.revokePeer(device_id)` on each affected endpoint, including while the Relay is unreachable. If storing a missing record returns `OutOfMemory`, keep the application denial in force and retry. Closing existing connections alone cannot prevent a future handshake. Restore denials before accepting traffic on restart.
   - **Relay synchronization**: The Host increments `desired_rev` to remove `device_id` from the Relay's dynamic peer set and retries synchronization upon Relay reconnection. A stale Relay may still deliver packets. Reject unauthorized work locally regardless of synchronization state.
   - **Explicit re-approval required**: Restoring a revoked identity requires explicit Host approval and both local `enrollPeer(device_id, ...)` and a newer `desired_rev` re-authorizing `device_id` on the Relay.

## 7. Future Stage 6D Acceptance Gate (Explicitly Separate from Stage 6A)

Stage 6A verifies loopback `PeerAddress` encoding, export, and preconfigured Relay hint selection only. Stage 6D will NOT be marked complete until an automated **UDP-blocked end-to-end test** (independent OS processes, direct UDP blocked/dropped so 100% of traffic must traverse the self-hosted Relay) passes the complete lifecycle:
1. Provisioned Host opens a bounded single-use pairing ingress and generates an invitation (`PeerAddress` + separate capability).
2. Unknown device (absent from Relay static allowlist) scans/decodes invitation, connects over Relay on pairing ALPN, and fails closed if it attempts an execution ALPN before approval.
3. Host verifies identity, approves device, pushes `desired_rev` to Relay (`applied_rev` observed), closes pairing connection, and retires the invitation (proving replay of the spent invitation fails closed).
4. Device opens a fresh execution connection without the invitation and exchanges verified bidirectional bytes.
5. Client restart, Host restart (full-state restoration), and Relay restart (new `lease_gen` + full-state sync) all allow the approved device to re-dial **without** the original invitation.
6. Host revokes the device (both online and across a Relay outage / late-callback window): active connections terminate immediately, re-dial fails closed, and unrelated approved devices remain unaffected.
7. Race two distinct devices for one invitation. Verify at most one approval, no late dispatch after cancellation or lease replacement, and no disruption to an unrelated active execution stream.
8. Lose a synchronization acknowledgement, retry the identical snapshot, reject conflicting content at the same revision, and ensure an old acknowledgement cannot restore a revoked device.
