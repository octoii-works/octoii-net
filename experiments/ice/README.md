# One ICE agent per peer pair

From the repository root on macOS arm64, use Zig 0.17.1, Go 1.27, Clang and an
OpenSSL 3.6.3 prefix containing static archives. Set OPENSSL_PREFIX if
Homebrew's openssl@3 is not the desired installation.

```sh
sh experiments/ice/run.sh
ROUNDS=5 sh experiments/ice/run.sh
OPTIMIZE=Debug sh experiments/ice/run.sh
```

The script fetches [libjuice v1.7.6](https://github.com/paullouisageneau/libjuice/releases/tag/v1.7.6),
checks its SHA-256 and builds the unmodified static library in a temporary
directory. It uses the same pinned source as the [idle probe](../idle/README.md).
The default SDK build has no libjuice dependency.

## Public API check

Run `bash experiments/consumer/run.sh --ice --static-openssl` separately.
The [external package](../consumer/ice.zig) uses the public single-peer
binding and negotiation API across four independent relay runs. Each run
checks for accidental UDP sends to the logical placeholder after teardown.

- **Normal.** Cancel a pending exchange and interrupt another during a
  partial header by changing networks. Deliver the rest of the old decline,
  negotiate on a fresh stream, change paths with outstanding data, negotiate
  again and revoke the established peer.
- **Revoke.** Revoke the peer while its offer is outstanding. The pending
  operation must return `PeerRevoked` and release its agent and timer.
- **Shutdown.** Two callers shut down a borrowed-runtime endpoint during
  negotiation. Both must complete, the attempt must return `EndpointClosed`
  and the host can still close its handles before deinitialization.
- **Budget.** Limit tracked heap memory to 256 KiB in this macOS fixture.
  Three consecutive negotiations must return `ResourceExhausted` before
  emitting a request. Check memory and timer refunds and keep exchanging
  data on the same relay stream.

The interruption tests bound cleanup to one second against a four-second
negotiation deadline. An ICE-enabled SDK unit test injects a delayed callback
into a detached agent while both queues are alive. It checks queue isolation
and memory refunds. It does not simulate calling into already freed memory.

The private tests
below share the SDK packet queue and probe encoding. They retain their
own wiring for fault injection, multiple peers and MUX.

## Bidirectional QUIC over ICE

Two processes each own one SDK endpoint, one local UDP forwarding socket
and one ICE agent. A private socketpair exchanges only SDP and barriers.
One side sends its offer first. The answerer applies it before gathering.
Both ICE agents bind to IPv4 loopback. No external STUN or TURN service
is configured.

Once ICE completes, both endpoints initiate QUIC connections to their
respective local forwarders. Neither endpoint is given the other process's
SDK ports. The forwarders call juice_send on the original encrypted
datagrams. The receive callback uses the SDK's QUIC header parser to
distinguish replies to the local dial from incoming connections. No
direction byte or application framing is added to the ICE payload.

Both connections must authenticate the expected Ed25519 peer, negotiate
the test ALPN and require hybrid key exchange. Each sends 32 × 32 KiB of
patterned data with per-frame acknowledgments. After one connection closes,
the other must deliver additional data on the existing stream and complete
both halves with FIN. Both processes check that ICE delivered datagrams to
both roles. Each run has a 25-second process deadline.

## Relay → ICE → Relay

Each round also runs the standalone Go relay with temporary TLS credentials
and two test peers. One client opens a QUIC connection via WSS relay and
starts a bidirectional data stream. A second stream on that authenticated
connection carries the [experimental version 1 records](../../docs/rfcs/0002-paths-and-relay.md#61-experimental-control-records).
The dialer sends a request. The listener sends the offer, and the dialer
answers. Each description uses only its actual byte length. The SDK test
suite exercises hand-encoded records, cancellation, competing attempts,
short reads, trailing bytes and isolation of an application stream.
The control deadline covers record I/O. The test driver still times ICE
completion separately.
The socketpair only synchronizes test phases here. No ICE signaling fields
are added to the relay protocol.

The switching runs use a private per-route carrier in place of the
forwarder. Each process installs it under the engine lock before connecting.
The ordinary UDP socket cannot inject into the carrier's synthetic tuple.
The SDK sends directly through juice_send. One libjuice callback produces
packets for one engine through a 32-slot queue (64 KiB payload storage per
process, outside the SDK budget). A full queue drops the new packet. The
existing engine drains at most 32 per route per tick. There is no extra
forwarding thread or forwarding socket in these runs. The SDK UDP sockets
and libjuice's own socket and worker remain. The callback never enters the
SDK. No public registration API is exposed.

Both endpoints explicitly select the ICE carrier once ICE completes (POLL
mode). Each verifies at least 32 incoming ICE datagrams during transfer.
Both then select relay again and destroy the agents before the final
transfer. The same data stream carries 64 KiB in each direction per phase
with phase-specific patterns and a final FIN in both directions. The fixed
dialer and listener roles in this test require no CID capture.

## Automatic fallback and recovery

The second CLI run enables automatic paths on both ends (120 ms interval,
90 ms timeout, two hits or misses, 600 ms minimum dwell). No manual switch
is issued. After the first verified direct phase, both carriers drop outgoing
SDK traffic while libjuice's own connectivity checks continue. The client
writes a marker once during the outage. The test requires an actual dropped
QUIC packet, a direct timeout on each end, and exact delivery of the marker
and the next 64 KiB each way via relay. Forwarding resumes and both peers
must validate the direct route again. The fourth phase repeats the data
check on the original stream before FIN. Switch counts must be 1, 2 and 3.

Raw SDK STUN probes failed to reach the receive callback with libjuice
1.7.6. The agent reported invalid STUN usernames and both peers timed out
waiting for promotion. On the ICE leg only, the experiment
replaces the four-byte STUN cookie with the test tag `OCP1`. It restores
the cookie before SDK authentication. Probes stay exactly 1200 bytes and
the adapter leaves ordinary QUIC packets unchanged. Delivery counts exclude
probes. The queue test checks invalid tags and lengths, tamper rejection,
FIFO order and overflow. This assumes the test's QUIC fixed bit. The tag
has no negotiated wire assignment and is not a production protocol.

## Two peers sharing one dialer

Two more CLI runs put three endpoints in one process. The control uses
POLL everywhere. The second uses MUX for both agents at A and POLL for
B and C so the two remote UDP ports are distinct. Before injecting loss,
the harness queries juice_get_selected_addresses and checks that A has
two different local addresses in POLL and exactly one in MUX. In both
runs A must see different remote addresses. A uses a single
outbound SDK engine and one WSS registration to dial B and C. The harness
counts exactly three relay TCP connections across all three endpoints.
Each edge starts on relay and exchanges its own SDP over a separate
authenticated QUIC stream. Both edges must promote independently. The test
compares SDK worker counts before and after adding C.

The fixture drops A–B traffic on both ICE legs and writes a marker once.
A–C carries a distinct pattern during the interruption. A–B must fall back
to relay and deliver the marker. After another exchange on both streams, A
revokes B and the harness destroys both A–B agents and B's endpoint.
Redialing the revoked identity must fail. The original A–C stream must
still deliver data both ways, with its switch count unchanged at one and
fresh ICE packet deliveries.

Each of the four agents has its own single-producer queue. The mesh
allocates the queue from the corresponding endpoint's budget before agent
creation (65,840 bytes per queue on macOS arm64). The allocation test limits
the budget to one queue and checks denial, refund and reuse. On teardown
the fixture revokes the route, detaches the carrier under the engine lock,
then destroys the agent before freeing the callback's queue. The SDK
worker and heap counts exclude libjuice internals. The queue is charged
as fixed storage, without charging each datagram again.

This test covers one connection direction per peer. The bidirectional
experiment above still uses a forwarder. The separate [idle benchmark](../idle/README.md)
checks port sharing at larger counts without moving QUIC over ICE.
Concurrent host teardown and a public carrier API remain open.

## Two identities sharing a remote UDP address

The last two CLI runs place A's MUX agents in ports 30000–30999 and
B and C in a separate MUX pool on ports 31000–31999. This models two
hosts within a single process. B and C have distinct authenticated keys
but advertise the same UDP address. A first establishes A–B over MUX.
For each new edge the remote sends its offer on the authenticated relay
stream before A creates its local agent. The fixture compares the single
IPv4 loopback host candidate with the existing selected remote address.

- On a match A allocates an independent POLL agent for C. The test queries
  both selected pairs and requires equal remote and different local addresses.
- With the same offer, the negative test injects a failure at POLL agent
  creation. A signals the decision over the control stream. C releases its
  unused agent. Both data stream endpoints must stay on relay with zero
  switches and zero ICE data deliveries.

In both cases the harness interleaves four bidirectional exchanges on each
edge, destroys C and exchanges another pattern over the original A–B stream.
A–B must keep exactly one promotion and fresh ICE traffic throughout.
The decision is made before any C connectivity checks against A's shared
socket. It avoids the collision in this fixture. It does not repair a failed
MUX session in place. The unmodified two-process same-tuple control in
[the idle probe](../idle/README.md) still times out on its second pair.

The single-candidate parser and fixed-size signaling records are test code.
A multi-candidate offer, concurrent attempts, trickle ICE, NAT rebinding or
a peer-reflexive candidate can invalidate an early address comparison.
A production adapter needs a bounded negotiation deadline and a way to
abandon an ambiguous attempt while keeping the authenticated relay path.
Keep socket sharing and fallback policy internal. The peer key remains the
identity and only authenticated path probes can promote a route.

## Result and limits

Five consecutive ReleaseSafe runs passed in each of POLL and MUX mode on
macOS arm64. This avoids the earlier two-agent same-address case by sharing
one ICE session between the two QUIC directions. It does not fix that
upstream case.

The bidirectional fixture tracks one outbound connection ID per process, does not handle
CID rotation, and uses a forwarding thread and extra local UDP hop for
isolation. The SDK must continue using its live connection registry for
multi-connection dispatch. The fixture's public identities and local SDP
exchange are for testing only. The switching test also passed five consecutive ReleaseSafe rounds
on loopback. The outage simulates a silent data-path failure. ICE consent loss,
agent restart, real NAT traversal, mobility and mobile power use remain
unverified.
