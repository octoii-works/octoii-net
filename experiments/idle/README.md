# Direct endpoint resource probe

Run from the project root on macOS arm64 with Zig 0.17.1, Clang and an
OpenSSL 3.6.3 prefix containing static archives.

```sh
sh experiments/idle/run.sh
sh experiments/idle/run.sh --ice
sh experiments/idle/run.sh --ice --same-tuple
```

The first command needs no ICE dependency or network service. The second
downloads the [libjuice v1.7.6 release source](https://github.com/paullouisageneau/libjuice/releases/tag/v1.7.6),
checks its SHA-256, and builds the unmodified static library in a temporary
directory with the upstream Makefile and NO_SERVER=1. No libjuice code or
binary is distributed here. The last command adds a compatibility check
and exits 2 if that check fails. The ICE tests use explicit loopback binds,
no public STUN server and no TURN allocation.

## Method

Each row starts fresh processes with one measured dialer and a separate
responder. Both require hybrid KEX. The direct rows use one remote peer,
including the zero-connection client baseline. The multi rows use distinct
identities and listener ports. POLL and MUX use the same distinct-peer setup
with one additional, established ICE agent per connection on each side.
The remote ICE agents use POLL for distinct UDP addresses. Each agent must
complete ICE and receive a byte tagged with the correct agent index before
sampling. QUIC continues over the SDK's direct UDP path. This isolates the
cost of coexisting with ICE. It does not measure QUIC over ICE or NAT traversal.

After a 400 ms settling period the client samples three idle seconds. CPU
is user plus system process time divided by wall time, with one core at
100%. Interrupt wakeups are the delta of macOS ri_interrupt_wkups per
second, not energy measurements. FD totals include stdio and the control
socket. RSS includes OpenSSL and other process memory. Tracked bytes are
the SDK snapshot and exclude OpenSSL, ICE, thread stacks and kernel buffers.

After sampling, one connection exchanges 110 sequential one-byte echoes.
P99 uses the nearest rank after discarding ten warmups. The last column
is the maximum wake latency from 20 cancellation requests on a blocked
read, issued after a 2 ms sleep. Zero-connection latency entries are
placeholders. Timings do not describe a loaded or wide-area network.

## Observations

[One run](macos-arm64.csv) used ReleaseFast, static OpenSSL and a stripped
Mach-O. With 64 distinct peers the dialer used five FDs, two threads and
10.98 MiB RSS. Adding 64 POLL agents yielded 71 FDs and 15.64 MiB. MUX
yielded six FDs and 15.39 MiB. Both added one thread. The optional build
grew from 4,787,672 to 4,905,480 bytes including the ICE measurement code.
These are short samples on one host, not release thresholds.

With the same probe before adjusting the direct pump, the 64-peer row
measured 44.71% CPU and 338 interrupt wakeups/s. After removing redundant
per-connection event processing and bounding idle waits by the shared
OpenSSL timer and 20 ms, the row measured 1.29% and 48.5/s. Routes that
receive from the relay retain a 2 ms polling bound because new BIO data
does not wake the UDP socket.

A [repeat measurement](ice-ports-macos-arm64.csv) checks all selected ICE
addresses before sampling. With 1, 16 and 64 distinct remotes, MUX selected
one local UDP address in each run and the dialer held six FDs. POLL selected
one address per peer. Both modes used three process threads. At 64 peers,
RSS was 15.30 MiB for MUX and 15.64 MiB for POLL. Treat descriptor savings
as the main observation. These samples do not establish an energy or
latency advantage. For actual QUIC over two simultaneous ICE paths, see
the [three-endpoint experiment](../ice/README.md#two-peers-sharing-one-dialer).

The separate same-tuple check used MUX at both ends and two agents per
process. The second pair did not complete within five seconds in three
runs. This resembles [upstream PR 364](https://github.com/paullouisageneau/libjuice/pull/364).
The test does not establish the root cause. Do not assume independent
sessions to a shared remote tuple can use this mode. An iOS arm64
client-only static link succeeded with the iOS 27.2 SDK and a deployment
target of 17.0. No device, Android, Linux or Windows runs were performed.
