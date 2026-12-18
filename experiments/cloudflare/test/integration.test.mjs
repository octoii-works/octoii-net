import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import {
  CAP_REQUIRED_F2,
  CTRL_ERR_CONFLICTING_REVISION,
  CTRL_ERR_INVALID_CONTACT,
  CTRL_ERR_INVITE_CONFLICT,
  CTRL_ERR_LEASE_MISMATCH,
  CTRL_ERR_QUOTA_EXCEEDED,
  CTRL_ERR_STALE_REVISION,
  HEADER_CONTROL_BIND,
  HEADER_INVITE_CLAIM,
  HEADER_ROLE,
  HEADER_TARGET,
  HTTP_EQUIV_CONFLICT,
  HTTP_EQUIV_FORBIDDEN,
  HTTP_EQUIV_SERVICE_UNAVAILABLE,
  INVITE_CLAIM_ACTION_ACCEPT,
  INVITE_CLAIM_ACTION_REJECT,
  INVITE_CLOSE_CLAIM_REJECTED,
  INVITE_CLOSE_DIALER_GONE,
  INVITE_CLOSE_EXPIRED,
  INVITE_CLOSE_HOST_CLOSED,
  MAX_PAYLOAD_BYTES,
  ROLE_CONTROL,
  ROLE_INVITE_DIALER,
  ROLE_MANAGED_LISTENER,
  ROLE_SCOPED_DIALER,
  ROLE_VALUE_DIALER,
  ROLE_VALUE_LISTENER,
  ROUTE_ID_INVITE_FLAG,
  SUBPROTOCOL_CONTROL,
  SUBPROTOCOL_DATA,
  bytesToHex,
  decodeDeliver,
  encodeCtrlCloseInvite,
  encodeCtrlInviteClaimAck,
  encodeCtrlOpenInvite,
  encodeCtrlSyncContacts,
  encodeDeliverAck,
  encodeSend,
  hashInviteClaimSecret,
  isInviteRouteId,
  isOrdinaryRouteId,
} from "../src/protocol.mjs";

import {
  ZERO_CONTEXT,
  buildProofFrame,
  connectControl,
  connectInviteDialer,
  connectManagedHost,
  connectManagedListener,
  connectScopedDialer,
  expectCtrlError,
  expectCtrlInviteAck,
  expectCtrlInviteClaimed,
  expectCtrlInviteClosed,
  expectCtrlSyncAck,
  expectDeliver,
  expectRegisterError,
  expectRegistered,
  expectUnavailable,
  generateIdentity,
  hostRelayPath,
  openAndReceiveChallenge,
  sortPeers,
  startRelay,
  syncContacts,
  waitForStats,
} from "./harness.mjs";

function text(value) {
  return new TextEncoder().encode(value);
}

function randomSecret() {
  const out = new Uint8Array(32);
  crypto.getRandomValues(out);
  return out;
}

function terminateAll(clients) {
  for (const client of clients) {
    try {
      client?.ws?.terminate();
    } catch {
      // Ignore cleanup errors.
    }
  }
}

async function waitClosedOrIgnore(client, timeoutMs = 1500) {
  try {
    return await client.waitClosed(timeoutMs);
  } catch {
    return null;
  }
}

test("minimal slice: managed Host and two scoped dialers exchange bidirectional payloads", async () => {
  const hostId = await generateIdentity();
  const dialerA = await generateIdentity();
  const dialerB = await generateIdentity();
  const relay = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex });
  const clients = [];
  try {
    const health = await relay.health();
    assert.equal(health.status, 200);
    assert.equal(health.body.ok, true);
    assert.deepEqual(health.body.subprotocols, [SUBPROTOCOL_DATA, SUBPROTOCOL_CONTROL]);

    const host = await connectManagedHost(relay, hostId);
    clients.push(host.control, host.listener);
    assert.equal(host.hello.flags, CAP_REQUIRED_F2);
    assert.equal(host.hello.maxContacts, relay.config.maxContacts);
    assert.ok(host.leaseId >= 1n);

    const syncAck = await syncContacts(host.control, host.leaseId, 1n, 1n, [
      dialerA.publicKey,
      dialerB.publicKey,
    ]);
    assert.equal(syncAck.appliedRevision, 1n);
    assert.equal(syncAck.contactCount, 2);

    const a = await connectScopedDialer(relay, hostId, dialerA);
    const b = await connectScopedDialer(relay, hostId, dialerB);
    clients.push(a.client, b.client);
    assert.ok(isOrdinaryRouteId(a.routeId));
    assert.ok(isOrdinaryRouteId(b.routeId));
    assert.notEqual(a.routeId, b.routeId);

    // Dialer A -> Host -> Dialer A
    const aToHost = text("hello-from-a");
    a.client.send(encodeSend(hostId.publicKey, 0n, aToHost));
    const fromA = await expectDeliver(host.listener);
    assert.equal(bytesToHex(fromA.srcPeer), dialerA.publicKeyHex);
    assert.equal(fromA.srcRouteId, a.routeId);
    assert.deepEqual(new Uint8Array(fromA.payload), aToHost);
    host.listener.send(encodeDeliverAck(aToHost.length));

    const hostToA = text("reply-to-a");
    host.listener.send(encodeSend(dialerA.publicKey, a.routeId, hostToA));
    const toA = await expectDeliver(a.client);
    assert.equal(bytesToHex(toA.srcPeer), hostId.publicKeyHex);
    assert.equal(toA.srcRouteId, 0n);
    assert.deepEqual(new Uint8Array(toA.payload), hostToA);
    a.client.send(encodeDeliverAck(hostToA.length));

    // Dialer B -> Host -> Dialer B
    const bToHost = text("hello-from-b");
    b.client.send(encodeSend(hostId.publicKey, 0n, bToHost));
    const fromB = await expectDeliver(host.listener);
    assert.equal(bytesToHex(fromB.srcPeer), dialerB.publicKeyHex);
    assert.equal(fromB.srcRouteId, b.routeId);
    assert.deepEqual(new Uint8Array(fromB.payload), bToHost);

    const hostToB = text("reply-to-b");
    host.listener.send(encodeSend(dialerB.publicKey, b.routeId, hostToB));
    const toB = await expectDeliver(b.client);
    assert.equal(bytesToHex(toB.srcPeer), hostId.publicKeyHex);
    assert.equal(toB.srcRouteId, 0n);
    assert.deepEqual(new Uint8Array(toB.payload), hostToB);
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("Worker ingress enforces HTTPS in production, config validation, static 501, path/header checks, and gated stats", async () => {
  const hostId = await generateIdentity();
  const foreignId = await generateIdentity();

  // 1. Production mode (LOCAL_TEST_ONLY unset) rejects plaintext HTTP!
  {
    const prodRelay = await startRelay({
      hostPublicKeyHex: hostId.publicKeyHex,
      localTestOnly: false,
      enableDebugStats: false,
    });
    try {
      const plainHealth = await prodRelay.mf.dispatchFetch(`${prodRelay.origin}/healthz`);
      assert.equal(plainHealth.status, 400);
      const httpsHealth = await prodRelay.mf.dispatchFetch("https://relay.example.com/healthz");
      assert.equal(httpsHealth.status, 200);
      const plainStats = await prodRelay.mf.dispatchFetch("https://relay.example.com/__debug/stats");
      assert.equal(plainStats.status, 404);
    } finally {
      await prodRelay.dispose();
    }
  }

  // 2. Placeholder HOST_PUBLIC_KEY or AUTHORITY fails closed with 503.
  {
    const badHostRelay = await startRelay({
      hostPublicKeyHex: hostId.publicKeyHex,
      rawBindings: { HOST_PUBLIC_KEY: "REPLACE_WITH_HOST_PEER_ID" },
    });
    try {
      const resp = await badHostRelay.mf.dispatchFetch(`${badHostRelay.origin}${hostRelayPath(hostId.publicKeyHex)}`);
      assert.equal(resp.status, 503);
    } finally {
      await badHostRelay.dispose();
    }

    const badAuthRelay = await startRelay({
      hostPublicKeyHex: hostId.publicKeyHex,
      rawBindings: { AUTHORITY: "REPLACE_WITH_PUBLIC_DNS_NAME:443" },
    });
    try {
      const resp = await badAuthRelay.mf.dispatchFetch(`${badAuthRelay.origin}${hostRelayPath(hostId.publicKeyHex)}`);
      assert.equal(resp.status, 503);
    } finally {
      await badAuthRelay.dispose();
    }
  }

  // 3. Normal configured Worker rejects bad paths, non-upgrade, bad subprotocol, static mode (501), target mismatch (403), and gated stats.
  const relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    enableDebugStats: false,
  });
  try {
    assert.equal((await relay.mf.dispatchFetch(`${relay.origin}/__debug/stats`)).status, 404);
    assert.equal((await relay.mf.dispatchFetch(`${relay.origin}/relay`)).status, 404);
    assert.equal((await relay.mf.dispatchFetch(`${relay.origin}${hostRelayPath(foreignId.publicKeyHex)}`)).status, 404);
    assert.equal(
      (await relay.mf.dispatchFetch(`${relay.origin}/v1/hosts/${hostId.publicKeyHex.toUpperCase()}/relay`)).status,
      404,
    );
    assert.equal((await relay.mf.dispatchFetch(`${relay.origin}${relay.relayPath}`)).status, 426);

    // Wrong or legacy feasibility subprotocol -> 400
    assert.equal(
      (
        await relay.mf.dispatchFetch(`${relay.origin}${relay.relayPath}`, {
          headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": "octoii-cloudflare-feasibility.v1" },
        })
      ).status,
      400,
    );
    // Ambiguous multiple subprotocols -> 400
    assert.equal(
      (
        await relay.mf.dispatchFetch(`${relay.origin}${relay.relayPath}`, {
          headers: {
            Upgrade: "websocket",
            "Sec-WebSocket-Protocol": `${SUBPROTOCOL_DATA}, ${SUBPROTOCOL_CONTROL}`,
          },
        })
      ).status,
      400,
    );
    // Control subprotocol with unexpected Role header -> 400
    assert.equal(
      (
        await relay.mf.dispatchFetch(`${relay.origin}${relay.relayPath}`, {
          headers: {
            Upgrade: "websocket",
            "Sec-WebSocket-Protocol": SUBPROTOCOL_CONTROL,
            [HEADER_ROLE]: ROLE_VALUE_LISTENER,
          },
        })
      ).status,
      400,
    );
    // Static listener (missing X-Octoii-Relay-Control-Bind) -> 501 UnsupportedCapability
    assert.equal(
      (
        await relay.mf.dispatchFetch(`${relay.origin}${relay.relayPath}`, {
          headers: {
            Upgrade: "websocket",
            "Sec-WebSocket-Protocol": SUBPROTOCOL_DATA,
            [HEADER_ROLE]: ROLE_VALUE_LISTENER,
          },
        })
      ).status,
      501,
    );
    // Static dialer (missing X-Octoii-Relay-Target) -> 501 UnsupportedCapability
    assert.equal(
      (
        await relay.mf.dispatchFetch(`${relay.origin}${relay.relayPath}`, {
          headers: {
            Upgrade: "websocket",
            "Sec-WebSocket-Protocol": SUBPROTOCOL_DATA,
            [HEADER_ROLE]: ROLE_VALUE_DIALER,
          },
        })
      ).status,
      501,
    );
    // Dialer with mismatched X-Octoii-Relay-Target vs URL path -> 403
    assert.equal(
      (
        await relay.mf.dispatchFetch(`${relay.origin}${relay.relayPath}`, {
          headers: {
            Upgrade: "websocket",
            "Sec-WebSocket-Protocol": SUBPROTOCOL_DATA,
            [HEADER_ROLE]: ROLE_VALUE_DIALER,
            [HEADER_TARGET]: foreignId.publicKeyHex,
          },
        })
      ).status,
      403,
    );
  } finally {
    await relay.dispose();
  }
});

test("no pre-auth forwarding, wrong identity/role/context/authority, replay, expiry, and conflict are rejected", async () => {
  const hostId = await generateIdentity();
  const peerId = await generateIdentity();
  const relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    config: { authTtlMs: 120 },
  });
  const clients = [];
  try {
    // 1. Pre-auth SEND is immediately rejected (0x84(403) + close 4401)
    {
      const opened = await openAndReceiveChallenge(relay, {
        subprotocol: SUBPROTOCOL_DATA,
        headers: {
          [HEADER_ROLE]: ROLE_VALUE_DIALER,
          [HEADER_TARGET]: hostId.publicKeyHex,
        },
      });
      clients.push(opened.client);
      opened.client.send(encodeSend(hostId.publicKey, 0n, text("preauth-probe")));
      assert.equal((await expectRegisterError(opened.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
      const closed = await opened.client.waitClosed();
      assert.equal(closed.code, 4401);
    }

    // 2. Wrong roleCode in 0x82 -> rejected 0x84(403) + 4401
    {
      const opened = await openAndReceiveChallenge(relay, {
        subprotocol: SUBPROTOCOL_CONTROL,
      });
      clients.push(opened.client);
      const proof = await buildProofFrame({
        roleCode: ROLE_SCOPED_DIALER,
        subprotocol: SUBPROTOCOL_CONTROL,
        path: opened.path,
        authority: relay.config.authority,
        identity: hostId,
        targetHost: hostId.publicKey,
        challenge: opened.challenge.challenge,
        deadlineMs: opened.challenge.deadlineMs,
      });
      opened.client.send(proof);
      assert.equal((await expectRegisterError(opened.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
      assert.equal((await opened.client.waitClosed()).code, 4401);
    }

    // 3. Wrong authority in signed transcript -> rejected 0x84(403) + 4401
    {
      const opened = await openAndReceiveChallenge(relay, {
        subprotocol: SUBPROTOCOL_CONTROL,
      });
      clients.push(opened.client);
      const proof = await buildProofFrame({
        roleCode: ROLE_CONTROL,
        subprotocol: SUBPROTOCOL_CONTROL,
        path: opened.path,
        authority: "evil.example.com:443",
        identity: hostId,
        targetHost: hostId.publicKey,
        challenge: opened.challenge.challenge,
        deadlineMs: opened.challenge.deadlineMs,
      });
      opened.client.send(proof);
      assert.equal((await expectRegisterError(opened.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
      assert.equal((await opened.client.waitClosed()).code, 4401);
    }

    // 4. Non-Host identity trying control channel -> rejected 0x84(403) + 4401
    {
      const opened = await openAndReceiveChallenge(relay, {
        subprotocol: SUBPROTOCOL_CONTROL,
      });
      clients.push(opened.client);
      const proof = await buildProofFrame({
        roleCode: ROLE_CONTROL,
        subprotocol: SUBPROTOCOL_CONTROL,
        path: opened.path,
        authority: relay.config.authority,
        identity: peerId,
        targetHost: hostId.publicKey,
        challenge: opened.challenge.challenge,
        deadlineMs: opened.challenge.deadlineMs,
      });
      opened.client.send(proof);
      assert.equal((await expectRegisterError(opened.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
      assert.equal((await opened.client.waitClosed()).code, 4401);
    }

    // 5a. Expired challenge (now >= challenge_deadline_ms) -> rejected 0x84(403) + 4408, and expired used_challenges pruned!
    {
      const opened = await openAndReceiveChallenge(relay, {
        subprotocol: SUBPROTOCOL_CONTROL,
      });
      clients.push(opened.client);
      await new Promise((r) => setTimeout(r, 150));
      const proof = await buildProofFrame({
        roleCode: ROLE_CONTROL,
        subprotocol: SUBPROTOCOL_CONTROL,
        path: opened.path,
        authority: relay.config.authority,
        identity: hostId,
        targetHost: hostId.publicKey,
        challenge: opened.challenge.challenge,
        deadlineMs: opened.challenge.deadlineMs,
      });
      opened.client.send(proof);
      assert.equal((await expectRegisterError(opened.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
      const closed = await opened.client.waitClosed();
      assert.equal(closed.code, 4408);
      const st = await relay.stats();
      assert.equal(st.pendingChallenges, 0);
    }

    // 5b. Silent abandoned pre-auth socket is automatically reaped by DO alarm (no unbounded used_challenges).
    {
      const silent = await openAndReceiveChallenge(relay, {
        subprotocol: SUBPROTOCOL_CONTROL,
      });
      clients.push(silent.client);
      const st = await waitForStats(relay, (s) => s.pendingChallenges === 0, 2000);
      assert.equal(st.pendingChallenges, 0);
      assert.equal((await expectRegisterError(silent.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
      silent.client.ws.terminate();
    }

    // 6. Duplicate control channel -> 0x84(409) + 4409; wrong/reused bind nonce -> 0x84(403)
    const ctrl1 = await connectControl(relay, hostId);
    clients.push(ctrl1.client);

    const dupCtrl = await openAndReceiveChallenge(relay, { subprotocol: SUBPROTOCOL_CONTROL });
    clients.push(dupCtrl.client);
    dupCtrl.client.send(
      await buildProofFrame({
        roleCode: ROLE_CONTROL,
        subprotocol: SUBPROTOCOL_CONTROL,
        path: dupCtrl.path,
        authority: relay.config.authority,
        identity: hostId,
        targetHost: hostId.publicKey,
        challenge: dupCtrl.challenge.challenge,
        deadlineMs: dupCtrl.challenge.deadlineMs,
      }),
    );
    assert.equal((await expectRegisterError(dupCtrl.client)).statusCode, HTTP_EQUIV_CONFLICT);
    assert.equal((await dupCtrl.client.waitClosed()).code, 4409);

    // Wrong bind nonce -> 0x84(403)
    const wrongBindNonce = new Uint8Array(32).fill(0xee);
    const badBind = await openAndReceiveChallenge(relay, {
      subprotocol: SUBPROTOCOL_DATA,
      headers: {
        [HEADER_ROLE]: ROLE_VALUE_LISTENER,
        [HEADER_CONTROL_BIND]: bytesToHex(wrongBindNonce),
      },
    });
    clients.push(badBind.client);
    badBind.client.send(
      await buildProofFrame({
        roleCode: ROLE_MANAGED_LISTENER,
        subprotocol: SUBPROTOCOL_DATA,
        path: badBind.path,
        authority: relay.config.authority,
        identity: hostId,
        targetHost: hostId.publicKey,
        challenge: badBind.challenge.challenge,
        deadlineMs: badBind.challenge.deadlineMs,
        context: wrongBindNonce,
      }),
    );
    assert.equal((await expectRegisterError(badBind.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    await badBind.client.waitClosed();

    // Valid bind succeeds; replaying the SAME bind nonce fails (single-use!)
    const listener = await connectManagedListener(relay, hostId, ctrl1.hello.nonce);
    clients.push(listener.client);
    const replayBind = await openAndReceiveChallenge(relay, {
      subprotocol: SUBPROTOCOL_DATA,
      headers: {
        [HEADER_ROLE]: ROLE_VALUE_LISTENER,
        [HEADER_CONTROL_BIND]: bytesToHex(ctrl1.hello.nonce),
      },
    });
    clients.push(replayBind.client);
    replayBind.client.send(
      await buildProofFrame({
        roleCode: ROLE_MANAGED_LISTENER,
        subprotocol: SUBPROTOCOL_DATA,
        path: replayBind.path,
        authority: relay.config.authority,
        identity: hostId,
        targetHost: hostId.publicKey,
        challenge: replayBind.challenge.challenge,
        deadlineMs: replayBind.challenge.deadlineMs,
        context: ctrl1.hello.nonce,
      }),
    );
    assert.equal((await expectRegisterError(replayBind.client)).statusCode, HTTP_EQUIV_CONFLICT);
    assert.equal((await replayBind.client.waitClosed()).code, 4409);

    // Cross-connection proof replay: valid proof signed for conn A's challenge sent on conn B fails!
    const connA = await openAndReceiveChallenge(relay, {
      subprotocol: SUBPROTOCOL_DATA,
      headers: { [HEADER_ROLE]: ROLE_VALUE_DIALER, [HEADER_TARGET]: hostId.publicKeyHex },
    });
    const connB = await openAndReceiveChallenge(relay, {
      subprotocol: SUBPROTOCOL_DATA,
      headers: { [HEADER_ROLE]: ROLE_VALUE_DIALER, [HEADER_TARGET]: hostId.publicKeyHex },
    });
    clients.push(connA.client, connB.client);
    const proofForA = await buildProofFrame({
      roleCode: ROLE_SCOPED_DIALER,
      subprotocol: SUBPROTOCOL_DATA,
      path: connA.path,
      authority: relay.config.authority,
      identity: peerId,
      targetHost: hostId.publicKey,
      challenge: connA.challenge.challenge,
      deadlineMs: connA.challenge.deadlineMs,
    });
    connB.client.send(proofForA);
    assert.equal((await expectRegisterError(connB.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    assert.equal((await connB.client.waitClosed()).code, 4401);
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("cross-Host isolation with 2 provisioned Hosts isolates DOs, contacts, invites, and identities", async () => {
  const host1 = await generateIdentity();
  const host2 = await generateIdentity();
  const peerA = await generateIdentity();
  const relay = await startRelay({
    hostPublicKeys: [host1.publicKeyHex, host2.publicKeyHex],
  });
  const clients = [];
  try {
    const h1 = await connectManagedHost(relay, host1);
    const h2 = await connectManagedHost(relay, host2);
    clients.push(h1.control, h1.listener, h2.control, h2.listener);

    // Host 1 grants peerA; Host 2 grants empty set!
    await syncContacts(h1.control, h1.leaseId, 1n, 1n, [peerA.publicKey]);
    await syncContacts(h2.control, h2.leaseId, 1n, 1n, []);

    // peerA can connect to Host 1, but is 403 rejected on Host 2!
    const d1 = await connectScopedDialer(relay, host1, peerA);
    clients.push(d1.client);

    const d2 = await connectScopedDialer(relay, host2, peerA, { expectSuccess: false });
    clients.push(d2.client);
    assert.equal((await expectRegisterError(d2.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    await d2.client.waitClosed();

    // Host 1 opening an invite does NOT allow claiming against Host 2!
    const secret = randomSecret();
    const claimHash = await hashInviteClaimSecret(secret);
    h1.control.send(encodeCtrlOpenInvite(2n, h1.leaseId, 100n, 15000, claimHash, null));
    await expectCtrlInviteAck(h1.control);

    const wrongHostInv = await connectInviteDialer(relay, host2, peerA, secret, { waitRegistered: false });
    clients.push(wrongHostInv.client);
    assert.equal((await expectRegisterError(wrongHostInv.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    await wrongHostInv.client.waitClosed();

    // Host 1's invite is still intact and claimable on Host 1!
    const rightHostInv = await connectInviteDialer(relay, host1, peerA, secret, { waitRegistered: false });
    clients.push(rightHostInv.client);
    const claimed = await expectCtrlInviteClaimed(h1.control);
    assert.equal(claimed.inviteId, 100n);
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("unsynced 503, unlisted 403, unauthorized route shapes, return-route barrier, and stale route probes", async () => {
  const hostId = await generateIdentity();
  const peerA = await generateIdentity();
  const peerB = await generateIdentity();
  const relay = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex });
  const clients = [];
  try {
    // 1. Before Host connects -> scoped dialer gets 0x84(503)
    const preHost = await connectScopedDialer(relay, hostId, peerA, { expectSuccess: false });
    clients.push(preHost.client);
    assert.equal((await expectRegisterError(preHost.client)).statusCode, HTTP_EQUIV_SERVICE_UNAVAILABLE);
    await preHost.client.waitClosed();

    // 2. Host bound, NOT yet synced (appliedRevision == 0) -> scoped dialer STILL gets 0x84(503)
    const host = await connectManagedHost(relay, hostId);
    clients.push(host.control, host.listener);
    const preSync = await connectScopedDialer(relay, hostId, peerA, { expectSuccess: false });
    clients.push(preSync.client);
    assert.equal((await expectRegisterError(preSync.client)).statusCode, HTTP_EQUIV_SERVICE_UNAVAILABLE);
    await preSync.client.waitClosed();

    // 3. Sync [peerA] -> peerB gets 0x84(403), peerA succeeds!
    await syncContacts(host.control, host.leaseId, 1n, 1n, [peerA.publicKey]);
    const denied = await connectScopedDialer(relay, hostId, peerB, { expectSuccess: false });
    clients.push(denied.client);
    assert.equal((await expectRegisterError(denied.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    await denied.client.waitClosed();

    const a = await connectScopedDialer(relay, hostId, peerA);
    clients.push(a.client);

    // 4. Return-route barrier: Host CANNOT send to peerA BEFORE peerA sends first 0x02 to Host!
    host.listener.send(encodeSend(peerA.publicKey, a.routeId, text("premature-return")));
    const unavailEarly = await expectUnavailable(host.listener);
    assert.equal(unavailEarly.dstRouteId, a.routeId);

    // 5. Dialer cannot address non-zero routeId or foreign peer -> 0x04 UNAVAILABLE
    a.client.send(encodeSend(hostId.publicKey, 999n, text("bad-route")));
    assert.equal((await expectUnavailable(a.client)).dstRouteId, 999n);
    a.client.send(encodeSend(peerB.publicKey, 0n, text("foreign-dst")));
    assert.equal(bytesToHex((await expectUnavailable(a.client)).dstPeer), peerB.publicKeyHex);

    // 6. Managed Host cannot send to dstRouteId == 0 or unknown/stale routeId -> 0x04 UNAVAILABLE
    host.listener.send(encodeSend(peerA.publicKey, 0n, text("listener-to-zero")));
    assert.equal((await expectUnavailable(host.listener)).dstRouteId, 0n);
    host.listener.send(encodeSend(peerA.publicKey, 12345n, text("stale-route")));
    assert.equal((await expectUnavailable(host.listener)).dstRouteId, 12345n);
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("F1 contact sync revisions, quota, removal teardown, and control-loss coupling", async () => {
  const hostId = await generateIdentity();
  const peers = [];
  for (let i = 0; i < 5; i++) peers.push(await generateIdentity());
  const relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    config: { maxContacts: 4 },
  });
  const clients = [];
  try {
    const host = await connectManagedHost(relay, hostId);
    clients.push(host.control, host.listener);

    // Wrong lease -> CTRL_ERR_LEASE_MISMATCH
    host.control.send(encodeCtrlSyncContacts(1n, host.leaseId + 99n, 1n, []));
    assert.equal((await expectCtrlError(host.control)).code, CTRL_ERR_LEASE_MISMATCH);

    // Self-contact -> CTRL_ERR_INVALID_CONTACT
    host.control.send(encodeCtrlSyncContacts(2n, host.leaseId, 1n, [hostId.publicKey]));
    assert.equal((await expectCtrlError(host.control)).code, CTRL_ERR_INVALID_CONTACT);

    // Quota exceeded (5 > maxContacts=4) -> CTRL_ERR_QUOTA_EXCEEDED
    host.control.send(encodeCtrlSyncContacts(3n, host.leaseId, 1n, sortPeers(peers.map((p) => p.publicKey))));
    assert.equal((await expectCtrlError(host.control)).code, CTRL_ERR_QUOTA_EXCEEDED);

    // Valid rev=2 with [p0, p1]
    const ack1 = await syncContacts(host.control, host.leaseId, 4n, 2n, [peers[0].publicKey, peers[1].publicKey]);
    assert.equal(ack1.appliedRevision, 2n);
    assert.equal(ack1.contactCount, 2);

    // Idempotent replay (same rev=2, same set) -> CTRL_SYNC_ACK
    const ackReplay = await syncContacts(host.control, host.leaseId, 5n, 2n, [peers[0].publicKey, peers[1].publicKey]);
    assert.equal(ackReplay.appliedRevision, 2n);

    // Conflicting rev=2 (different set) -> CTRL_ERR_CONFLICTING_REVISION
    host.control.send(encodeCtrlSyncContacts(6n, host.leaseId, 2n, [peers[0].publicKey]));
    assert.equal((await expectCtrlError(host.control)).code, CTRL_ERR_CONFLICTING_REVISION);

    // Stale rev=1 -> CTRL_ERR_STALE_REVISION
    host.control.send(encodeCtrlSyncContacts(7n, host.leaseId, 1n, [peers[0].publicKey]));
    assert.equal((await expectCtrlError(host.control)).code, CTRL_ERR_STALE_REVISION);

    // Connect both p0 and p1
    const d0 = await connectScopedDialer(relay, hostId, peers[0]);
    const d1 = await connectScopedDialer(relay, hostId, peers[1]);
    clients.push(d0.client, d1.client);

    // Remove p1 via rev=3 [p0] -> d1 disconnected immediately while d0 continues forwarding!
    await syncContacts(host.control, host.leaseId, 8n, 3n, [peers[0].publicKey]);
    const d1Closed = await d1.client.waitClosed();
    assert.ok(d1Closed !== null);

    d0.client.send(encodeSend(hostId.publicKey, 0n, text("d0-still-alive")));
    const del0 = await expectDeliver(host.listener);
    assert.deepEqual(new Uint8Array(del0.payload), text("d0-still-alive"));

    // Closing control channel tears down BOTH listener and d0!
    await host.control.close();
    assert.ok((await waitClosedOrIgnore(host.listener)) !== null);
    assert.ok((await waitClosedOrIgnore(d0.client)) !== null);
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("F2 single-use invites: 0x24/0x25 barrier, reject/accept, targeted repair, bit63 isolation, quota, and TTL expiry", async () => {
  const hostId = await generateIdentity();
  const sibling = await generateIdentity();
  const newcomer = await generateIdentity();
  const wrongPeer = await generateIdentity();
  const relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    config: { maxOpenInvites: 2 },
  });
  const clients = [];
  try {
    const host = await connectManagedHost(relay, hostId);
    clients.push(host.control, host.listener);
    await syncContacts(host.control, host.leaseId, 1n, 1n, [sibling.publicKey]);

    const sib = await connectScopedDialer(relay, hostId, sibling);
    clients.push(sib.client);

    // 1. Premature dialer frame before 0x25 -> dialer closed, invite cleaned up with DIALER_GONE!
    const sec1 = randomSecret();
    host.control.send(encodeCtrlOpenInvite(2n, host.leaseId, 10n, 15000, await hashInviteClaimSecret(sec1), null));
    await expectCtrlInviteAck(host.control);

    const earlyDialer = await connectInviteDialer(relay, hostId, newcomer, sec1, { waitRegistered: false });
    clients.push(earlyDialer.client);
    const claimed1 = await expectCtrlInviteClaimed(host.control);
    assert.equal(claimed1.inviteId, 10n);
    assert.ok(isInviteRouteId(claimed1.dialerRouteId));
    // Dialer has NOT received 0x01 yet!
    assert.equal(await earlyDialer.client.expectSilence(80), true);
    // Sending 0x02 before 0x25 MUST be rejected and notify Host DIALER_GONE!
    earlyDialer.client.send(encodeSend(hostId.publicKey, 0n, text("before-0x25")));
    await earlyDialer.client.waitClosed();
    assert.equal(await host.listener.expectSilence(80), true);
    const closed1 = await expectCtrlInviteClosed(host.control);
    assert.equal(closed1.inviteId, 10n);
    assert.equal(closed1.reason, INVITE_CLOSE_DIALER_GONE);

    // 2. Host sends 0x25(REJECT) -> dialer receives 0x84(403), Host receives 0x23(CLAIM_REJECTED)
    const sec2 = randomSecret();
    host.control.send(encodeCtrlOpenInvite(3n, host.leaseId, 11n, 15000, await hashInviteClaimSecret(sec2), null));
    await expectCtrlInviteAck(host.control);
    const rejDialer = await connectInviteDialer(relay, hostId, newcomer, sec2, { waitRegistered: false });
    clients.push(rejDialer.client);
    const claimed2 = await expectCtrlInviteClaimed(host.control);
    host.control.send(
      encodeCtrlInviteClaimAck(4n, host.leaseId, 11n, claimed2.dialerRouteId, INVITE_CLAIM_ACTION_REJECT),
    );
    assert.equal((await expectRegisterError(rejDialer.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    await rejDialer.client.waitClosed();
    const closed2 = await expectCtrlInviteClosed(host.control);
    assert.equal(closed2.reason, INVITE_CLOSE_CLAIM_REJECTED);

    // 3. Targeted repair invite: wrong peer gets 403 WITHOUT consuming; target claims + 0x25(ACCEPT) -> bit63 exchange!
    const sec3 = randomSecret();
    const hash3 = await hashInviteClaimSecret(sec3);
    host.control.send(encodeCtrlOpenInvite(5n, host.leaseId, 12n, 15000, hash3, newcomer.publicKey));
    await expectCtrlInviteAck(host.control);

    // Duplicate inviteId / claimHash -> CTRL_ERR_INVITE_CONFLICT
    host.control.send(encodeCtrlOpenInvite(6n, host.leaseId, 13n, 15000, hash3, null));
    assert.equal((await expectCtrlError(host.control)).code, CTRL_ERR_INVITE_CONFLICT);

    const badTarget = await connectInviteDialer(relay, hostId, wrongPeer, sec3, { waitRegistered: false });
    clients.push(badTarget.client);
    assert.equal((await expectRegisterError(badTarget.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    await badTarget.client.waitClosed();

    const goodTarget = await connectInviteDialer(relay, hostId, newcomer, sec3, { waitRegistered: false });
    clients.push(goodTarget.client);
    const claimed3 = await expectCtrlInviteClaimed(host.control);
    assert.equal(claimed3.inviteId, 12n);
    assert.ok(isInviteRouteId(claimed3.dialerRouteId));

    host.control.send(
      encodeCtrlInviteClaimAck(7n, host.leaseId, 12n, claimed3.dialerRouteId, INVITE_CLAIM_ACTION_ACCEPT),
    );
    const reg3 = await expectRegistered(goodTarget.client);
    assert.equal(reg3.routeId, claimed3.dialerRouteId);

    // Bidirectional pairing frames work on bit63 route; stripped-bit63 route fails 0x04 UNAVAILABLE!
    goodTarget.client.send(encodeSend(hostId.publicKey, 0n, text("pair-msg")));
    const pairDel = await expectDeliver(host.listener);
    assert.equal(pairDel.srcRouteId, reg3.routeId);
    assert.deepEqual(new Uint8Array(pairDel.payload), text("pair-msg"));

    host.listener.send(encodeSend(newcomer.publicKey, reg3.routeId & ~ROUTE_ID_INVITE_FLAG, text("wrong-bit63")));
    assert.equal((await expectUnavailable(host.listener)).dstRouteId, reg3.routeId & ~ROUTE_ID_INVITE_FLAG);

    host.listener.send(encodeSend(newcomer.publicKey, reg3.routeId, text("pair-reply")));
    assert.deepEqual(new Uint8Array((await expectDeliver(goodTarget.client)).payload), text("pair-reply"));

    // Quota cap: 1 active invite (12) + 1 new invite (14) = maxOpenInvites(2); 3rd (15) -> QUOTA_EXCEEDED!
    const sec4 = randomSecret();
    host.control.send(encodeCtrlOpenInvite(8n, host.leaseId, 14n, 150, await hashInviteClaimSecret(sec4), null));
    await expectCtrlInviteAck(host.control);
    const sec5 = randomSecret();
    host.control.send(encodeCtrlOpenInvite(9n, host.leaseId, 15n, 15000, await hashInviteClaimSecret(sec5), null));
    assert.equal((await expectCtrlError(host.control)).code, CTRL_ERR_QUOTA_EXCEEDED);

    // Wait for invite 14 TTL expiry (150ms) -> unsolicited 0x23(EXPIRED) and late claim rejected 0x84(403)!
    await new Promise((r) => setTimeout(r, 220));
    const lateClaim = await connectInviteDialer(relay, hostId, wrongPeer, sec4, { waitRegistered: false });
    clients.push(lateClaim.client);
    assert.equal((await expectRegisterError(lateClaim.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    await lateClaim.client.waitClosed();
    const expNotice = await expectCtrlInviteClosed(host.control);
    assert.equal(expNotice.inviteId, 14n);
    assert.equal(expNotice.reason, INVITE_CLOSE_EXPIRED);

    // Close invite 12 -> tears down goodTarget while sibling stays alive!
    host.control.send(encodeCtrlCloseInvite(10n, host.leaseId, 12n));
    const hostClosed = await expectCtrlInviteClosed(host.control);
    assert.equal(hostClosed.inviteId, 12n);
    assert.equal(hostClosed.reason, INVITE_CLOSE_HOST_CLOSED);
    await goodTarget.client.waitClosed();

    sib.client.send(encodeSend(hostId.publicKey, 0n, text("sib-unaffected")));
    assert.deepEqual(new Uint8Array((await expectDeliver(host.listener)).payload), text("sib-unaffected"));
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("slow-reader bounded 0x83 credit backpressure preserves sibling progress (debug stats on & off)", async () => {
  for (const enableDebugStats of [true, false]) {
    const hostId = await generateIdentity();
    const slowId = await generateIdentity();
    const fastId = await generateIdentity();
    const relay = await startRelay({
      hostPublicKeyHex: hostId.publicKeyHex,
      enableDebugStats,
    });
    const clients = [];
    try {
      const host = await connectManagedHost(relay, hostId);
      clients.push(host.control, host.listener);
      await syncContacts(host.control, host.leaseId, 1n, 1n, [slowId.publicKey, fastId.publicKey]);

      const slow = await connectScopedDialer(relay, hostId, slowId);
      const fast = await connectScopedDialer(relay, hostId, fastId);
      clients.push(slow.client, fast.client);

      // Establish return-route authorization on both dialers (RFC-0004).
      slow.client.send(encodeSend(hostId.publicKey, 0n, text("init-slow")));
      const initSlow = await expectDeliver(host.listener);
      host.listener.send(encodeDeliverAck(initSlow.payload.length));

      fast.client.send(encodeSend(hostId.publicKey, 0n, text("init-fast")));
      const initFast = await expectDeliver(host.listener);
      host.listener.send(encodeDeliverAck(initFast.payload.length + initSlow.payload.length));

      slow.client.pause();
      const attempts = 10;
      const payloadLen = MAX_PAYLOAD_BYTES;
      const limit = relay.config.bufferLimitBytes;
      const expectedAccepted = Math.floor(limit / payloadLen);
      const expectedRejected = attempts - expectedAccepted;

      for (let i = 0; i < attempts; i++) {
        const payload = new Uint8Array(payloadLen);
        payload.fill((0x20 + i) & 0xff);
        payload[0] = i;
        host.listener.send(encodeSend(slowId.publicKey, slow.routeId, payload));
      }

      for (let i = 0; i < expectedRejected; i++) {
        const unavail = await expectUnavailable(host.listener);
        assert.equal(bytesToHex(unavail.dstPeer), slowId.publicKeyHex);
        assert.equal(unavail.dstRouteId, slow.routeId);
      }

      if (enableDebugStats) {
        const stats = await waitForStats(
          relay,
          (state) =>
            (state.stats.backpressure_rejects || 0) >= expectedRejected &&
            (state.stats.forwarded_frames || 0) >= expectedAccepted + 2,
        );
        assert.equal(stats.stats.backpressure_rejects, expectedRejected);
        assert.equal(stats.stats.max_in_flight_bytes, expectedAccepted * payloadLen);
        const slowState = stats.liveConnections.find((e) => e.peerHex === slowId.publicKeyHex);
        assert.equal(slowState.inFlightBytes, expectedAccepted * payloadLen);
        assert.equal(slowState.ackedBytes, 0);
      }

      // Fast sibling remains completely unblocked!
      const hostToFast = text("to-fast-sibling");
      host.listener.send(encodeSend(fastId.publicKey, fast.routeId, hostToFast));
      const fastDel = await expectDeliver(fast.client);
      assert.deepEqual(new Uint8Array(fastDel.payload), hostToFast);
      fast.client.send(encodeDeliverAck(hostToFast.length));

      // Resume slow reader, drain accepted frames, send cumulative 0x83 credit -> unblocks!
      slow.client.resume();
      for (let i = 0; i < expectedAccepted; i++) {
        const msg = await slow.client.nextMessage(3000);
        const del = decodeDeliver(msg.data);
        assert.equal(del.payload[0], i);
      }
      assert.equal(await slow.client.expectSilence(120), true);

      slow.client.send(encodeDeliverAck(expectedAccepted * payloadLen));
      if (enableDebugStats) {
        await waitForStats(relay, (state) => {
          const s = state.liveConnections.find((e) => e.peerHex === slowId.publicKeyHex);
          return s && s.inFlightBytes === 0 && s.ackedBytes === expectedAccepted * payloadLen;
        });
      } else {
        await new Promise((r) => setTimeout(r, 30));
      }

      const postAck = new Uint8Array(128).fill(0x77);
      host.listener.send(encodeSend(slowId.publicKey, slow.routeId, postAck));
      assert.deepEqual(new Uint8Array((await expectDeliver(slow.client)).payload), postAck);

      // Over-acked 0x83 (> delivered_bytes) closes the misbehaving client cleanly!
      slow.client.send(encodeDeliverAck(expectedAccepted * payloadLen + postAck.length + 1));
      assert.equal((await slow.client.waitClosed()).code, 4400);
    } finally {
      terminateAll(clients);
      await relay.dispose();
    }
  }
});

test("hibernation recovery preserves bound control, contacts, dialer routes, and 0x83 credit state", async () => {
  const persistPath = await fs.mkdtemp(path.join(os.tmpdir(), "octoii-cf-hibernate-"));
  const hostId = await generateIdentity();
  const dialerId = await generateIdentity();
  const relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    persistPath,
  });
  const clients = [];
  try {
    const host = await connectManagedHost(relay, hostId);
    clients.push(host.control, host.listener);
    await syncContacts(host.control, host.leaseId, 1n, 1n, [dialerId.publicKey]);

    const dialer = await connectScopedDialer(relay, hostId, dialerId);
    clients.push(dialer.client);

    // Establish return route
    dialer.client.send(encodeSend(hostId.publicKey, 0n, text("hi")));
    await expectDeliver(host.listener);

    const first = text("first");
    const second = text("second");
    host.listener.send(encodeSend(dialerId.publicKey, dialer.routeId, first));
    assert.deepEqual(new Uint8Array((await expectDeliver(dialer.client)).payload), first);
    host.listener.send(encodeSend(dialerId.publicKey, dialer.routeId, second));
    assert.deepEqual(new Uint8Array((await expectDeliver(dialer.client)).payload), second);
    const inFlight = first.length + second.length;

    const before = await waitForStats(
      relay,
      (state) =>
        state.liveConnections.some(
          (entry) => entry.peerHex === dialerId.publicKeyHex && entry.inFlightBytes === inFlight,
        ),
    );
    assert.equal(before.epoch, 1);
    assert.equal(before.stats.do_instances, 1);

    const namespace = await relay.mf.getDurableObjectNamespace("RELAY");
    const doId = namespace.idFromName(hostId.publicKeyHex).toString();
    await relay.mf.unsafeEvictDurableObject(relay.scriptName, "HostRelay", {
      id: doId,
      webSockets: "hibernate",
    });
    assert.equal(host.control.closed, null);
    assert.equal(host.listener.closed, null);
    assert.equal(dialer.client.closed, null);

    const afterEvict = await waitForStats(
      relay,
      (state) =>
        (state.stats.do_instances || 0) >= 2 &&
        (state.stats.hibernation_recoveries || 0) >= 1,
    );
    assert.equal(afterEvict.epoch, 1);
    assert.equal(afterEvict.controlBound, true);
    assert.equal(afterEvict.contactsCount, 1);
    assert.equal(afterEvict.stats.hibernation_recoveries, 1);
    assert.equal(afterEvict.stats.restart_invalidations || 0, 0);
    const recoveredDialer = afterEvict.liveConnections.find((e) => e.peerHex === dialerId.publicKeyHex);
    assert.equal(BigInt(recoveredDialer.routeId), dialer.routeId);
    assert.equal(recoveredDialer.inFlightBytes, inFlight);
    assert.equal(recoveredDialer.ackedBytes, 0);

    // Send 0x83 credit & continue forwarding post-hibernation!
    dialer.client.send(encodeDeliverAck(inFlight));
    const third = text("third");
    host.listener.send(encodeSend(dialerId.publicKey, dialer.routeId, third));
    assert.deepEqual(new Uint8Array((await expectDeliver(dialer.client)).payload), third);

    const finalStats = await waitForStats(relay, (state) => {
      const cur = state.liveConnections.find((e) => e.peerHex === dialerId.publicKeyHex);
      return cur && cur.ackedBytes === inFlight && cur.inFlightBytes === third.length;
    });
    assert.equal(finalStats.epoch, 1);
  } finally {
    terminateAll(clients);
    await relay.dispose();
    await fs.rm(persistPath, { recursive: true, force: true });
  }
});

test("restart fencing invalidates old routes, contacts, invites, and pending challenges on SQLite recovery", async () => {
  const persistPath = await fs.mkdtemp(path.join(os.tmpdir(), "octoii-cf-restart-"));
  const hostId = await generateIdentity();
  const dialerId = await generateIdentity();
  const inviteSecret = randomSecret();
  const clients = [];
  let relay1 = null;
  let relay2 = null;
  try {
    relay1 = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex, persistPath });
    const host1 = await connectManagedHost(relay1, hostId);
    clients.push(host1.control, host1.listener);
    await syncContacts(host1.control, host1.leaseId, 1n, 1n, [dialerId.publicKey]);

    const d1 = await connectScopedDialer(relay1, hostId, dialerId);
    clients.push(d1.client);

    host1.control.send(
      encodeCtrlOpenInvite(2n, host1.leaseId, 55n, 30000, await hashInviteClaimSecret(inviteSecret), null),
    );
    await expectCtrlInviteAck(host1.control);

    const pending = await openAndReceiveChallenge(relay1, {
      subprotocol: SUBPROTOCOL_DATA,
      headers: { [HEADER_ROLE]: ROLE_VALUE_DIALER, [HEADER_TARGET]: hostId.publicKeyHex },
    });
    clients.push(pending.client);

    const beforeStats = await relay1.stats();
    assert.equal(beforeStats.epoch, 1);
    assert.equal(beforeStats.contactsCount, 1);
    assert.equal(beforeStats.invitesCount, 1);

    terminateAll(clients);
    clients.length = 0;
    await relay1.dispose();
    relay1 = null;

    // Restart DO on same SQLite persistence path -> epoch advances to 2, all old state fenced!
    relay2 = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex, persistPath });
    const afterStats = await relay2.stats();
    assert.equal(afterStats.epoch, 2);
    assert.equal(afterStats.controlBound, false);
    assert.equal(afterStats.contactsCount, 0);
    assert.equal(afterStats.invitesCount, 0);
    assert.equal(afterStats.liveConnections.length, 0);
    assert.ok(afterStats.stats.restart_invalidations >= 1);

    // Re-connect Host on epoch 2 -> leaseId strictly higher, old invite secret rejected 0x84(403)!
    const host2 = await connectManagedHost(relay2, hostId);
    clients.push(host2.control, host2.listener);
    assert.ok(host2.leaseId > host1.leaseId);

    const staleInvite = await connectInviteDialer(relay2, hostId, dialerId, inviteSecret, {
      waitRegistered: false,
    });
    clients.push(staleInvite.client);
    assert.equal((await expectRegisterError(staleInvite.client)).statusCode, HTTP_EQUIV_FORBIDDEN);
    await staleInvite.client.waitClosed();
  } finally {
    terminateAll(clients);
    if (relay1) await relay1.dispose();
    if (relay2) await relay2.dispose();
    await fs.rm(persistPath, { recursive: true, force: true });
  }
});

test("restart with only pending challenges still advances epoch and fences them", async () => {
  const persistPath = await fs.mkdtemp(path.join(os.tmpdir(), "octoii-cf-pending-restart-"));
  const hostId = await generateIdentity();
  const clients = [];
  let relay1 = null;
  let relay2 = null;
  try {
    relay1 = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex, persistPath });
    const pending = await openAndReceiveChallenge(relay1, { subprotocol: SUBPROTOCOL_CONTROL });
    clients.push(pending.client);
    const before = await relay1.stats();
    assert.equal(before.epoch, 1);
    assert.equal(before.pendingChallenges, 1);

    terminateAll(clients);
    clients.length = 0;
    await relay1.dispose();
    relay1 = null;

    relay2 = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex, persistPath });
    const after = await relay2.stats();
    assert.equal(after.epoch, 2);
    assert.equal(after.pendingChallenges, 0);
    assert.ok(after.stats.restart_invalidations >= 1);
  } finally {
    terminateAll(clients);
    if (relay1) await relay1.dispose();
    if (relay2) await relay2.dispose();
    await fs.rm(persistPath, { recursive: true, force: true });
  }
});
