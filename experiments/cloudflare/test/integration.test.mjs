import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import {
  DEFAULT_CONFIG,
  SUBPROTOCOL,
  WsClient,
  authenticate,
  buildProofFrame,
  bytesToHex,
  connectAuthenticated,
  connectWebSocket,
  expectDeliver,
  expectRegistered,
  expectUnavailable,
  generateIdentity,
  startRelay,
  waitForStats,
} from "./harness.mjs";
import {
  MAX_PAYLOAD_BYTES,
  asBytes,
  bytesEqual,
  decodeDeliver,
  decodeUnavailable,
  encodeDeliverAck,
  encodeSend,
} from "../src/protocol.mjs";

function terminateAll(clients) {
  for (const client of clients) {
    if (!client) continue;
    try {
      client.ws.terminate();
    } catch {
      // Already closed.
    }
  }
}

function httpStatus(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request(url, { headers }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        resolve({
          status: response.statusCode,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    request.on("error", reject);
    request.end();
  });
}

function text(value) {
  return new TextEncoder().encode(value);
}

test("minimal slice: Host listener and two dialers exchange bidirectional payloads", async () => {
  const hostId = await generateIdentity();
  const aliceId = await generateIdentity();
  const bobId = await generateIdentity();
  const relay = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex });
  const clients = [];
  try {
    const health = await relay.health();
    assert.equal(health.status, 200);
    assert.equal(health.body.ok, true);
    assert.equal(health.body.frameProtocol, "octoii-relay.v1-frames");

    const host = await connectAuthenticated(relay, hostId.publicKey, {
      identity: hostId,
      role: "listener",
    });
    const alice = await connectAuthenticated(relay, hostId.publicKey, {
      identity: aliceId,
      role: "dialer",
    });
    const bob = await connectAuthenticated(relay, hostId.publicKey, {
      identity: bobId,
      role: "dialer",
    });
    clients.push(host.client, alice.client, bob.client);

    assert.equal(host.routeId, 0n);
    assert.ok(alice.routeId >= 1n);
    assert.ok(bob.routeId >= 1n);
    assert.notEqual(alice.routeId, bob.routeId);

    const fromAlice = Uint8Array.from({ length: 256 }, (_, i) => i);
    alice.client.send(encodeSend(hostId.publicKey, 0n, fromAlice));
    const toHostA = await expectDeliver(host.client);
    assert.equal(bytesToHex(toHostA.srcPeer), aliceId.publicKeyHex);
    assert.equal(toHostA.srcRouteId, alice.routeId);
    assert.deepEqual(new Uint8Array(toHostA.payload), fromAlice);

    const fromBob = text("from-bob");
    bob.client.send(encodeSend(hostId.publicKey, 0n, fromBob));
    const toHostB = await expectDeliver(host.client);
    assert.equal(bytesToHex(toHostB.srcPeer), bobId.publicKeyHex);
    assert.equal(toHostB.srcRouteId, bob.routeId);
    assert.deepEqual(new Uint8Array(toHostB.payload), fromBob);

    const replyA = text("reply-to-alice");
    host.client.send(encodeSend(aliceId.publicKey, alice.routeId, replyA));
    const toAlice = await expectDeliver(alice.client);
    assert.equal(bytesToHex(toAlice.srcPeer), hostId.publicKeyHex);
    assert.equal(toAlice.srcRouteId, 0n);
    assert.deepEqual(new Uint8Array(toAlice.payload), replyA);

    const replyB = text("reply-to-bob");
    host.client.send(encodeSend(bobId.publicKey, bob.routeId, replyB));
    const toBob = await expectDeliver(bob.client);
    assert.equal(bytesToHex(toBob.srcPeer), hostId.publicKeyHex);
    assert.equal(toBob.srcRouteId, 0n);
    assert.deepEqual(new Uint8Array(toBob.payload), replyB);

    const maxPayload = new Uint8Array(MAX_PAYLOAD_BYTES);
    for (let i = 0; i < maxPayload.length; i++) maxPayload[i] = i & 0xff;
    alice.client.send(encodeSend(hostId.publicKey, 0n, maxPayload));
    const maxDelivered = await expectDeliver(host.client);
    assert.equal(maxDelivered.payload.length, MAX_PAYLOAD_BYTES);
    assert.equal(bytesEqual(asBytes(maxDelivered.payload), maxPayload), true);

    const stats = await waitForStats(
      relay,
      (state) => (state.stats.forwarded_frames || 0) >= 5 && state.liveConnections.length === 3,
    );
    assert.equal(stats.stats.auth_success, 3);
    assert.equal(stats.liveConnections.length, 3);
    assert.equal(stats.persistedActiveConnections.length, 3);
    assert.equal(stats.challengeStates.consumed, 3);
    assert.equal(stats.stats.forwarded_frames, 5);
    assert.equal(
      stats.stats.forwarded_bytes,
      fromAlice.length + fromBob.length + replyA.length + replyB.length + MAX_PAYLOAD_BYTES,
    );
    assert.ok(stats.sqliteDatabaseSize > 0);
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("Worker ingress rejects arbitrary targets, wrong subprotocol, non-upgrade HTTP, and gated debug stats", async () => {
  const hostId = await generateIdentity();
  const otherId = await generateIdentity();
  const relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    enableDebugStats: false,
  });
  try {
    const wrongTarget = await fetch(
      `${relay.origin}/v1/hosts/${otherId.publicKeyHex}/relay`,
    );
    assert.equal(wrongTarget.status, 404);
    assert.equal((await wrongTarget.json()).error, "unknown_target_host");

    const malformedTarget = await fetch(`${relay.origin}/v1/hosts/not-hex/relay`);
    assert.equal(malformedTarget.status, 404);
    assert.equal((await malformedTarget.json()).error, "wrong_target_path");

    const debugDisabled = await fetch(`${relay.origin}/__debug/stats`);
    assert.equal(debugDisabled.status, 404);

    const noUpgrade = await fetch(`${relay.origin}${relay.relayPath}`);
    assert.equal(noUpgrade.status, 426);
    assert.equal((await noUpgrade.json()).error, "websocket_upgrade_required");

    const wrongProtocol = await httpStatus(`${relay.origin}${relay.relayPath}`, {
      Upgrade: "websocket",
      Connection: "Upgrade",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
      "Sec-WebSocket-Version": "13",
      "Sec-WebSocket-Protocol": "unmodified-octoii-relay.v1",
    });
    assert.equal(wrongProtocol.status, 400);
    assert.equal(JSON.parse(wrongProtocol.body).error, "unsupported_subprotocol");
  } finally {
    await relay.dispose();
  }
});

test("no pre-auth forwarding, wrong identity/context, replay, expiry, and listener conflict are rejected", async () => {
  const hostId = await generateIdentity();
  const aliceId = await generateIdentity();
  const relay = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex });
  const clients = [];
  try {
    const host = await connectAuthenticated(relay, hostId.publicKey, {
      identity: hostId,
      role: "listener",
    });
    clients.push(host.client);

    const unauth = await connectWebSocket(relay, await generateIdentity(), {
      role: "dialer",
      headers: {
        "X-Octoii-Peer-Id": hostId.publicKeyHex,
        "X-Octoii-Role": "listener",
      },
    });
    clients.push(unauth.client);
    assert.equal(unauth.challenge.challenge.length, 32);
    assert.ok(unauth.challenge.deadlineMs > Date.now());
    unauth.client.send(encodeSend(hostId.publicKey, 0n, text("preauth-payload")));
    const preauthClosed = await unauth.client.waitClosed();
    assert.equal(preauthClosed.code, 4401);
    assert.match(preauthClosed.reason, /unauthenticated/);
    assert.equal(await host.client.expectSilence(200), true);

    let stats = await relay.stats();
    assert.equal(stats.stats.preauth_rejected, 1);
    assert.equal(stats.stats.forwarded_frames || 0, 0);
    assert.equal(stats.stats.unavailable_frames || 0, 0);

    const attacker = await generateIdentity();
    const victim = await generateIdentity();
    const wrongIdentity = await connectWebSocket(relay, attacker, {
      role: "dialer",
    });
    clients.push(wrongIdentity.client);
    await authenticate(wrongIdentity.client, {
      role: "dialer",
      identity: attacker,
      signIdentity: attacker,
      claimedPeerId: victim.publicKey,
      targetHost: hostId.publicKey,
      challenge: wrongIdentity.challenge,
      config: relay.config,
    });
    const wrongIdentityClosed = await wrongIdentity.client.waitClosed();
    assert.equal(wrongIdentityClosed.code, 4401);
    assert.match(wrongIdentityClosed.reason, /authentication_failed/);

    const imposterHost = await generateIdentity();
    const wrongHostPeer = await connectWebSocket(relay, imposterHost, {
      role: "listener",
    });
    clients.push(wrongHostPeer.client);
    await authenticate(wrongHostPeer.client, {
      role: "listener",
      identity: imposterHost,
      targetHost: hostId.publicKey,
      challenge: wrongHostPeer.challenge,
      config: relay.config,
    });
    const wrongHostPeerClosed = await wrongHostPeer.client.waitClosed();
    assert.equal(wrongHostPeerClosed.code, 4401);
    assert.match(wrongHostPeerClosed.reason, /wrong_peer/);

    const otherHost = await generateIdentity();
    const contextOverrides = [
      { targetHost: otherHost.publicKey },
      { deploymentId: "other-deployment" },
      { authority: "other-authority" },
      { protocol: "other-protocol" },
      { role: "listener" },
    ];
    for (const override of contextOverrides) {
      const clientId = await generateIdentity();
      const attempt = await connectWebSocket(relay, clientId, { role: "dialer" });
      clients.push(attempt.client);
      await authenticate(attempt.client, {
        role: "dialer",
        identity: clientId,
        targetHost: hostId.publicKey,
        challenge: attempt.challenge,
        config: relay.config,
        transcriptOverrides: override,
      });
      const closed = await attempt.client.waitClosed();
      assert.equal(closed.code, 4401);
      assert.match(closed.reason, /authentication_failed/);
    }

    const replayId = await generateIdentity();
    const replayConn = await connectWebSocket(relay, replayId, {
      role: "dialer",
    });
    clients.push(replayConn.client);
    const proof = await authenticate(replayConn.client, {
      role: "dialer",
      identity: replayId,
      targetHost: hostId.publicKey,
      challenge: replayConn.challenge,
      config: relay.config,
    });
    const replayRegistration = await expectRegistered(replayConn.client);
    assert.ok(replayRegistration.routeId >= 1n);
    replayConn.client.send(proof);
    const replayClosed = await replayConn.client.waitClosed();
    assert.equal(replayClosed.code, 4408);
    assert.match(replayClosed.reason, /replay/);

    const freshId = await generateIdentity();
    const oldProofConn = await connectWebSocket(relay, freshId, {
      role: "dialer",
    });
    clients.push(oldProofConn.client);
    const freshProof = await authenticate(oldProofConn.client, {
      role: "dialer",
      identity: freshId,
      targetHost: hostId.publicKey,
      challenge: oldProofConn.challenge,
      config: relay.config,
    });
    await expectRegistered(oldProofConn.client);

    // Captured proof from a different session (and later deadline) is rejected
    // before it can affect the victim connection.
    await new Promise((resolve) => setTimeout(resolve, 10));
    const crossConnId = await generateIdentity();
    const crossConn = await connectWebSocket(relay, crossConnId, {
      role: "dialer",
    });
    clients.push(crossConn.client);
    crossConn.client.send(freshProof);
    const crossClosed = await crossConn.client.waitClosed();
    assert.equal(crossClosed.code, 4408);
    assert.match(crossClosed.reason, /expired/);
    assert.equal(oldProofConn.client.closed, null);

    // A proof whose transcript names another connection's challenge while
    // matching the local deadline must still fail signature verification.
    const bindingId = await generateIdentity();
    const bindingConn = await connectWebSocket(relay, bindingId, {
      role: "dialer",
    });
    clients.push(bindingConn.client);
    const crossedChallengeProof = await buildProofFrame({
      role: "dialer",
      identity: bindingId,
      targetHost: hostId.publicKey,
      challenge: oldProofConn.challenge.challenge,
      deadlineMs: bindingConn.challenge.deadlineMs,
      config: relay.config,
    });
    bindingConn.client.send(crossedChallengeProof);
    const bindingClosed = await bindingConn.client.waitClosed();
    assert.equal(bindingClosed.code, 4401);
    assert.match(bindingClosed.reason, /authentication_failed/);

    const duplicateHost = await connectWebSocket(relay, hostId, {
      role: "listener",
    });
    clients.push(duplicateHost.client);
    await authenticate(duplicateHost.client, {
      role: "listener",
      identity: hostId,
      targetHost: hostId.publicKey,
      challenge: duplicateHost.challenge,
      config: relay.config,
    });
    const duplicateClosed = await duplicateHost.client.waitClosed();
    assert.equal(duplicateClosed.code, 4409);
    assert.match(duplicateClosed.reason, /listener_conflict/);

    stats = await waitForStats(
      relay,
      (state) =>
        state.stats.auth_rejected_signature >= 7 &&
        state.stats.auth_rejected_replay >= 1 &&
        state.stats.auth_rejected_expired >= 1 &&
        state.stats.auth_rejected_listener_conflict >= 1 &&
        state.liveConnections.length === 2,
    );
    // Host listener, authenticated replay connection, and authenticated
    // oldProofConn are the only successful authentications.
    assert.equal(stats.stats.auth_success, 3);
    assert.equal(stats.stats.auth_rejected_signature, 7);
    assert.equal(stats.stats.auth_rejected_wrong_peer, 1);
    assert.equal(stats.stats.auth_rejected_replay, 1);
    assert.equal(stats.stats.auth_rejected_expired, 1);
    assert.equal(stats.stats.auth_rejected_listener_conflict, 1);
    assert.equal(stats.liveConnections.length, 2);
    assert.equal(stats.stats.forwarded_frames || 0, 0);
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }

  const ttlRelay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    config: { ...DEFAULT_CONFIG, authTtlMs: 80 },
  });
  try {
    const expiredId = await generateIdentity();
    const expiredConn = await connectWebSocket(ttlRelay, expiredId, {
      role: "dialer",
    });
    const challenge = expiredConn.challenge;
    await new Promise((resolve) => setTimeout(resolve, 200));
    const proof = await buildProofFrame({
      role: "dialer",
      identity: expiredId,
      targetHost: hostId.publicKey,
      challenge: challenge.challenge,
      deadlineMs: challenge.deadlineMs,
      config: ttlRelay.config,
    });
    expiredConn.client.send(proof);
    const expiredClosed = await expiredConn.client.waitClosed();
    assert.equal(expiredClosed.code, 4408);
    assert.match(expiredClosed.reason, /expired/);
    const stats = await waitForStats(
      ttlRelay,
      (state) => (state.stats.auth_rejected_expired || 0) >= 1,
    );
    assert.equal(stats.stats.auth_rejected_expired, 1);
    assert.equal(stats.stats.auth_success || 0, 0);
    terminateAll([expiredConn.client]);
  } finally {
    await ttlRelay.dispose();
  }
});

test("cross-Host isolation rejects foreign targets, listener identities, and wrong-target transcripts", async () => {
  const hostA = await generateIdentity();
  const hostB = await generateIdentity();
  const clientId = await generateIdentity();
  const relayA = await startRelay({ hostPublicKeyHex: hostA.publicKeyHex });
  const relayB = await startRelay({ hostPublicKeyHex: hostB.publicKeyHex });
  const clients = [];
  try {
    const wrongA = await fetch(`${relayA.origin}/v1/hosts/${hostB.publicKeyHex}/relay`);
    assert.equal(wrongA.status, 404);
    assert.equal((await wrongA.json()).error, "unknown_target_host");
    const wrongB = await fetch(`${relayB.origin}/v1/hosts/${hostA.publicKeyHex}/relay`);
    assert.equal(wrongB.status, 404);
    assert.equal((await wrongB.json()).error, "unknown_target_host");

    const listenerA = await connectAuthenticated(relayA, hostA.publicKey, {
      identity: hostA,
      role: "listener",
    });
    const listenerB = await connectAuthenticated(relayB, hostB.publicKey, {
      identity: hostB,
      role: "listener",
    });
    clients.push(listenerA.client, listenerB.client);
    assert.equal(listenerA.routeId, 0n);
    assert.equal(listenerB.routeId, 0n);

    const statsA = await relayA.stats();
    const statsB = await relayB.stats();
    assert.equal(statsA.hostHex, hostA.publicKeyHex);
    assert.equal(statsB.hostHex, hostB.publicKeyHex);

    const foreignListener = await connectWebSocket(relayA, hostB, {
      role: "listener",
    });
    clients.push(foreignListener.client);
    await authenticate(foreignListener.client, {
      role: "listener",
      identity: hostB,
      targetHost: hostA.publicKey,
      challenge: foreignListener.challenge,
      config: relayA.config,
    });
    const foreignClosed = await foreignListener.client.waitClosed();
    assert.equal(foreignClosed.code, 4401);
    assert.match(foreignClosed.reason, /wrong_peer/);

    const foreignTarget = await connectWebSocket(relayB, clientId, {
      role: "dialer",
    });
    clients.push(foreignTarget.client);
    await authenticate(foreignTarget.client, {
      role: "dialer",
      identity: clientId,
      targetHost: hostB.publicKey,
      challenge: foreignTarget.challenge,
      config: relayB.config,
      transcriptOverrides: { targetHost: hostA.publicKey },
    });
    const foreignTargetClosed = await foreignTarget.client.waitClosed();
    assert.equal(foreignTargetClosed.code, 4401);
    assert.match(foreignTargetClosed.reason, /authentication_failed/);

    const dialerA = await connectAuthenticated(relayA, hostA.publicKey, {
      identity: clientId,
      role: "dialer",
    });
    clients.push(dialerA.client);
    dialerA.client.send(encodeSend(hostB.publicKey, 0n, text("cross-host")));
    const unavailable = await expectUnavailable(dialerA.client);
    assert.equal(bytesToHex(unavailable.dstPeer), hostB.publicKeyHex);
    assert.equal(unavailable.dstRouteId, 0n);
    assert.equal(await listenerA.client.expectSilence(200), true);

    const statsAAfter = await waitForStats(
      relayA,
      (state) => (state.stats.unavailable_frames || 0) >= 1,
    );
    assert.equal(statsAAfter.stats.forwarded_frames || 0, 0);
    assert.equal(statsAAfter.stats.auth_rejected_signature || 0, 0);
    assert.equal(statsAAfter.stats.auth_rejected_wrong_peer, 1);
  } finally {
    terminateAll(clients);
    await relayA.dispose();
    await relayB.dispose();
  }
});

test("unauthorized route shapes and stale route probes are rejected with PEER_UNAVAILABLE", async () => {
  const hostId = await generateIdentity();
  const aliceId = await generateIdentity();
  const bobId = await generateIdentity();
  const relay = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex });
  const clients = [];
  try {
    const host = await connectAuthenticated(relay, hostId.publicKey, {
      identity: hostId,
      role: "listener",
    });
    const alice = await connectAuthenticated(relay, hostId.publicKey, {
      identity: aliceId,
      role: "dialer",
    });
    const bob = await connectAuthenticated(relay, hostId.publicKey, {
      identity: bobId,
      role: "dialer",
    });
    clients.push(host.client, alice.client, bob.client);

    // Dialer cannot target another dialer's route directly.
    alice.client.send(encodeSend(bobId.publicKey, bob.routeId, text("spoof-b")));
    let unavailable = await expectUnavailable(alice.client);
    assert.equal(bytesToHex(unavailable.dstPeer), bobId.publicKeyHex);
    assert.equal(unavailable.dstRouteId, bob.routeId);
    assert.equal(await bob.client.expectSilence(150), true);
    assert.equal(await host.client.expectSilence(150), true);

    // Dialer cannot send to an arbitrary non-Host peer.
    const strangerId = await generateIdentity();
    alice.client.send(encodeSend(strangerId.publicKey, 0n, text("stranger")));
    unavailable = await expectUnavailable(alice.client);
    assert.equal(bytesToHex(unavailable.dstPeer), strangerId.publicKeyHex);
    assert.equal(unavailable.dstRouteId, 0n);

    // Dialer must use route 0 for the Host.
    alice.client.send(encodeSend(hostId.publicKey, bob.routeId, text("bad-route")));
    unavailable = await expectUnavailable(alice.client);
    assert.equal(bytesToHex(unavailable.dstPeer), hostId.publicKeyHex);
    assert.equal(unavailable.dstRouteId, bob.routeId);

    // Host cannot send to a nonexistent route.
    host.client.send(encodeSend(aliceId.publicKey, 999n, text("missing")));
    unavailable = await expectUnavailable(host.client);
    assert.equal(bytesToHex(unavailable.dstPeer), aliceId.publicKeyHex);
    assert.equal(unavailable.dstRouteId, 999n);

    // Host listener must use a non-zero dialer route, not route 0.
    host.client.send(encodeSend(aliceId.publicKey, 0n, text("zero-to-dialer")));
    unavailable = await expectUnavailable(host.client);
    assert.equal(bytesToHex(unavailable.dstPeer), aliceId.publicKeyHex);
    assert.equal(unavailable.dstRouteId, 0n);

    assert.equal(await alice.client.expectSilence(150), true);
    assert.equal(await bob.client.expectSilence(150), true);

    const stats = await waitForStats(
      relay,
      (state) => (state.stats.unavailable_frames || 0) >= 5,
    );
    assert.equal(stats.stats.unavailable_frames, 5);
    assert.equal(stats.stats.forwarded_frames || 0, 0);
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("slow-reader bounded backpressure preserves sibling progress and releases on DELIVER_ACK", async () => {
  const hostId = await generateIdentity();
  const slowId = await generateIdentity();
  const fastId = await generateIdentity();
  const relay = await startRelay({ hostPublicKeyHex: hostId.publicKeyHex });
  const clients = [];
  try {
    const host = await connectAuthenticated(relay, hostId.publicKey, {
      identity: hostId,
      role: "listener",
    });
    const slow = await connectAuthenticated(relay, hostId.publicKey, {
      identity: slowId,
      role: "dialer",
    });
    const fast = await connectAuthenticated(relay, hostId.publicKey, {
      identity: fastId,
      role: "dialer",
    });
    clients.push(host.client, slow.client, fast.client);

    slow.client.pause();
    const attempts = 12;
    const payloadLen = MAX_PAYLOAD_BYTES;
    const limit = relay.config.bufferLimitBytes;
    const expectedAccepted = Math.floor(limit / payloadLen);
    const expectedRejected = attempts - expectedAccepted;

    for (let i = 0; i < attempts; i++) {
      const payload = new Uint8Array(payloadLen);
      payload.fill((0x20 + i) & 0xff);
      payload[0] = i;
      payload[payloadLen - 1] = 0xa5;
      host.client.send(encodeSend(slowId.publicKey, slow.routeId, payload));
    }

    for (let i = 0; i < expectedRejected; i++) {
      const unavailable = await expectUnavailable(host.client);
      assert.equal(bytesToHex(unavailable.dstPeer), slowId.publicKeyHex);
      assert.equal(unavailable.dstRouteId, slow.routeId);
    }

    let stats = await waitForStats(
      relay,
      (state) =>
        (state.stats.backpressure_rejects || 0) >= expectedRejected &&
        (state.stats.forwarded_frames || 0) >= expectedAccepted,
    );
    assert.equal(stats.stats.forwarded_frames, expectedAccepted);
    assert.equal(stats.stats.backpressure_rejects, expectedRejected);
    assert.equal(stats.stats.forwarded_bytes, expectedAccepted * payloadLen);
    assert.equal(
      stats.stats.backpressure_rejected_bytes,
      expectedRejected * payloadLen,
    );
    assert.ok(stats.stats.max_in_flight_bytes <= limit);
    assert.equal(stats.stats.max_in_flight_bytes, expectedAccepted * payloadLen);
    let slowState = stats.liveConnections.find(
      (entry) => entry.peerHex === slowId.publicKeyHex,
    );
    assert.equal(slowState.inFlightBytes, expectedAccepted * payloadLen);
    assert.equal(slowState.ackedBytes, 0);

    const siblingStart = performance.now();
    const fastToHost = text("from-fast-sibling");
    fast.client.send(encodeSend(hostId.publicKey, 0n, fastToHost));
    const hostDelivery = await expectDeliver(host.client);
    assert.equal(bytesToHex(hostDelivery.srcPeer), fastId.publicKeyHex);
    assert.equal(hostDelivery.srcRouteId, fast.routeId);
    assert.deepEqual(new Uint8Array(hostDelivery.payload), fastToHost);

    const hostToFast = text("to-fast-sibling");
    host.client.send(encodeSend(fastId.publicKey, fast.routeId, hostToFast));
    const fastDelivery = await expectDeliver(fast.client);
    assert.equal(bytesToHex(fastDelivery.srcPeer), hostId.publicKeyHex);
    assert.equal(fastDelivery.srcRouteId, 0n);
    assert.deepEqual(new Uint8Array(fastDelivery.payload), hostToFast);
    const siblingRoundTripMs = performance.now() - siblingStart;

    fast.client.send(encodeDeliverAck(hostToFast.length));
    await waitForStats(relay, (state) => {
      const fastState = state.liveConnections.find(
        (entry) => entry.peerHex === fastId.publicKeyHex,
      );
      return (
        fastState &&
        fastState.inFlightBytes === 0 &&
        fastState.ackedBytes === hostToFast.length &&
        (state.stats.delivery_acks || 0) >= 1
      );
    });

    slow.client.resume();
    const received = [];
    for (let i = 0; i < expectedAccepted; i++) {
      const message = await slow.client.nextMessage(3000);
      assert.equal(message.data[0], 0x03);
      const delivered = decodeDeliver(message.data);
      received.push(delivered);
    }
    assert.deepEqual(
      received.map((delivered) => delivered.payload[0]),
      Array.from({ length: expectedAccepted }, (_, i) => i),
    );
    assert.equal(await slow.client.expectSilence(150), true);

    slow.client.send(encodeDeliverAck(expectedAccepted * payloadLen));
    await waitForStats(relay, (state) => {
      const stateSlow = state.liveConnections.find(
        (entry) => entry.peerHex === slowId.publicKeyHex,
      );
      return (
        stateSlow &&
        stateSlow.inFlightBytes === 0 &&
        stateSlow.ackedBytes === expectedAccepted * payloadLen
      );
    });

    const postAckPayload = new Uint8Array(100).fill(0x77);
    postAckPayload[0] = 0x42;
    host.client.send(
      encodeSend(slowId.publicKey, slow.routeId, postAckPayload),
    );
    const postAckDelivered = await expectDeliver(slow.client);
    assert.deepEqual(new Uint8Array(postAckDelivered.payload), postAckPayload);

    stats = await waitForStats(
      relay,
      (state) => state.stats.forwarded_frames >= expectedAccepted + 3,
    );
    assert.equal(stats.stats.backpressure_rejects, expectedRejected);
    assert.equal(stats.stats.forwarded_frames, expectedAccepted + 3);
    assert.equal(stats.stats.max_in_flight_bytes, expectedAccepted * payloadLen);
    console.log(
      JSON.stringify({
        metric: "slow_reader_backpressure",
        attempted: attempts,
        accepted: expectedAccepted,
        rejected: expectedRejected,
        limitBytes: limit,
        maxInFlightBytes: stats.stats.max_in_flight_bytes,
        siblingRoundTripMs: Number(siblingRoundTripMs.toFixed(2)),
      }),
    );
  } finally {
    terminateAll(clients);
    await relay.dispose();
  }
});

test("hibernation recovery preserves authenticated routes and flow-control state", async () => {
  const persistPath = await fs.mkdtemp(
    path.join(os.tmpdir(), "octoii-cf-hibernate-"),
  );
  const hostId = await generateIdentity();
  const dialerId = await generateIdentity();
  const relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    persistPath,
  });
  const clients = [];
  try {
    const host = await connectAuthenticated(relay, hostId.publicKey, {
      identity: hostId,
      role: "listener",
    });
    const dialer = await connectAuthenticated(relay, hostId.publicKey, {
      identity: dialerId,
      role: "dialer",
    });
    clients.push(host.client, dialer.client);

    const first = text("first");
    const second = text("second");
    host.client.send(encodeSend(dialerId.publicKey, dialer.routeId, first));
    assert.deepEqual(
      new Uint8Array((await expectDeliver(dialer.client)).payload),
      first,
    );
    host.client.send(encodeSend(dialerId.publicKey, dialer.routeId, second));
    assert.deepEqual(
      new Uint8Array((await expectDeliver(dialer.client)).payload),
      second,
    );
    const inFlight = first.length + second.length;

    const before = await waitForStats(
      relay,
      (state) =>
        (state.stats.forwarded_frames || 0) >= 2 &&
        state.liveConnections.some(
          (entry) =>
            entry.peerHex === dialerId.publicKeyHex &&
            entry.inFlightBytes === inFlight,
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
    assert.equal(host.client.closed, null);
    assert.equal(dialer.client.closed, null);

    const afterEvict = await waitForStats(
      relay,
      (state) =>
        (state.stats.do_instances || 0) >= 2 &&
        (state.stats.hibernation_recoveries || 0) >= 1,
    );
    assert.equal(afterEvict.epoch, 1);
    assert.equal(afterEvict.liveConnections.length, 2);
    assert.equal(afterEvict.stats.hibernation_recoveries, 1);
    assert.equal(afterEvict.stats.restart_invalidations || 0, 0);
    const recoveredDialer = afterEvict.liveConnections.find(
      (entry) => entry.peerHex === dialerId.publicKeyHex,
    );
    assert.equal(recoveredDialer.role, "dialer");
    assert.equal(BigInt(recoveredDialer.routeId), dialer.routeId);
    assert.equal(recoveredDialer.epoch, 1);
    assert.equal(recoveredDialer.inFlightBytes, inFlight);
    assert.equal(recoveredDialer.ackedBytes, 0);

    dialer.client.send(encodeDeliverAck(inFlight));
    const third = text("third");
    host.client.send(encodeSend(dialerId.publicKey, dialer.routeId, third));
    assert.deepEqual(
      new Uint8Array((await expectDeliver(dialer.client)).payload),
      third,
    );

    const finalStats = await waitForStats(relay, (state) => {
      const current = state.liveConnections.find(
        (entry) => entry.peerHex === dialerId.publicKeyHex,
      );
      return (
        (state.stats.forwarded_frames || 0) >= 3 &&
        current &&
        current.ackedBytes === inFlight &&
        current.inFlightBytes === third.length
      );
    });
    assert.equal(finalStats.epoch, 1);
    assert.equal(finalStats.stats.forwarded_bytes, inFlight + third.length);
    assert.ok(finalStats.stats.hibernation_recoveries >= 1);
  } finally {
    terminateAll(clients);
    await relay.dispose();
    await fs.rm(persistPath, { recursive: true, force: true });
  }
});

test("restart fencing invalidates old routes and pending challenges on SQLite recovery", async () => {
  const persistPath = await fs.mkdtemp(
    path.join(os.tmpdir(), "octoii-cf-restart-"),
  );
  const hostId = await generateIdentity();
  const dialerId = await generateIdentity();
  const pendingId = await generateIdentity();
  let relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    persistPath,
  });
  let host = null;
  let dialer = null;
  let pending = null;
  let restartedHost = null;
  let restartedDialer = null;
  try {
    const firstRelay = relay;
    host = await connectAuthenticated(firstRelay, hostId.publicKey, {
      identity: hostId,
      role: "listener",
    });
    dialer = await connectAuthenticated(firstRelay, hostId.publicKey, {
      identity: dialerId,
      role: "dialer",
    });
    const oldRouteId = dialer.routeId;
    assert.equal(host.routeId, 0n);
    assert.ok(oldRouteId >= 1n);

    pending = await connectWebSocket(firstRelay, pendingId, {
      role: "dialer",
    });
    assert.equal(pending.client.closed, null);

    const before = await firstRelay.stats();
    assert.equal(before.epoch, 1);
    assert.ok(before.challengeStates.pending >= 1);
    assert.equal(before.persistedActiveConnections.length, 2);

    // Dispose the runtime without explicitly closing WebSockets: this leaves
    // persisted active rows and a pending challenge, like an abrupt restart.
    await relay.dispose();
    relay = null;

    relay = await startRelay({
      hostPublicKeyHex: hostId.publicKeyHex,
      persistPath,
    });
    const recovered = await relay.stats();
    assert.equal(recovered.epoch, 2);
    assert.equal(recovered.stats.restart_invalidations, 1);
    assert.equal(recovered.stats.stale_connections_fenced, 2);
    assert.equal(recovered.stats.do_instances, 2);
    assert.equal(recovered.liveConnections.length, 0);
    assert.equal(recovered.persistedActiveConnections.length, 0);
    assert.ok(recovered.challengeStates.restart_stale >= 1);

    restartedHost = await connectAuthenticated(relay, hostId.publicKey, {
      identity: hostId,
      role: "listener",
    });
    restartedDialer = await connectAuthenticated(relay, hostId.publicKey, {
      identity: dialerId,
      role: "dialer",
    });
    assert.equal(restartedHost.routeId, 0n);
    assert.ok(restartedDialer.routeId > oldRouteId);

    restartedHost.client.send(
      encodeSend(dialerId.publicKey, oldRouteId, text("stale-route")),
    );
    const staleUnavailable = await expectUnavailable(restartedHost.client);
    assert.equal(bytesToHex(staleUnavailable.dstPeer), dialerId.publicKeyHex);
    assert.equal(staleUnavailable.dstRouteId, oldRouteId);
    assert.equal(await restartedDialer.client.expectSilence(150), true);

    restartedHost.client.send(
      encodeSend(
        dialerId.publicKey,
        restartedDialer.routeId,
        text("fresh-route"),
      ),
    );
    const delivered = await expectDeliver(restartedDialer.client);
    assert.deepEqual(new Uint8Array(delivered.payload), text("fresh-route"));

    const finalStats = await waitForStats(
      relay,
      (state) =>
        (state.stats.forwarded_frames || 0) >= 1 &&
        (state.stats.unavailable_frames || 0) >= 1,
    );
    assert.equal(finalStats.epoch, 2);
    assert.equal(finalStats.stats.restart_invalidations, 1);
  } finally {
    terminateAll([
      host?.client,
      dialer?.client,
      pending?.client,
      restartedHost?.client,
      restartedDialer?.client,
    ]);
    if (relay) await relay.dispose();
    await fs.rm(persistPath, { recursive: true, force: true });
  }
});

test("restart with only pending challenges still advances epoch and fences them", async () => {
  const persistPath = await fs.mkdtemp(
    path.join(os.tmpdir(), "octoii-cf-restart-pending-"),
  );
  const hostId = await generateIdentity();
  let relay = await startRelay({
    hostPublicKeyHex: hostId.publicKeyHex,
    persistPath,
  });
  let pending = null;
  try {
    pending = await connectWebSocket(relay, await generateIdentity(), {
      role: "dialer",
    });
    const before = await relay.stats();
    assert.equal(before.epoch, 1);
    assert.equal(before.challengeStates.pending, 1);
    assert.equal(before.persistedActiveConnections.length, 0);

    await relay.dispose();
    relay = await startRelay({
      hostPublicKeyHex: hostId.publicKeyHex,
      persistPath,
    });
    const recovered = await relay.stats();
    assert.equal(recovered.epoch, 2);
    assert.equal(recovered.stats.restart_invalidations, 1);
    assert.equal(recovered.stats.stale_connections_fenced || 0, 0);
    assert.equal(recovered.challengeStates.restart_stale, 1);
    assert.equal(recovered.challengeStates.pending || 0, 0);
    assert.equal(recovered.liveConnections.length, 0);
  } finally {
    terminateAll([pending?.client]);
    if (relay) await relay.dispose();
    await fs.rm(persistPath, { recursive: true, force: true });
  }
});
