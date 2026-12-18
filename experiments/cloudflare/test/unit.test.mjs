import test from "node:test";
import assert from "node:assert/strict";

import {
  AUTH_DOMAIN,
  FRAME_AUTH_CHALLENGE,
  FRAME_AUTH_PROOF,
  FRAME_DELIVER,
  FRAME_DELIVER_ACK,
  FRAME_REGISTERED,
  FRAME_SEND,
  FRAME_UNAVAILABLE,
  MAX_FRAME_BYTES,
  MAX_PAYLOAD_BYTES,
  ERROR_REASONS,
  canonicalAuthTranscript,
  bytesToHex,
  closeCodeFor,
  decodeAuthChallenge,
  decodeAuthProof,
  decodeDeliver,
  decodeDeliverAck,
  decodeRegistered,
  decodeSend,
  decodeUnavailable,
  encodeAuthChallenge,
  encodeAuthProof,
  encodeDeliver,
  encodeDeliverAck,
  encodeRegistered,
  encodeSend,
  encodeUnavailable,
  hexToBytes,
} from "../src/protocol.mjs";

const K = Uint8Array.from({ length: 32 }, (_, i) => i);
const R = Uint8Array.from({ length: 8 }, (_, i) => i + 1);
const K_HEX = bytesToHex(K);
const R_HEX = bytesToHex(R);

test("RFC-0004 octoii-relay.v1 golden vectors match exact bytes", () => {
  assert.equal(bytesToHex(encodeRegistered(0n)), "010000000000000000");
  assert.deepEqual(encodeRegistered(BigInt("0x" + R_HEX)), Uint8Array.from([0x01, ...R]));
  assert.equal(decodeRegistered(encodeRegistered(0n)).routeId, 0n);
  assert.equal(decodeRegistered(Uint8Array.from([0x01, ...R])).routeId, BigInt("0x" + R_HEX));

  const send = encodeSend(K, BigInt("0x" + R_HEX), Uint8Array.of(0xff));
  assert.equal(bytesToHex(send), `02${K_HEX}${R_HEX}ff`);
  assert.equal(send.length, 42);
  const decodedSend = decodeSend(Uint8Array.from([0x02, ...K, ...R, 0xff]));
  assert.deepEqual(decodedSend.dstPeer, K);
  assert.equal(decodedSend.dstRouteId, BigInt("0x" + R_HEX));
  assert.deepEqual(decodedSend.payload, Uint8Array.of(0xff));

  const deliver = encodeDeliver(K, BigInt("0x" + R_HEX), Uint8Array.of(0xff));
  assert.equal(bytesToHex(deliver), `03${K_HEX}${R_HEX}ff`);
  assert.equal(deliver.length, 42);
  const decodedDeliver = decodeDeliver(Uint8Array.from([0x03, ...K, ...R, 0xff]));
  assert.deepEqual(decodedDeliver.srcPeer, K);
  assert.equal(decodedDeliver.srcRouteId, BigInt("0x" + R_HEX));
  assert.deepEqual(decodedDeliver.payload, Uint8Array.of(0xff));

  const unavailable = encodeUnavailable(K, BigInt("0x" + R_HEX));
  assert.equal(bytesToHex(unavailable), `04${K_HEX}${R_HEX}`);
  assert.equal(unavailable.length, 41);
  const decodedUnavailable = decodeUnavailable(Uint8Array.from([0x04, ...K, ...R]));
  assert.deepEqual(decodedUnavailable.dstPeer, K);
  assert.equal(decodedUnavailable.dstRouteId, BigInt("0x" + R_HEX));
});

test("relay data frame boundaries and wrong directions are rejected", () => {
  const maxPayload = new Uint8Array(MAX_PAYLOAD_BYTES).fill(0xa5);
  const maxSend = encodeSend(K, 7n, maxPayload);
  assert.equal(maxSend.length, MAX_FRAME_BYTES);
  assert.equal(decodeSend(maxSend).payload.length, MAX_PAYLOAD_BYTES);

  const maxDeliver = encodeDeliver(K, 7n, maxPayload);
  assert.equal(maxDeliver.length, MAX_FRAME_BYTES);
  assert.equal(decodeDeliver(maxDeliver).payload.length, MAX_PAYLOAD_BYTES);

  assert.throws(() => encodeSend(K, 7n, new Uint8Array()));
  assert.throws(() => encodeSend(K, 7n, new Uint8Array(MAX_PAYLOAD_BYTES + 1)));
  assert.throws(() => encodeDeliver(K, 7n, new Uint8Array()));
  assert.throws(() => encodeDeliver(K, 7n, new Uint8Array(MAX_PAYLOAD_BYTES + 1)));

  assert.throws(() => decodeSend(new Uint8Array(41)));
  assert.throws(() => decodeSend(new Uint8Array(42)));
  assert.throws(() => decodeSend(Uint8Array.of(FRAME_DELIVER, ...K, ...R, 0xff)));
  assert.throws(() => decodeDeliver(Uint8Array.of(FRAME_SEND, ...K, ...R, 0xff)));
  assert.throws(() => decodeSend(new Uint8Array(MAX_FRAME_BYTES + 1)));
  assert.throws(() => decodeSend(Uint8Array.of(FRAME_SEND, ...K, ...R, ...new Uint8Array(MAX_PAYLOAD_BYTES + 1))));
  assert.throws(() => decodeUnavailable(Uint8Array.of(FRAME_UNAVAILABLE, ...K, 1)));
  assert.throws(() => decodeRegistered(Uint8Array.of(0x02, 0, 0, 0, 0, 0, 0, 0, 0)));
  assert.throws(() => decodeRegistered(Uint8Array.of(0x01, 0, 0, 0, 0, 0, 0, 0)));
});

test("auth frames round-trip and reject malformed lengths", () => {
  const challenge = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);
  const deadlineMs = 1_800_000_000_000;
  const frame = encodeAuthChallenge(challenge, deadlineMs);
  assert.equal(frame.length, 41);
  assert.equal(frame[0], FRAME_AUTH_CHALLENGE);
  assert.deepEqual(decodeAuthChallenge(frame), { challenge, deadlineMs });
  assert.throws(() => encodeAuthChallenge(challenge, Number.MAX_SAFE_INTEGER + 1));
  assert.throws(() => encodeAuthChallenge(challenge, -1));

  const proof = encodeAuthProof({
    role: "dialer",
    devicePeerId: K,
    deadlineMs,
    signature: new Uint8Array(64).fill(7),
  });
  assert.equal(proof.length, 106);
  assert.equal(proof[0], FRAME_AUTH_PROOF);
  assert.deepEqual(decodeAuthProof(proof), {
    role: "dialer",
    devicePeerId: K,
    deadlineMs,
    signature: new Uint8Array(64).fill(7),
  });
  assert.throws(() => decodeAuthProof(proof.slice(0, 105)));
  assert.throws(() => decodeAuthProof(new Uint8Array(106)));

  const ack = encodeDeliverAck(261_980);
  assert.equal(ack.length, 9);
  assert.equal(ack[0], FRAME_DELIVER_ACK);
  assert.deepEqual(decodeDeliverAck(ack), { ackedBytes: 261_980 });
  assert.throws(() => encodeDeliverAck(-1));
  assert.throws(() => encodeDeliverAck(Number.MAX_SAFE_INTEGER + 1));
  assert.throws(() => decodeDeliverAck(new Uint8Array(8)));
  assert.throws(() => decodeDeliverAck(Uint8Array.from([FRAME_SEND, 0, 0, 0, 0, 0, 0, 0, 0])));
  assert.throws(() => decodeDeliverAck(Uint8Array.of(FRAME_DELIVER_ACK, 0x20, 0, 0, 0, 0, 0, 0, 0)));
});

test("close-code classification distinguishes unauthenticated and auth failures from protocol errors", () => {
  assert.equal(closeCodeFor(ERROR_REASONS.preauth), 4401);
  assert.equal(closeCodeFor(ERROR_REASONS.authFailed), 4401);
  assert.equal(closeCodeFor(ERROR_REASONS.wrongPeer), 4401);
  assert.equal(closeCodeFor(ERROR_REASONS.wrongRole), 4401);
  assert.equal(closeCodeFor(ERROR_REASONS.wrongTarget), 4403);
  assert.equal(closeCodeFor(ERROR_REASONS.expired), 4408);
  assert.equal(closeCodeFor(ERROR_REASONS.replay), 4408);
  assert.equal(closeCodeFor(ERROR_REASONS.listenerConflict), 4409);
  for (const reason of [
    ERROR_REASONS.malformed,
    ERROR_REASONS.wrongFrame,
    ERROR_REASONS.oversize,
    ERROR_REASONS.unavailable,
    ERROR_REASONS.backpressure,
    ERROR_REASONS.restartFenced,
  ]) {
    assert.equal(closeCodeFor(reason), 4400);
  }
  assert.throws(() => closeCodeFor("not-a-reason"));
});

test("canonical auth transcript binds every field with domain separation", () => {
  const base = {
    deploymentId: "deploy-a",
    authority: "authority-a",
    protocol: "octoii-relay.v1",
    role: "listener",
    targetHost: K,
    challenge: Uint8Array.from({ length: 32 }, (_, i) => 0x10 + i),
    devicePeerId: Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i),
    deadlineMs: 1_800_000_000_000,
  };
  const expectedPrefix = (() => {
    const domain = new TextEncoder().encode(AUTH_DOMAIN);
    return Uint8Array.from([domain.length >> 8, domain.length & 0xff, ...domain]);
  })();
  const baseline = canonicalAuthTranscript(base);
  assert.deepEqual(baseline.slice(0, expectedPrefix.length), expectedPrefix);
  const domainBytes = new TextEncoder().encode(AUTH_DOMAIN).length;
  const strLen = (value) => new TextEncoder().encode(value).length;
  const expectedLength = [AUTH_DOMAIN, base.deploymentId, base.authority, base.protocol]
    .reduce((total, value) => total + 2 + strLen(value), 0) + 1 + 32 + 32 + 32 + 8;
  assert.equal(baseline.length, expectedLength);
  assert.equal(baseline[2 + domainBytes], 0);
  assert.equal(baseline[2 + domainBytes + 1], 8);
  assert.equal(baseline[2 + domainBytes + 2], "d".charCodeAt(0));

  const mutations = [
    { ...base, domain: undefined, deploymentId: "deploy-b" },
    { ...base, authority: "authority-b" },
    { ...base, protocol: "other.v1" },
    { ...base, role: "dialer" },
    { ...base, targetHost: Uint8Array.from(base.targetHost, (b) => b ^ 1) },
    { ...base, challenge: Uint8Array.from(base.challenge, (b) => b ^ 1) },
    { ...base, devicePeerId: Uint8Array.from(base.devicePeerId, (b) => b ^ 1) },
    { ...base, deadlineMs: base.deadlineMs + 1 },
  ];
  for (const mutation of mutations) {
    const changed = canonicalAuthTranscript(mutation);
    assert.notDeepEqual(changed, baseline);
  }
  assert.throws(() => canonicalAuthTranscript({ ...base, targetHost: K.slice(1) }));
  assert.throws(() => canonicalAuthTranscript({ ...base, challenge: K.slice(1) }));
  assert.throws(() => canonicalAuthTranscript({ ...base, deadlineMs: -1 }));
  assert.throws(() => canonicalAuthTranscript({ ...base, deploymentId: "" }));
});
