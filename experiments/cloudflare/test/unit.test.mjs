import test from "node:test";
import assert from "node:assert/strict";

import {
  AUTH_DOMAIN,
  CAP_REQUIRED_F2,
  CTRL_ERR_CONFLICTING_REVISION,
  CTRL_ERR_INVITE_EXPIRED,
  CTRL_ERR_NOT_BOUND,
  ERROR_REASONS,
  FRAME_AUTH_CHALLENGE,
  FRAME_AUTH_PROOF,
  FRAME_DELIVER,
  FRAME_DELIVER_ACK,
  FRAME_REGISTER_ERROR,
  FRAME_REGISTERED,
  FRAME_SEND,
  FRAME_UNAVAILABLE,
  HTTP_EQUIV_CONFLICT,
  HTTP_EQUIV_FORBIDDEN,
  HTTP_EQUIV_NOT_IMPLEMENTED,
  HTTP_EQUIV_SERVICE_UNAVAILABLE,
  INVITE_CLAIM_ACTION_ACCEPT,
  INVITE_CLAIM_ACTION_REJECT,
  INVITE_CLOSE_EXPIRED,
  INVITE_CLOSE_HOST_CLOSED,
  MAX_FRAME_BYTES,
  MAX_PAYLOAD_BYTES,
  ROLE_CONTROL,
  ROLE_INVITE_DIALER,
  ROLE_MANAGED_LISTENER,
  ROLE_SCOPED_DIALER,
  ROUTE_ID_INVITE_FLAG,
  SUBPROTOCOL_CONTROL,
  SUBPROTOCOL_DATA,
  bytesToHex,
  canonicalAuthTranscript,
  closeCodeFor,
  decodeAuthChallenge,
  decodeAuthProof,
  decodeCtrlBound,
  decodeCtrlCloseInvite,
  decodeCtrlError,
  decodeCtrlHello,
  decodeCtrlInviteAck,
  decodeCtrlInviteClaimAck,
  decodeCtrlInviteClaimed,
  decodeCtrlInviteClosed,
  decodeCtrlOpenInvite,
  decodeCtrlSyncAck,
  decodeCtrlSyncContacts,
  decodeDeliver,
  decodeDeliverAck,
  decodeRegisterError,
  decodeRegistered,
  decodeSend,
  decodeUnavailable,
  encodeAuthChallenge,
  encodeAuthProof,
  encodeCtrlBound,
  encodeCtrlCloseInvite,
  encodeCtrlError,
  encodeCtrlHello,
  encodeCtrlInviteAck,
  encodeCtrlInviteClaimAck,
  encodeCtrlInviteClaimed,
  encodeCtrlInviteClosed,
  encodeCtrlOpenInvite,
  encodeCtrlSyncAck,
  encodeCtrlSyncContacts,
  encodeDeliver,
  encodeDeliverAck,
  encodeRegisterError,
  encodeRegistered,
  encodeSend,
  encodeUnavailable,
  hashCanonicalContacts,
  hashInviteClaimSecret,
  isInviteRouteId,
  isOrdinaryRouteId,
  soleSubprotocol,
} from "../src/protocol.mjs";

const K = Uint8Array.from({ length: 32 }, (_, i) => i);
const K2 = Uint8Array.from({ length: 32 }, (_, i) => i + 0x20);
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

  assert.equal(isOrdinaryRouteId(0n), false);
  assert.equal(isOrdinaryRouteId(1n), true);
  assert.equal(isOrdinaryRouteId(ROUTE_ID_INVITE_FLAG | 1n), false);
  assert.equal(isInviteRouteId(0n), false);
  assert.equal(isInviteRouteId(ROUTE_ID_INVITE_FLAG), false);
  assert.equal(isInviteRouteId(ROUTE_ID_INVITE_FLAG | 1n), true);
  assert.equal(soleSubprotocol("octoii-relay.v1"), SUBPROTOCOL_DATA);
  assert.equal(soleSubprotocol("octoii-relay.v1, octoii-relay-control.v1"), null);
  assert.equal(soleSubprotocol(""), null);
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
  assert.throws(() => decodeUnavailable(Uint8Array.of(FRAME_UNAVAILABLE, ...K, 1)));
  assert.throws(() => decodeRegistered(Uint8Array.of(0x02, 0, 0, 0, 0, 0, 0, 0, 0)));
  assert.throws(() => decodeRegistered(Uint8Array.of(0x01, 0, 0, 0, 0, 0, 0, 0)));
});

test("RFC-0004 F1/F2 control frames round-trip and reject malformed inputs", async () => {
  const nonce = new Uint8Array(32).fill(0x55);
  const hello = encodeCtrlHello(CAP_REQUIRED_F2, 128, nonce);
  assert.equal(hello.length, 41);
  assert.deepEqual(decodeCtrlHello(hello), { flags: CAP_REQUIRED_F2, maxContacts: 128, nonce });

  const bound = encodeCtrlBound(42n);
  assert.equal(bound.length, 9);
  assert.deepEqual(decodeCtrlBound(bound), { listenerLeaseId: 42n });
  assert.throws(() => encodeCtrlBound(0n));

  const sync = encodeCtrlSyncContacts(1n, 42n, 3n, [K, K2]);
  assert.equal(sync.length, 27 + 64);
  const decSync = decodeCtrlSyncContacts(sync);
  assert.equal(decSync.requestId, 1n);
  assert.equal(decSync.listenerLeaseId, 42n);
  assert.equal(decSync.revision, 3n);
  assert.equal(decSync.contacts.length, 2);
  assert.deepEqual(decSync.contacts[0], K);
  assert.deepEqual(decSync.contacts[1], K2);
  assert.throws(() => encodeCtrlSyncContacts(1n, 42n, 3n, [K2, K]));

  const ack = encodeCtrlSyncAck(1n, 42n, 3n, 2);
  assert.equal(ack.length, 27);
  assert.deepEqual(decodeCtrlSyncAck(ack), {
    requestId: 1n,
    listenerLeaseId: 42n,
    appliedRevision: 3n,
    contactCount: 2,
  });

  const ctrlErr = encodeCtrlError(1n, 42n, 3n, CTRL_ERR_CONFLICTING_REVISION);
  assert.equal(ctrlErr.length, 27);
  assert.deepEqual(decodeCtrlError(ctrlErr), {
    requestId: 1n,
    listenerLeaseId: 42n,
    revisionOrInviteId: 3n,
    code: CTRL_ERR_CONFLICTING_REVISION,
  });
  assert.throws(() => encodeCtrlError(1n, 42n, 3n, 0x00ff));
  assert.equal(decodeCtrlError(encodeCtrlError(2n, 0n, 0n, CTRL_ERR_NOT_BOUND)).code, CTRL_ERR_NOT_BOUND);
  assert.equal(decodeCtrlError(encodeCtrlError(3n, 42n, 9n, CTRL_ERR_INVITE_EXPIRED)).code, CTRL_ERR_INVITE_EXPIRED);

  const secret = new Uint8Array(32).fill(0x9a);
  const claimHash = await hashInviteClaimSecret(secret);
  assert.equal(claimHash.length, 32);

  const openAny = encodeCtrlOpenInvite(10n, 42n, 7n, 15000, claimHash, null);
  assert.equal(openAny.length, 62);
  assert.deepEqual(decodeCtrlOpenInvite(openAny), {
    requestId: 10n,
    listenerLeaseId: 42n,
    inviteId: 7n,
    ttlMs: 15000,
    claimHash,
    targetPeer: null,
  });

  const openTargeted = encodeCtrlOpenInvite(11n, 42n, 8n, 15000, claimHash, K2);
  assert.equal(openTargeted.length, 94);
  assert.deepEqual(decodeCtrlOpenInvite(openTargeted).targetPeer, K2);

  const invAck = encodeCtrlInviteAck(10n, 42n, 7n, 15000);
  assert.equal(invAck.length, 29);
  assert.deepEqual(decodeCtrlInviteAck(invAck), {
    requestId: 10n,
    listenerLeaseId: 42n,
    inviteId: 7n,
    effectiveTtlMs: 15000,
  });

  const closeInv = encodeCtrlCloseInvite(12n, 42n, 7n);
  assert.equal(closeInv.length, 25);
  assert.deepEqual(decodeCtrlCloseInvite(closeInv), { requestId: 12n, listenerLeaseId: 42n, inviteId: 7n });

  const closedInv = encodeCtrlInviteClosed(0n, 42n, 7n, INVITE_CLOSE_EXPIRED);
  assert.equal(closedInv.length, 27);
  assert.deepEqual(decodeCtrlInviteClosed(closedInv), {
    requestId: 0n,
    listenerLeaseId: 42n,
    inviteId: 7n,
    reason: INVITE_CLOSE_EXPIRED,
  });
  assert.equal(decodeCtrlInviteClosed(encodeCtrlInviteClosed(12n, 42n, 7n, INVITE_CLOSE_HOST_CLOSED)).reason, INVITE_CLOSE_HOST_CLOSED);

  const invRoute = ROUTE_ID_INVITE_FLAG | 5n;
  const claimed = encodeCtrlInviteClaimed(42n, 7n, invRoute, K2);
  assert.equal(claimed.length, 57);
  assert.deepEqual(decodeCtrlInviteClaimed(claimed), {
    listenerLeaseId: 42n,
    inviteId: 7n,
    dialerRouteId: invRoute,
    dialerPeer: K2,
  });
  assert.throws(() => encodeCtrlInviteClaimed(42n, 7n, 5n, K2));

  const claimAck = encodeCtrlInviteClaimAck(13n, 42n, 7n, invRoute, INVITE_CLAIM_ACTION_ACCEPT);
  assert.equal(claimAck.length, 34);
  assert.deepEqual(decodeCtrlInviteClaimAck(claimAck), {
    requestId: 13n,
    listenerLeaseId: 42n,
    inviteId: 7n,
    dialerRouteId: invRoute,
    action: INVITE_CLAIM_ACTION_ACCEPT,
  });
  assert.equal(
    decodeCtrlInviteClaimAck(encodeCtrlInviteClaimAck(14n, 42n, 7n, invRoute, INVITE_CLAIM_ACTION_REJECT)).action,
    INVITE_CLAIM_ACTION_REJECT,
  );

  const h1 = await hashCanonicalContacts([K, K2]);
  const h2 = await hashCanonicalContacts([K, K2]);
  const h3 = await hashCanonicalContacts([K]);
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
});

test("Cloudflare auth frames (0x81/0x82/0x83/0x84) round-trip and reject malformed inputs", () => {
  const challenge = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);
  const deadlineMs = 1_800_000_000_000;
  const frame = encodeAuthChallenge(challenge, deadlineMs);
  assert.equal(frame.length, 41);
  assert.equal(frame[0], FRAME_AUTH_CHALLENGE);
  assert.deepEqual(decodeAuthChallenge(frame), { challenge, deadlineMs });
  assert.throws(() => encodeAuthChallenge(new Uint8Array(32), deadlineMs));
  assert.throws(() => encodeAuthChallenge(challenge, 0));
  assert.throws(() => encodeAuthChallenge(challenge, Number.MAX_SAFE_INTEGER + 1));
  assert.throws(() => decodeAuthChallenge(new Uint8Array(41)));

  const proof = encodeAuthProof({
    roleCode: ROLE_SCOPED_DIALER,
    devicePeerId: K,
    deadlineMs,
    signature: new Uint8Array(64).fill(7),
  });
  assert.equal(proof.length, 106);
  assert.equal(proof[0], FRAME_AUTH_PROOF);
  assert.deepEqual(decodeAuthProof(proof), {
    roleCode: ROLE_SCOPED_DIALER,
    devicePeerId: K,
    deadlineMs,
    signature: new Uint8Array(64).fill(7),
  });
  assert.throws(() => decodeAuthProof(proof.slice(0, 105)));
  assert.throws(() => decodeAuthProof(new Uint8Array(106)));
  const badRoleProof = proof.slice();
  badRoleProof[1] = 4;
  assert.throws(() => decodeAuthProof(badRoleProof));

  const ack = encodeDeliverAck(261_980);
  assert.equal(ack.length, 9);
  assert.equal(ack[0], FRAME_DELIVER_ACK);
  assert.deepEqual(decodeDeliverAck(ack), { ackedBytes: 261_980 });
  assert.throws(() => encodeDeliverAck(-1));
  assert.throws(() => encodeDeliverAck(Number.MAX_SAFE_INTEGER + 1));
  assert.throws(() => decodeDeliverAck(new Uint8Array(8)));
  assert.throws(() => decodeDeliverAck(Uint8Array.from([FRAME_SEND, 0, 0, 0, 0, 0, 0, 0, 0])));
  assert.throws(() => decodeDeliverAck(Uint8Array.of(FRAME_DELIVER_ACK, 0x20, 0, 0, 0, 0, 0, 0, 0)));

  for (const code of [
    HTTP_EQUIV_FORBIDDEN,
    HTTP_EQUIV_CONFLICT,
    HTTP_EQUIV_NOT_IMPLEMENTED,
    HTTP_EQUIV_SERVICE_UNAVAILABLE,
  ]) {
    const regErr = encodeRegisterError(code);
    assert.equal(regErr.length, 3);
    assert.equal(regErr[0], FRAME_REGISTER_ERROR);
    assert.deepEqual(decodeRegisterError(regErr), { statusCode: code });
  }
  assert.throws(() => encodeRegisterError(200));
  assert.throws(() => decodeRegisterError(new Uint8Array([FRAME_REGISTER_ERROR, 0x01, 0x90])));
  assert.throws(() => decodeRegisterError(new Uint8Array([FRAME_REGISTER_ERROR, 0x01])));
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

test("canonical auth transcript binds every field with octoii-net/cloudflare/auth/v1 domain separation", () => {
  const hostPath = `/v1/hosts/${K_HEX}/relay`;
  const base = {
    path: hostPath,
    authority: "localhost:9443",
    subprotocol: SUBPROTOCOL_DATA,
    roleCode: ROLE_MANAGED_LISTENER,
    targetHost: K,
    challenge: Uint8Array.from({ length: 32 }, (_, i) => 0x10 + i),
    devicePeerId: Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i),
    deadlineMs: 1_800_000_000_000,
    context: Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i),
  };
  assert.equal(AUTH_DOMAIN, "octoii-net/cloudflare/auth/v1");
  const expectedPrefix = (() => {
    const domain = new TextEncoder().encode(AUTH_DOMAIN);
    return Uint8Array.from([domain.length >> 8, domain.length & 0xff, ...domain]);
  })();
  const baseline = canonicalAuthTranscript(base);
  assert.deepEqual(baseline.slice(0, expectedPrefix.length), expectedPrefix);
  const strLen = (value) => new TextEncoder().encode(value).length;
  const expectedLength =
    [AUTH_DOMAIN, base.path, base.authority, base.subprotocol].reduce(
      (total, value) => total + 2 + strLen(value),
      0,
    ) +
    (1 + 32 + 32 + 32 + 8 + 32);
  assert.equal(baseline.length, expectedLength);

  const mutations = [
    { ...base, path: `/v1/hosts/${bytesToHex(K2)}/relay` },
    { ...base, authority: "example.com:443" },
    { ...base, subprotocol: SUBPROTOCOL_CONTROL },
    { ...base, roleCode: ROLE_CONTROL },
    { ...base, roleCode: ROLE_INVITE_DIALER },
    { ...base, targetHost: Uint8Array.from(base.targetHost, (b) => b ^ 1) },
    { ...base, challenge: Uint8Array.from(base.challenge, (b) => b ^ 1) },
    { ...base, devicePeerId: Uint8Array.from(base.devicePeerId, (b) => b ^ 1) },
    { ...base, deadlineMs: base.deadlineMs + 1 },
    { ...base, context: Uint8Array.from(base.context, (b) => b ^ 1) },
  ];
  for (const mutation of mutations) {
    assert.notDeepEqual(canonicalAuthTranscript(mutation), baseline);
  }
  assert.throws(() => canonicalAuthTranscript({ ...base, roleCode: 4 }));
  assert.throws(() => canonicalAuthTranscript({ ...base, targetHost: K.slice(1) }));
  assert.throws(() => canonicalAuthTranscript({ ...base, challenge: K.slice(1) }));
  assert.throws(() => canonicalAuthTranscript({ ...base, context: K.slice(1) }));
  assert.throws(() => canonicalAuthTranscript({ ...base, deadlineMs: -1 }));
  assert.throws(() => canonicalAuthTranscript({ ...base, path: "" }));
});
