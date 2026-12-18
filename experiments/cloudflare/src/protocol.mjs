// Pure-JS protocol codec for the local Cloudflare feasibility experiment.
// Data-plane frames match the fixed octoii-relay.v1 golden vectors from RFC-0004.
// Authentication frames and canonical transcript are experiment-specific and are
// not compatible with the unmodified v0.5.0 Relay or SDK.

export const FRAME_REGISTERED = 0x01;
export const FRAME_SEND = 0x02;
export const FRAME_DELIVER = 0x03;
export const FRAME_UNAVAILABLE = 0x04;

export const FRAME_AUTH_CHALLENGE = 0x81;
export const FRAME_AUTH_PROOF = 0x82;
export const FRAME_DELIVER_ACK = 0x83;

export const MAX_FRAME_BYTES = 65536;
export const MAX_PAYLOAD_BYTES = 65495; // 65536 - 1 - 32 - 8
export const AUTH_CHALLENGE_BYTES = 32;
export const AUTH_PROOF_BYTES = 64;

export const ROLE_LISTENER = 0;
export const ROLE_DIALER = 1;

export const AUTH_DOMAIN = "octoii-net/cloudflare-feasibility/auth/v1";

export const ERROR_REASONS = Object.freeze({
  malformed: "malformed",
  preauth: "unauthenticated",
  authFailed: "authentication_failed",
  wrongRole: "wrong_role",
  wrongPeer: "wrong_peer",
  expired: "expired",
  replay: "replay",
  wrongTarget: "wrong_target",
  listenerConflict: "listener_conflict",
  wrongFrame: "wrong_frame",
  oversize: "oversize",
  unavailable: "unavailable",
  backpressure: "backpressure",
  restartFenced: "restart_fenced",
});

/**
 * Application close-code classification for the experiment protocol.
 * Unauthenticated/identity/authorization failures are 4401 so clients can
 * distinguish an authentication problem from a generic 4400 protocol error.
 */
export function closeCodeFor(reason) {
  switch (reason) {
    case ERROR_REASONS.preauth:
    case ERROR_REASONS.wrongRole:
    case ERROR_REASONS.wrongPeer:
    case ERROR_REASONS.authFailed:
      return 4401;
    case ERROR_REASONS.wrongTarget:
      return 4403;
    case ERROR_REASONS.expired:
    case ERROR_REASONS.replay:
      return 4408;
    case ERROR_REASONS.listenerConflict:
      return 4409;
    case ERROR_REASONS.malformed:
    case ERROR_REASONS.wrongFrame:
    case ERROR_REASONS.oversize:
    case ERROR_REASONS.unavailable:
    case ERROR_REASONS.backpressure:
    case ERROR_REASONS.restartFenced:
      return 4400;
    default:
      throw new RangeError(`unknown close reason: ${reason}`);
  }
}

export function asBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError("expected binary bytes");
}

function assertLength(name, bytes, length) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new RangeError(`${name} must be exactly ${length} bytes`);
  }
}

function assertRouteId(routeId) {
  if (typeof routeId !== "bigint") throw new TypeError("routeId must be bigint");
  if (routeId < 0n || routeId > 0xffffffffffffffffn) {
    throw new RangeError("routeId out of uint64 range");
  }
}

function writeU64BE(view, offset, value) {
  assertRouteId(value);
  view.setBigUint64(offset, value, false);
}

function readU64BE(bytes, offset) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigUint64(0, false);
}

export function encodeRegistered(routeId) {
  const out = new Uint8Array(9);
  out[0] = FRAME_REGISTERED;
  writeU64BE(new DataView(out.buffer), 1, routeId);
  return out;
}

export function decodeRegistered(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 9 || bytes[0] !== FRAME_REGISTERED) {
    throw new RangeError("invalid REGISTERED frame");
  }
  return { routeId: readU64BE(bytes, 1) };
}

export function encodeSend(dstPeer, dstRouteId, payload) {
  assertLength("dstPeer", dstPeer, 32);
  const body = asBytes(payload);
  if (body.length < 1 || body.length > MAX_PAYLOAD_BYTES) {
    throw new RangeError("payload length must be 1..65495");
  }
  const out = new Uint8Array(1 + 32 + 8 + body.length);
  out[0] = FRAME_SEND;
  out.set(dstPeer, 1);
  writeU64BE(new DataView(out.buffer), 33, dstRouteId);
  out.set(body, 41);
  return out;
}

export function decodeSend(frame) {
  const bytes = asBytes(frame);
  if (bytes.length < 42 || bytes.length > MAX_FRAME_BYTES || bytes[0] !== FRAME_SEND) {
    throw new RangeError("invalid SEND frame");
  }
  const payload = bytes.slice(41);
  if (payload.length < 1 || payload.length > MAX_PAYLOAD_BYTES) {
    throw new RangeError("invalid SEND payload length");
  }
  return {
    dstPeer: bytes.slice(1, 33),
    dstRouteId: readU64BE(bytes, 33),
    payload,
  };
}

export function encodeDeliver(srcPeer, srcRouteId, payload) {
  assertLength("srcPeer", srcPeer, 32);
  const body = asBytes(payload);
  if (body.length < 1 || body.length > MAX_PAYLOAD_BYTES) {
    throw new RangeError("payload length must be 1..65495");
  }
  const out = new Uint8Array(1 + 32 + 8 + body.length);
  out[0] = FRAME_DELIVER;
  out.set(srcPeer, 1);
  writeU64BE(new DataView(out.buffer), 33, srcRouteId);
  out.set(body, 41);
  return out;
}

export function decodeDeliver(frame) {
  const bytes = asBytes(frame);
  if (bytes.length < 42 || bytes.length > MAX_FRAME_BYTES || bytes[0] !== FRAME_DELIVER) {
    throw new RangeError("invalid DELIVER frame");
  }
  const payload = bytes.slice(41);
  if (payload.length < 1 || payload.length > MAX_PAYLOAD_BYTES) {
    throw new RangeError("invalid DELIVER payload length");
  }
  return {
    srcPeer: bytes.slice(1, 33),
    srcRouteId: readU64BE(bytes, 33),
    payload,
  };
}

export function encodeUnavailable(dstPeer, dstRouteId) {
  assertLength("dstPeer", dstPeer, 32);
  const out = new Uint8Array(41);
  out[0] = FRAME_UNAVAILABLE;
  out.set(dstPeer, 1);
  writeU64BE(new DataView(out.buffer), 33, dstRouteId);
  return out;
}

export function decodeUnavailable(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 41 || bytes[0] !== FRAME_UNAVAILABLE) {
    throw new RangeError("invalid UNAVAILABLE frame");
  }
  return {
    dstPeer: bytes.slice(1, 33),
    dstRouteId: readU64BE(bytes, 33),
  };
}

function roleCode(role) {
  if (role === "listener") return ROLE_LISTENER;
  if (role === "dialer") return ROLE_DIALER;
  throw new RangeError("unknown role");
}

function roleName(code) {
  if (code === ROLE_LISTENER) return "listener";
  if (code === ROLE_DIALER) return "dialer";
  throw new RangeError("unknown role code");
}

function utf8(value) {
  if (typeof value !== "string" || value.length === 0) {
    throw new RangeError("canonical string field must be non-empty");
  }
  const bytes = new TextEncoder().encode(value);
  if (bytes.length > 65535) throw new RangeError("canonical string field too long");
  return bytes;
}

function concat(parts) {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function pushLengthPrefixedString(parts, value) {
  const bytes = utf8(value);
  const length = new Uint8Array(2);
  length[0] = bytes.length >>> 8;
  length[1] = bytes.length & 0xff;
  parts.push(length, bytes);
}

/**
 * Canonical, domain-separated transcript for one-time Ed25519 connection proof.
 * Layout: u16-prefixed strings [domain, deployment, authority, protocol],
 * u8 role, 32-byte target host, 32-byte challenge, 32-byte device peer id,
 * u64 big-endian deadline milliseconds.
 * Every field is length-delimited or fixed-size, so no two distinct field sets
 * can encode to the same bytes.
 */
export function canonicalAuthTranscript({
  deploymentId,
  authority,
  protocol,
  role,
  targetHost,
  challenge,
  devicePeerId,
  deadlineMs,
  domain = AUTH_DOMAIN,
}) {
  assertLength("targetHost", targetHost, 32);
  assertLength("challenge", challenge, 32);
  assertLength("devicePeerId", devicePeerId, 32);
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs < 0) {
    throw new RangeError("deadlineMs must be a non-negative safe integer");
  }
  const parts = [];
  pushLengthPrefixedString(parts, domain);
  pushLengthPrefixedString(parts, deploymentId);
  pushLengthPrefixedString(parts, authority);
  pushLengthPrefixedString(parts, protocol);
  parts.push(Uint8Array.of(roleCode(role)));
  parts.push(targetHost);
  parts.push(challenge);
  parts.push(devicePeerId);
  const deadline = new Uint8Array(8);
  const deadlineView = new DataView(deadline.buffer);
  deadlineView.setBigUint64(0, BigInt(deadlineMs), false);
  parts.push(deadline);
  return concat(parts);
}

export function encodeAuthChallenge(challenge, deadlineMs) {
  assertLength("challenge", challenge, AUTH_CHALLENGE_BYTES);
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs < 0) {
    throw new RangeError("deadlineMs must be a non-negative safe integer");
  }
  const out = new Uint8Array(1 + AUTH_CHALLENGE_BYTES + 8);
  out[0] = FRAME_AUTH_CHALLENGE;
  out.set(challenge, 1);
  new DataView(out.buffer).setBigUint64(1 + AUTH_CHALLENGE_BYTES, BigInt(deadlineMs), false);
  return out;
}

export function decodeAuthChallenge(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 1 + AUTH_CHALLENGE_BYTES + 8 || bytes[0] !== FRAME_AUTH_CHALLENGE) {
    throw new RangeError("invalid AUTH_CHALLENGE frame");
  }
  const deadlineBig = readU64BE(bytes, 1 + AUTH_CHALLENGE_BYTES);
  if (deadlineBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("challenge deadline exceeds safe integer");
  }
  return {
    challenge: bytes.slice(1, 1 + AUTH_CHALLENGE_BYTES),
    deadlineMs: Number(deadlineBig),
  };
}

export function encodeAuthProof({ role, devicePeerId, deadlineMs, signature }) {
  const code = roleCode(role);
  assertLength("devicePeerId", devicePeerId, 32);
  assertLength("signature", signature, AUTH_PROOF_BYTES);
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs < 0) {
    throw new RangeError("deadlineMs must be a non-negative safe integer");
  }
  const out = new Uint8Array(1 + 1 + 32 + 8 + 64);
  out[0] = FRAME_AUTH_PROOF;
  out[1] = code;
  out.set(devicePeerId, 2);
  new DataView(out.buffer).setBigUint64(34, BigInt(deadlineMs), false);
  out.set(signature, 42);
  return out;
}

export function decodeAuthProof(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 1 + 1 + 32 + 8 + 64 || bytes[0] !== FRAME_AUTH_PROOF) {
    throw new RangeError("invalid AUTH_PROOF frame");
  }
  const deadlineBig = readU64BE(bytes, 34);
  if (deadlineBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("proof deadline exceeds safe integer");
  }
  return {
    role: roleName(bytes[1]),
    devicePeerId: bytes.slice(2, 34),
    deadlineMs: Number(deadlineBig),
    signature: bytes.slice(42, 106),
  };
}

/**
 * Experiment-specific cumulative delivery acknowledgement for bounded
 * receiver credit. Not part of the fixed v0.5.0 octoii-relay.v1 frame set.
 */
export function encodeDeliverAck(ackedBytes) {
  if (!Number.isSafeInteger(ackedBytes) || ackedBytes < 0) {
    throw new RangeError("ackedBytes must be a non-negative safe integer");
  }
  const out = new Uint8Array(9);
  out[0] = FRAME_DELIVER_ACK;
  new DataView(out.buffer).setBigUint64(1, BigInt(ackedBytes), false);
  return out;
}

export function decodeDeliverAck(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 9 || bytes[0] !== FRAME_DELIVER_ACK) {
    throw new RangeError("invalid DELIVER_ACK frame");
  }
  const ackedBig = readU64BE(bytes, 1);
  if (ackedBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("ackedBytes exceeds safe integer");
  }
  return { ackedBytes: Number(ackedBig) };
}

export function bytesToHex(bytes) {
  const body = asBytes(bytes);
  let out = "";
  for (let i = 0; i < body.length; i++) {
    out += body[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new RangeError("invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
