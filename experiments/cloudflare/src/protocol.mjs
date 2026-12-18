// Pure-JS protocol codec for the optional Cloudflare Workers/Durable Object
// Relay backend. Data/control wire frames match the RFC-0004 Go Relay layouts
// (`octoii-relay.v1` and `octoii-relay-control.v1`). The per-socket application
// authentication frames (`0x81`/`0x82`/`0x84`), flow-control credit receipt
// (`0x83`), and canonical transcript (`octoii-net/cloudflare/auth/v1`) are
// strictly opt-in for the Cloudflare backend and never alter standalone Go mode.

export const SUBPROTOCOL_DATA = "octoii-relay.v1";
export const SUBPROTOCOL_CONTROL = "octoii-relay-control.v1";

export const FRAME_REGISTERED = 0x01;
export const FRAME_SEND = 0x02;
export const FRAME_DELIVER = 0x03;
export const FRAME_UNAVAILABLE = 0x04;

export const FRAME_CTRL_HELLO = 0x10;
export const FRAME_CTRL_BOUND = 0x11;
export const FRAME_CTRL_SYNC_CONTACTS = 0x12;
export const FRAME_CTRL_SYNC_ACK = 0x13;
export const FRAME_CTRL_ERROR = 0x14;

export const FRAME_CTRL_OPEN_INVITE = 0x20;
export const FRAME_CTRL_INVITE_ACK = 0x21;
export const FRAME_CTRL_CLOSE_INVITE = 0x22;
export const FRAME_CTRL_INVITE_CLOSED = 0x23;
export const FRAME_CTRL_INVITE_CLAIMED = 0x24;
export const FRAME_CTRL_INVITE_CLAIM_ACK = 0x25;

export const FRAME_AUTH_CHALLENGE = 0x81;
export const FRAME_AUTH_PROOF = 0x82;
export const FRAME_DELIVER_ACK = 0x83;
export const FRAME_REGISTER_ERROR = 0x84;

export const MAX_FRAME_BYTES = 65536;
export const MAX_PAYLOAD_BYTES = 65495; // 65536 - 1 - 32 - 8
export const AUTH_CHALLENGE_BYTES = 32;
export const AUTH_PROOF_BYTES = 64;
export const MAX_WIRE_CONTACTS = 1024;
export const DEFAULT_MAX_CONTACTS = 128;
export const DEFAULT_MAX_OPEN_INVITES = 4;
export const MAX_OPEN_INVITES_CAP = 16;
export const MIN_INVITE_TTL_MS = 100;
export const MAX_INVITE_TTL_MS = 300000;

export const ROLE_MANAGED_LISTENER = 0;
export const ROLE_SCOPED_DIALER = 1;
export const ROLE_CONTROL = 2;
export const ROLE_INVITE_DIALER = 3;

export const ROUTE_ID_INVITE_FLAG = 1n << 63n;

export const CAP_CONTACTS_V1 = 1 << 0;
export const CAP_SCOPED_DIALER_V1 = 1 << 1;
export const CAP_INVITES_V1 = 1 << 2;
export const CAP_REQUIRED_F1 = CAP_CONTACTS_V1 | CAP_SCOPED_DIALER_V1;
export const CAP_REQUIRED_F2 = CAP_REQUIRED_F1 | CAP_INVITES_V1;

export const CTRL_ERR_NOT_BOUND = 0x0001;
export const CTRL_ERR_LEASE_MISMATCH = 0x0002;
export const CTRL_ERR_STALE_REVISION = 0x0003;
export const CTRL_ERR_CONFLICTING_REVISION = 0x0004;
export const CTRL_ERR_QUOTA_EXCEEDED = 0x0005;
export const CTRL_ERR_INVALID_CONTACT = 0x0006;
export const CTRL_ERR_RATE_LIMITED = 0x0007;
export const CTRL_ERR_INVITE_CONFLICT = 0x0008;
export const CTRL_ERR_INVITE_NOT_FOUND = 0x0009;
export const CTRL_ERR_INVITE_EXPIRED = 0x000a;

export const INVITE_CLOSE_HOST_CLOSED = 0x0001;
export const INVITE_CLOSE_EXPIRED = 0x0002;
export const INVITE_CLOSE_CLAIM_REJECTED = 0x0003;
export const INVITE_CLOSE_DIALER_GONE = 0x0004;

export const INVITE_FLAG_TARGETED_REPAIR = 0x01;
export const INVITE_CLAIM_ACTION_ACCEPT = 0x01;
export const INVITE_CLAIM_ACTION_REJECT = 0x02;

export const AUTH_DOMAIN = "octoii-net/cloudflare/auth/v1";
export const INVITE_CLAIM_HASH_DOMAIN = "octoii-relay-invite-claim-v1";

export const HEADER_ROLE = "X-Octoii-Relay-Role";
export const HEADER_CONTROL_BIND = "X-Octoii-Relay-Control-Bind";
export const HEADER_TARGET = "X-Octoii-Relay-Target";
export const HEADER_INVITE_CLAIM = "X-Octoii-Relay-Invite-Claim";
export const HEADER_SCOPE = "X-Octoii-Relay-Scope";
export const ROLE_VALUE_LISTENER = "listener";
export const ROLE_VALUE_DIALER = "dialer";

export const HTTP_EQUIV_FORBIDDEN = 403;
export const HTTP_EQUIV_CONFLICT = 409;
export const HTTP_EQUIV_NOT_IMPLEMENTED = 501;
export const HTTP_EQUIV_SERVICE_UNAVAILABLE = 503;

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

function assertBytes(name, bytes, length) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new RangeError(`${name} must be exactly ${length} bytes`);
  }
}

function assertU64(value, name) {
  if (typeof value !== "bigint" || value < 0n || value > 0xffffffffffffffffn) {
    throw new RangeError(`${name} out of uint64 range`);
  }
}

function assertU32(value, name) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`${name} out of uint32 range`);
  }
}

function assertNonZeroU64(value, name) {
  assertU64(value, name);
  if (value === 0n) throw new RangeError(`${name} must be non-zero`);
}

export function isAllZeroBytes(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

function assertNonZeroBytes32(name, bytes) {
  assertBytes(name, bytes, 32);
  if (isAllZeroBytes(bytes)) {
    throw new RangeError(`${name} must be non-zero`);
  }
}

function readU64BE(bytes, offset) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigUint64(0, false);
}

function readU32BE(bytes, offset) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
}

function readU16BE(bytes, offset) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 2).getUint16(0, false);
}

function writeU64BE(view, offset, value) {
  view.setBigUint64(offset, value, false);
}

function writeU32BE(view, offset, value) {
  view.setUint32(offset, value, false);
}

function writeU16BE(view, offset, value) {
  view.setUint16(offset, value, false);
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

export function parseLowerHex32(value) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function compareBytes(a, b) {
  const length = Math.min(a.length, b.length);
  for (let i = 0; i < length; i++) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

export function isInviteRouteId(routeId) {
  if (typeof routeId !== "bigint" || routeId < 0n || routeId > 0xffffffffffffffffn) return false;
  return (routeId & ROUTE_ID_INVITE_FLAG) !== 0n && (routeId & ~ROUTE_ID_INVITE_FLAG) !== 0n;
}

export function isOrdinaryRouteId(routeId) {
  if (typeof routeId !== "bigint" || routeId <= 0n || routeId > 0xffffffffffffffffn) return false;
  return (routeId & ROUTE_ID_INVITE_FLAG) === 0n;
}

export function soleSubprotocol(headerValue) {
  if (typeof headerValue !== "string") return null;
  let sole = null;
  for (const raw of headerValue.split(",")) {
    const token = raw.trim();
    if (token.length === 0) return null;
    if (sole !== null) return null;
    sole = token;
  }
  return sole;
}

export function roleName(roleCode) {
  switch (roleCode) {
    case ROLE_MANAGED_LISTENER:
      return "managed_listener";
    case ROLE_SCOPED_DIALER:
      return "scoped_dialer";
    case ROLE_CONTROL:
      return "control";
    case ROLE_INVITE_DIALER:
      return "invite_dialer";
    default:
      return "unknown";
  }
}

// ---------------------------------------------------------------------------
// octoii-relay.v1 data plane frames
// ---------------------------------------------------------------------------

export function encodeRegistered(routeId) {
  assertU64(routeId, "routeId");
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
  assertBytes("dstPeer", dstPeer, 32);
  assertU64(dstRouteId, "dstRouteId");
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
  assertBytes("srcPeer", srcPeer, 32);
  assertU64(srcRouteId, "srcRouteId");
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
  assertBytes("dstPeer", dstPeer, 32);
  assertU64(dstRouteId, "dstRouteId");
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

export function encodeDeliverAck(ackedBytes) {
  if (!Number.isSafeInteger(ackedBytes) || ackedBytes < 0) {
    throw new RangeError("ackedBytes must be a non-negative safe integer");
  }
  const out = new Uint8Array(9);
  out[0] = FRAME_DELIVER_ACK;
  writeU64BE(new DataView(out.buffer), 1, BigInt(ackedBytes));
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

export function encodeRegisterError(statusCode) {
  if (
    statusCode !== HTTP_EQUIV_FORBIDDEN &&
    statusCode !== HTTP_EQUIV_CONFLICT &&
    statusCode !== HTTP_EQUIV_NOT_IMPLEMENTED &&
    statusCode !== HTTP_EQUIV_SERVICE_UNAVAILABLE
  ) {
    throw new RangeError("unsupported register error status");
  }
  const out = new Uint8Array(3);
  out[0] = FRAME_REGISTER_ERROR;
  writeU16BE(new DataView(out.buffer), 1, statusCode);
  return out;
}

export function decodeRegisterError(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 3 || bytes[0] !== FRAME_REGISTER_ERROR) {
    throw new RangeError("invalid REGISTER_ERROR frame");
  }
  const statusCode = readU16BE(bytes, 1);
  if (
    statusCode !== HTTP_EQUIV_FORBIDDEN &&
    statusCode !== HTTP_EQUIV_CONFLICT &&
    statusCode !== HTTP_EQUIV_NOT_IMPLEMENTED &&
    statusCode !== HTTP_EQUIV_SERVICE_UNAVAILABLE
  ) {
    throw new RangeError("invalid REGISTER_ERROR status");
  }
  return { statusCode };
}

// ---------------------------------------------------------------------------
// octoii-relay-control.v1 frames (0x10..0x14 F1; 0x20..0x25 F2)
// ---------------------------------------------------------------------------

export function encodeCtrlHello(flags, maxContacts, nonce) {
  assertU32(flags, "flags");
  assertU32(maxContacts, "maxContacts");
  if (maxContacts > MAX_WIRE_CONTACTS) throw new RangeError("maxContacts > 1024");
  assertBytes("nonce", nonce, 32);
  const out = new Uint8Array(41);
  out[0] = FRAME_CTRL_HELLO;
  writeU32BE(new DataView(out.buffer), 1, flags);
  writeU32BE(new DataView(out.buffer), 5, maxContacts);
  out.set(nonce, 9);
  return out;
}

export function decodeCtrlHello(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 41 || bytes[0] !== FRAME_CTRL_HELLO) {
    throw new RangeError("invalid CTRL_HELLO frame");
  }
  const flags = readU32BE(bytes, 1);
  const maxContacts = readU32BE(bytes, 5);
  if (maxContacts > MAX_WIRE_CONTACTS) throw new RangeError("maxContacts > 1024");
  return { flags, maxContacts, nonce: bytes.slice(9, 41) };
}

export function encodeCtrlBound(listenerLeaseId) {
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  const out = new Uint8Array(9);
  out[0] = FRAME_CTRL_BOUND;
  writeU64BE(new DataView(out.buffer), 1, listenerLeaseId);
  return out;
}

export function decodeCtrlBound(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 9 || bytes[0] !== FRAME_CTRL_BOUND) {
    throw new RangeError("invalid CTRL_BOUND frame");
  }
  const listenerLeaseId = readU64BE(bytes, 1);
  if (listenerLeaseId === 0n) throw new RangeError("zero listenerLeaseId");
  return { listenerLeaseId };
}

export function encodeCtrlSyncContacts(requestId, listenerLeaseId, revision, contacts) {
  assertNonZeroU64(requestId, "requestId");
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  assertNonZeroU64(revision, "revision");
  if (!Array.isArray(contacts) || contacts.length > MAX_WIRE_CONTACTS) {
    throw new RangeError("invalid contacts array");
  }
  for (let i = 0; i < contacts.length; i++) {
    assertBytes(`contacts[${i}]`, contacts[i], 32);
    if (i > 0 && compareBytes(contacts[i - 1], contacts[i]) >= 0) {
      throw new RangeError("contacts must be strictly sorted and unique");
    }
  }
  const out = new Uint8Array(27 + contacts.length * 32);
  out[0] = FRAME_CTRL_SYNC_CONTACTS;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, requestId);
  writeU64BE(view, 9, listenerLeaseId);
  writeU64BE(view, 17, revision);
  writeU16BE(view, 25, contacts.length);
  for (let i = 0; i < contacts.length; i++) out.set(contacts[i], 27 + i * 32);
  return out;
}

export function decodeCtrlSyncContacts(frame) {
  const bytes = asBytes(frame);
  if (bytes.length < 27 || bytes.length > 27 + MAX_WIRE_CONTACTS * 32 || bytes[0] !== FRAME_CTRL_SYNC_CONTACTS) {
    throw new RangeError("invalid CTRL_SYNC_CONTACTS frame");
  }
  const requestId = readU64BE(bytes, 1);
  const listenerLeaseId = readU64BE(bytes, 9);
  const revision = readU64BE(bytes, 17);
  const count = readU16BE(bytes, 25);
  if (requestId === 0n || listenerLeaseId === 0n || count > MAX_WIRE_CONTACTS) {
    throw new RangeError("invalid CTRL_SYNC_CONTACTS fields");
  }
  if (bytes.length !== 27 + count * 32) throw new RangeError("invalid CTRL_SYNC_CONTACTS length");
  const contacts = [];
  for (let i = 0; i < count; i++) contacts.push(bytes.slice(27 + i * 32, 27 + (i + 1) * 32));
  return { requestId, listenerLeaseId, revision, contacts };
}

export function encodeCtrlSyncAck(requestId, listenerLeaseId, appliedRevision, contactCount) {
  assertNonZeroU64(requestId, "requestId");
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  assertNonZeroU64(appliedRevision, "appliedRevision");
  if (!Number.isInteger(contactCount) || contactCount < 0 || contactCount > MAX_WIRE_CONTACTS) {
    throw new RangeError("invalid contactCount");
  }
  const out = new Uint8Array(27);
  out[0] = FRAME_CTRL_SYNC_ACK;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, requestId);
  writeU64BE(view, 9, listenerLeaseId);
  writeU64BE(view, 17, appliedRevision);
  writeU16BE(view, 25, contactCount);
  return out;
}

export function decodeCtrlSyncAck(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 27 || bytes[0] !== FRAME_CTRL_SYNC_ACK) {
    throw new RangeError("invalid CTRL_SYNC_ACK frame");
  }
  const requestId = readU64BE(bytes, 1);
  const listenerLeaseId = readU64BE(bytes, 9);
  const appliedRevision = readU64BE(bytes, 17);
  const contactCount = readU16BE(bytes, 25);
  if (
    requestId === 0n ||
    listenerLeaseId === 0n ||
    appliedRevision === 0n ||
    contactCount > MAX_WIRE_CONTACTS
  ) {
    throw new RangeError("invalid CTRL_SYNC_ACK fields");
  }
  return { requestId, listenerLeaseId, appliedRevision, contactCount };
}

function assertCtrlErrorCode(code) {
  if (!Number.isInteger(code) || code < CTRL_ERR_NOT_BOUND || code > CTRL_ERR_INVITE_EXPIRED) {
    throw new RangeError("invalid CTRL_ERROR code");
  }
}

export function encodeCtrlError(requestId, listenerLeaseId, revisionOrInviteId, code) {
  assertNonZeroU64(requestId, "requestId");
  assertU64(listenerLeaseId, "listenerLeaseId");
  assertU64(revisionOrInviteId, "revisionOrInviteId");
  assertCtrlErrorCode(code);
  const out = new Uint8Array(27);
  out[0] = FRAME_CTRL_ERROR;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, requestId);
  writeU64BE(view, 9, listenerLeaseId);
  writeU64BE(view, 17, revisionOrInviteId);
  writeU16BE(view, 25, code);
  return out;
}

export function decodeCtrlError(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 27 || bytes[0] !== FRAME_CTRL_ERROR) {
    throw new RangeError("invalid CTRL_ERROR frame");
  }
  const requestId = readU64BE(bytes, 1);
  const listenerLeaseId = readU64BE(bytes, 9);
  const revisionOrInviteId = readU64BE(bytes, 17);
  const code = readU16BE(bytes, 25);
  if (requestId === 0n) throw new RangeError("zero requestId");
  assertCtrlErrorCode(code);
  return { requestId, listenerLeaseId, revisionOrInviteId, code };
}

function assertInviteTTL(ttlMs) {
  assertU32(ttlMs, "ttlMs");
  if (ttlMs < MIN_INVITE_TTL_MS || ttlMs > MAX_INVITE_TTL_MS) {
    throw new RangeError("invite ttl out of range");
  }
}

export function encodeCtrlOpenInvite(
  requestId,
  listenerLeaseId,
  inviteId,
  ttlMs,
  claimHash,
  targetPeer = null,
) {
  assertNonZeroU64(requestId, "requestId");
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  assertNonZeroU64(inviteId, "inviteId");
  assertInviteTTL(ttlMs);
  assertNonZeroBytes32("claimHash", claimHash);
  if (targetPeer !== null && targetPeer !== undefined) assertBytes("targetPeer", targetPeer, 32);
  const targeted = targetPeer !== null && targetPeer !== undefined;
  const out = new Uint8Array(targeted ? 94 : 62);
  out[0] = FRAME_CTRL_OPEN_INVITE;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, requestId);
  writeU64BE(view, 9, listenerLeaseId);
  writeU64BE(view, 17, inviteId);
  writeU32BE(view, 25, ttlMs);
  out[29] = targeted ? INVITE_FLAG_TARGETED_REPAIR : 0;
  out.set(claimHash, 30);
  if (targeted) out.set(targetPeer, 62);
  return out;
}

export function decodeCtrlOpenInvite(frame) {
  const bytes = asBytes(frame);
  if (
    (bytes.length !== 62 && bytes.length !== 94) ||
    bytes[0] !== FRAME_CTRL_OPEN_INVITE
  ) {
    throw new RangeError("invalid CTRL_OPEN_INVITE frame");
  }
  const requestId = readU64BE(bytes, 1);
  const listenerLeaseId = readU64BE(bytes, 9);
  const inviteId = readU64BE(bytes, 17);
  const ttlMs = readU32BE(bytes, 25);
  const flags = bytes[29];
  if (requestId === 0n || listenerLeaseId === 0n || inviteId === 0n) {
    throw new RangeError("invalid CTRL_OPEN_INVITE ids");
  }
  if (ttlMs < MIN_INVITE_TTL_MS || ttlMs > MAX_INVITE_TTL_MS) {
    throw new RangeError("invalid CTRL_OPEN_INVITE ttl");
  }
  if ((flags & ~INVITE_FLAG_TARGETED_REPAIR) !== 0) throw new RangeError("invalid invite flags");
  const targeted = (flags & INVITE_FLAG_TARGETED_REPAIR) !== 0;
  if (targeted !== (bytes.length === 94)) throw new RangeError("invalid invite flag/length");
  const claimHash = bytes.slice(30, 62);
  assertNonZeroBytes32("claimHash", claimHash);
  return {
    requestId,
    listenerLeaseId,
    inviteId,
    ttlMs,
    claimHash,
    targetPeer: targeted ? bytes.slice(62, 94) : null,
  };
}

export function encodeCtrlInviteAck(requestId, listenerLeaseId, inviteId, effectiveTtlMs) {
  assertNonZeroU64(requestId, "requestId");
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  assertNonZeroU64(inviteId, "inviteId");
  assertInviteTTL(effectiveTtlMs);
  const out = new Uint8Array(29);
  out[0] = FRAME_CTRL_INVITE_ACK;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, requestId);
  writeU64BE(view, 9, listenerLeaseId);
  writeU64BE(view, 17, inviteId);
  writeU32BE(view, 25, effectiveTtlMs);
  return out;
}

export function decodeCtrlInviteAck(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 29 || bytes[0] !== FRAME_CTRL_INVITE_ACK) {
    throw new RangeError("invalid CTRL_INVITE_ACK frame");
  }
  const requestId = readU64BE(bytes, 1);
  const listenerLeaseId = readU64BE(bytes, 9);
  const inviteId = readU64BE(bytes, 17);
  const effectiveTtlMs = readU32BE(bytes, 25);
  if (requestId === 0n || listenerLeaseId === 0n || inviteId === 0n) {
    throw new RangeError("invalid CTRL_INVITE_ACK ids");
  }
  assertInviteTTL(effectiveTtlMs);
  return { requestId, listenerLeaseId, inviteId, effectiveTtlMs };
}

export function encodeCtrlCloseInvite(requestId, listenerLeaseId, inviteId) {
  assertNonZeroU64(requestId, "requestId");
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  assertNonZeroU64(inviteId, "inviteId");
  const out = new Uint8Array(25);
  out[0] = FRAME_CTRL_CLOSE_INVITE;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, requestId);
  writeU64BE(view, 9, listenerLeaseId);
  writeU64BE(view, 17, inviteId);
  return out;
}

export function decodeCtrlCloseInvite(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 25 || bytes[0] !== FRAME_CTRL_CLOSE_INVITE) {
    throw new RangeError("invalid CTRL_CLOSE_INVITE frame");
  }
  const requestId = readU64BE(bytes, 1);
  const listenerLeaseId = readU64BE(bytes, 9);
  const inviteId = readU64BE(bytes, 17);
  if (requestId === 0n || listenerLeaseId === 0n || inviteId === 0n) {
    throw new RangeError("invalid CTRL_CLOSE_INVITE ids");
  }
  return { requestId, listenerLeaseId, inviteId };
}

function assertInviteCloseReason(reason) {
  if (
    !Number.isInteger(reason) ||
    reason < INVITE_CLOSE_HOST_CLOSED ||
    reason > INVITE_CLOSE_DIALER_GONE
  ) {
    throw new RangeError("invalid invite close reason");
  }
}

export function encodeCtrlInviteClosed(requestId, listenerLeaseId, inviteId, reason) {
  assertU64(requestId, "requestId");
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  assertNonZeroU64(inviteId, "inviteId");
  assertInviteCloseReason(reason);
  const out = new Uint8Array(27);
  out[0] = FRAME_CTRL_INVITE_CLOSED;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, requestId);
  writeU64BE(view, 9, listenerLeaseId);
  writeU64BE(view, 17, inviteId);
  writeU16BE(view, 25, reason);
  return out;
}

export function decodeCtrlInviteClosed(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 27 || bytes[0] !== FRAME_CTRL_INVITE_CLOSED) {
    throw new RangeError("invalid CTRL_INVITE_CLOSED frame");
  }
  const requestId = readU64BE(bytes, 1);
  const listenerLeaseId = readU64BE(bytes, 9);
  const inviteId = readU64BE(bytes, 17);
  const reason = readU16BE(bytes, 25);
  if (listenerLeaseId === 0n || inviteId === 0n) {
    throw new RangeError("invalid CTRL_INVITE_CLOSED ids");
  }
  assertInviteCloseReason(reason);
  return { requestId, listenerLeaseId, inviteId, reason };
}

export function encodeCtrlInviteClaimed(listenerLeaseId, inviteId, dialerRouteId, dialerPeer) {
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  assertNonZeroU64(inviteId, "inviteId");
  if (!isInviteRouteId(dialerRouteId)) throw new RangeError("dialerRouteId must be invite-flagged");
  assertBytes("dialerPeer", dialerPeer, 32);
  const out = new Uint8Array(57);
  out[0] = FRAME_CTRL_INVITE_CLAIMED;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, listenerLeaseId);
  writeU64BE(view, 9, inviteId);
  writeU64BE(view, 17, dialerRouteId);
  out.set(dialerPeer, 25);
  return out;
}

export function decodeCtrlInviteClaimed(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 57 || bytes[0] !== FRAME_CTRL_INVITE_CLAIMED) {
    throw new RangeError("invalid CTRL_INVITE_CLAIMED frame");
  }
  const listenerLeaseId = readU64BE(bytes, 1);
  const inviteId = readU64BE(bytes, 9);
  const dialerRouteId = readU64BE(bytes, 17);
  if (listenerLeaseId === 0n || inviteId === 0n || !isInviteRouteId(dialerRouteId)) {
    throw new RangeError("invalid CTRL_INVITE_CLAIMED fields");
  }
  return {
    listenerLeaseId,
    inviteId,
    dialerRouteId,
    dialerPeer: bytes.slice(25, 57),
  };
}

export function encodeCtrlInviteClaimAck(
  requestId,
  listenerLeaseId,
  inviteId,
  dialerRouteId,
  action,
) {
  assertNonZeroU64(requestId, "requestId");
  assertNonZeroU64(listenerLeaseId, "listenerLeaseId");
  assertNonZeroU64(inviteId, "inviteId");
  if (!isInviteRouteId(dialerRouteId)) throw new RangeError("dialerRouteId must be invite-flagged");
  if (action !== INVITE_CLAIM_ACTION_ACCEPT && action !== INVITE_CLAIM_ACTION_REJECT) {
    throw new RangeError("invalid invite claim action");
  }
  const out = new Uint8Array(34);
  out[0] = FRAME_CTRL_INVITE_CLAIM_ACK;
  const view = new DataView(out.buffer);
  writeU64BE(view, 1, requestId);
  writeU64BE(view, 9, listenerLeaseId);
  writeU64BE(view, 17, inviteId);
  writeU64BE(view, 25, dialerRouteId);
  out[33] = action;
  return out;
}

export function decodeCtrlInviteClaimAck(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 34 || bytes[0] !== FRAME_CTRL_INVITE_CLAIM_ACK) {
    throw new RangeError("invalid CTRL_INVITE_CLAIM_ACK frame");
  }
  const requestId = readU64BE(bytes, 1);
  const listenerLeaseId = readU64BE(bytes, 9);
  const inviteId = readU64BE(bytes, 17);
  const dialerRouteId = readU64BE(bytes, 25);
  const action = bytes[33];
  if (
    requestId === 0n ||
    listenerLeaseId === 0n ||
    inviteId === 0n ||
    !isInviteRouteId(dialerRouteId) ||
    (action !== INVITE_CLAIM_ACTION_ACCEPT && action !== INVITE_CLAIM_ACTION_REJECT)
  ) {
    throw new RangeError("invalid CTRL_INVITE_CLAIM_ACK fields");
  }
  return { requestId, listenerLeaseId, inviteId, dialerRouteId, action };
}

// ---------------------------------------------------------------------------
// Cloudflare per-socket application authentication
// ---------------------------------------------------------------------------

function pushLengthPrefixedString(parts, value, label) {
  if (typeof value !== "string" || value.length === 0) {
    throw new RangeError(`${label} must be a non-empty string`);
  }
  const bytes = new TextEncoder().encode(value);
  if (bytes.length === 0 || bytes.length > 65535) {
    throw new RangeError(`${label} UTF-8 length out of range`);
  }
  const length = new Uint8Array(2);
  length[0] = bytes.length >>> 8;
  length[1] = bytes.length & 0xff;
  parts.push(length, bytes);
}

/**
 * Canonical Cloudflare auth transcript:
 *   4 x u16BE-length-prefixed UTF8 strings [domain, path, authority, subprotocol]
 *   || u8 roleCode (0 managed listener, 1 scoped dialer, 2 control, 3 invite dialer)
 *   || targetHost(32) || challenge(32) || devicePeerId(32)
 *   || deadlineMs(u64BE) || context(32)
 */
export function canonicalAuthTranscript({
  path,
  authority,
  subprotocol,
  roleCode,
  targetHost,
  challenge,
  devicePeerId,
  deadlineMs,
  context,
  domain = AUTH_DOMAIN,
}) {
  if (!Number.isInteger(roleCode) || roleCode < 0 || roleCode > 3) {
    throw new RangeError("invalid auth role code");
  }
  assertBytes("targetHost", targetHost, 32);
  assertBytes("challenge", challenge, 32);
  assertBytes("devicePeerId", devicePeerId, 32);
  assertBytes("context", context, 32);
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs < 0) {
    throw new RangeError("deadlineMs must be a non-negative safe integer");
  }
  const parts = [];
  pushLengthPrefixedString(parts, domain, "domain");
  pushLengthPrefixedString(parts, path, "path");
  pushLengthPrefixedString(parts, authority, "authority");
  pushLengthPrefixedString(parts, subprotocol, "subprotocol");
  parts.push(Uint8Array.of(roleCode));
  parts.push(targetHost, challenge, devicePeerId);
  const deadline = new Uint8Array(8);
  writeU64BE(new DataView(deadline.buffer), 0, BigInt(deadlineMs));
  parts.push(deadline, context);
  return concat(parts);
}

export function encodeAuthChallenge(challenge, deadlineMs) {
  assertNonZeroBytes32("challenge", challenge);
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs <= 0) {
    throw new RangeError("deadlineMs must be a positive safe integer");
  }
  const out = new Uint8Array(41);
  out[0] = FRAME_AUTH_CHALLENGE;
  out.set(challenge, 1);
  writeU64BE(new DataView(out.buffer), 33, BigInt(deadlineMs));
  return out;
}

export function decodeAuthChallenge(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 41 || bytes[0] !== FRAME_AUTH_CHALLENGE) {
    throw new RangeError("invalid AUTH_CHALLENGE frame");
  }
  const challenge = bytes.slice(1, 33);
  if (isAllZeroBytes(challenge)) throw new RangeError("zero challenge");
  const deadlineBig = readU64BE(bytes, 33);
  if (deadlineBig === 0n || deadlineBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("challenge deadline out of range");
  }
  return {
    challenge,
    deadlineMs: Number(deadlineBig),
  };
}

export function encodeAuthProof({ roleCode, devicePeerId, deadlineMs, signature }) {
  if (!Number.isInteger(roleCode) || roleCode < 0 || roleCode > 3) {
    throw new RangeError("invalid auth role code");
  }
  assertBytes("devicePeerId", devicePeerId, 32);
  assertBytes("signature", signature, AUTH_PROOF_BYTES);
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs <= 0) {
    throw new RangeError("deadlineMs must be a positive safe integer");
  }
  const out = new Uint8Array(106);
  out[0] = FRAME_AUTH_PROOF;
  out[1] = roleCode;
  out.set(devicePeerId, 2);
  writeU64BE(new DataView(out.buffer), 34, BigInt(deadlineMs));
  out.set(signature, 42);
  return out;
}

export function decodeAuthProof(frame) {
  const bytes = asBytes(frame);
  if (bytes.length !== 106 || bytes[0] !== FRAME_AUTH_PROOF) {
    throw new RangeError("invalid AUTH_PROOF frame");
  }
  const roleCode = bytes[1];
  if (roleCode < 0 || roleCode > 3) throw new RangeError("unknown auth role code");
  const deadlineBig = readU64BE(bytes, 34);
  if (deadlineBig === 0n || deadlineBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("proof deadline out of range");
  }
  return {
    roleCode,
    devicePeerId: bytes.slice(2, 34),
    deadlineMs: Number(deadlineBig),
    signature: bytes.slice(42, 106),
  };
}

/** SHA-256("octoii-relay-invite-claim-v1" || 0x00 || secret[32]). */
export function inviteClaimDigestInput(secretBytes) {
  assertBytes("secretBytes", secretBytes, 32);
  const prefix = new TextEncoder().encode(INVITE_CLAIM_HASH_DOMAIN);
  return concat([prefix, Uint8Array.of(0), secretBytes]);
}

export async function hashInviteClaimSecret(secretBytes) {
  const input = inviteClaimDigestInput(secretBytes);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input));
}

/** SHA-256(u32BE(count) || contact[0] || ... || contact[n-1]) for idempotent vs conflicting sync checks. */
export async function hashCanonicalContacts(contacts) {
  const lenBuf = new Uint8Array(4);
  writeU32BE(new DataView(lenBuf.buffer), 0, contacts.length);
  const parts = [lenBuf, ...contacts];
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", concat(parts))));
}
