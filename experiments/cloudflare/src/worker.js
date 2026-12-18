// Optional experimental Cloudflare Workers + SQLite Durable Objects Relay backend
// for Octoii Net 0.6.1 (`RelayConfig.backend = .cloudflare`).
//
// Strictly managed F1/F2 only (`octoii-relay-control.v1` + bound `octoii-relay.v1`
// listener, scoped dialer, and single-use invite dialer). Static Relay mode is
// rejected explicitly with HTTP 501 / `0x84(501)`. One SQLite Durable Object
// (`HostRelay`) per provisioned Host public key; zero private keys stored on Worker.

import { DurableObject } from "cloudflare:workers";

import {
  AUTH_CHALLENGE_BYTES,
  AUTH_DOMAIN,
  CAP_REQUIRED_F2,
  CTRL_ERR_CONFLICTING_REVISION,
  CTRL_ERR_INVALID_CONTACT,
  CTRL_ERR_INVITE_CONFLICT,
  CTRL_ERR_INVITE_EXPIRED,
  CTRL_ERR_INVITE_NOT_FOUND,
  CTRL_ERR_LEASE_MISMATCH,
  CTRL_ERR_NOT_BOUND,
  CTRL_ERR_QUOTA_EXCEEDED,
  CTRL_ERR_STALE_REVISION,
  DEFAULT_MAX_CONTACTS,
  DEFAULT_MAX_OPEN_INVITES,
  ERROR_REASONS,
  FRAME_AUTH_PROOF,
  FRAME_CTRL_CLOSE_INVITE,
  FRAME_CTRL_INVITE_CLAIM_ACK,
  FRAME_CTRL_OPEN_INVITE,
  FRAME_CTRL_SYNC_CONTACTS,
  FRAME_DELIVER_ACK,
  FRAME_SEND,
  HEADER_CONTROL_BIND,
  HEADER_INVITE_CLAIM,
  HEADER_ROLE,
  HEADER_SCOPE,
  HEADER_TARGET,
  HTTP_EQUIV_CONFLICT,
  HTTP_EQUIV_FORBIDDEN,
  HTTP_EQUIV_NOT_IMPLEMENTED,
  HTTP_EQUIV_SERVICE_UNAVAILABLE,
  INVITE_CLAIM_ACTION_ACCEPT,
  INVITE_CLOSE_CLAIM_REJECTED,
  INVITE_CLOSE_DIALER_GONE,
  INVITE_CLOSE_EXPIRED,
  INVITE_CLOSE_HOST_CLOSED,
  MAX_FRAME_BYTES,
  MAX_INVITE_TTL_MS,
  MAX_OPEN_INVITES_CAP,
  MAX_PAYLOAD_BYTES,
  MAX_WIRE_CONTACTS,
  MIN_INVITE_TTL_MS,
  ROLE_CONTROL,
  ROLE_INVITE_DIALER,
  ROLE_MANAGED_LISTENER,
  ROLE_SCOPED_DIALER,
  ROLE_VALUE_DIALER,
  ROLE_VALUE_LISTENER,
  ROUTE_ID_INVITE_FLAG,
  SUBPROTOCOL_CONTROL,
  SUBPROTOCOL_DATA,
  asBytes,
  bytesEqual,
  bytesToHex,
  canonicalAuthTranscript,
  closeCodeFor,
  compareBytes,
  decodeAuthProof,
  decodeCtrlCloseInvite,
  decodeCtrlInviteClaimAck,
  decodeCtrlOpenInvite,
  decodeCtrlSyncContacts,
  decodeDeliverAck,
  decodeSend,
  encodeAuthChallenge,
  encodeCtrlBound,
  encodeCtrlError,
  encodeCtrlHello,
  encodeCtrlInviteAck,
  encodeCtrlInviteClaimed,
  encodeCtrlInviteClosed,
  encodeCtrlSyncAck,
  encodeDeliver,
  encodeRegisterError,
  encodeRegistered,
  encodeUnavailable,
  hashCanonicalContacts,
  hashInviteClaimSecret,
  hexToBytes,
  isAllZeroBytes,
  isInviteRouteId,
  parseLowerHex32,
  roleName,
  soleSubprotocol,
} from "./protocol.mjs";

const HOST_PATH_RE = /^\/v1\/hosts\/([0-9a-f]{64})\/relay$/;
const ZERO_HEX_32 = "00".repeat(32);

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function isLocalTestOnly(env) {
  return String(env?.LOCAL_TEST_ONLY ?? "") === "1";
}

function parseHostPublicKeys(raw) {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new Error("HOST_PUBLIC_KEY is required");
  }
  const parts = raw.split(",").map((part) => part.trim()).filter(Boolean);
  if (parts.length === 0) throw new Error("HOST_PUBLIC_KEY is empty");
  const list = [];
  const set = new Set();
  for (const part of parts) {
    if (part === "REPLACE_WITH_HOST_PEER_ID" || !/^[0-9a-f]{64}$/i.test(part)) {
      throw new Error("HOST_PUBLIC_KEY must contain 64-hex Ed25519 keys");
    }
    const lower = part.toLowerCase();
    if (!set.has(lower)) {
      set.add(lower);
      list.push(lower);
    }
  }
  return { list, set };
}

function parseAuthority(raw) {
  if (typeof raw !== "string") throw new Error("AUTHORITY is required");
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed === "REPLACE_WITH_PUBLIC_DNS_NAME:443" ||
    /[\s\x00-\x1f\x7f]/.test(trimmed)
  ) {
    throw new Error("AUTHORITY must be configured as host:port");
  }
  const lower = trimmed.toLowerCase();
  const lastColon = lower.lastIndexOf(":");
  if (lastColon <= 0 || lastColon === lower.length - 1) {
    throw new Error("AUTHORITY must include explicit :port");
  }
  const hostPart = lower.slice(0, lastColon);
  const portPart = lower.slice(lastColon + 1);
  if (!/^[0-9]{1,5}$/.test(portPart)) {
    throw new Error("AUTHORITY port must be decimal 1..65535");
  }
  const port = Number.parseInt(portPart, 10);
  if (port < 1 || port > 65535) {
    throw new Error("AUTHORITY port out of range");
  }
  if (hostPart.includes(":") && (!hostPart.startsWith("[") || !hostPart.endsWith("]"))) {
    throw new Error("AUTHORITY IPv6 literal must be bracketed");
  }
  return `${hostPart}:${port}`;
}

function parseIntSetting(raw, fallback, min, max) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const parsed = Number.parseInt(String(raw), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

function randomBytes(length) {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

function randomIdHex(length = 16) {
  return bytesToHex(randomBytes(length));
}

async function verifyEd25519(publicKeyBytes, signatureBytes, messageBytes) {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      publicKeyBytes,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signatureBytes, messageBytes);
  } catch {
    return false;
  }
}

/**
 * Validate WebSocket upgrade headers strictly against RFC-0004 F1/F2 + Cloudflare
 * contract. Returns either `{ ok: true, roleCode, subprotocol, bindNonceHex, claimSecretBytes }`
 * or `{ ok: false, status, error }`.
 */
function classifyUpgradeRequest(request, requestedHostHex) {
  const upgrade = (request.headers.get("Upgrade") || "").toLowerCase();
  if (upgrade !== "websocket") {
    return { ok: false, status: 426, error: "websocket_upgrade_required" };
  }

  const subprotocol = soleSubprotocol(request.headers.get("Sec-WebSocket-Protocol"));
  if (subprotocol !== SUBPROTOCOL_DATA && subprotocol !== SUBPROTOCOL_CONTROL) {
    return { ok: false, status: 400, error: "unsupported_subprotocol" };
  }

  const roleHeader = request.headers.get(HEADER_ROLE);
  const bindHeader = request.headers.get(HEADER_CONTROL_BIND);
  const targetHeader = request.headers.get(HEADER_TARGET);
  const inviteClaimHeader = request.headers.get(HEADER_INVITE_CLAIM);

  if (subprotocol === SUBPROTOCOL_CONTROL) {
    if (
      roleHeader !== null ||
      bindHeader !== null ||
      targetHeader !== null ||
      inviteClaimHeader !== null
    ) {
      return { ok: false, status: 400, error: "unexpected_control_headers" };
    }
    return {
      ok: true,
      roleCode: ROLE_CONTROL,
      subprotocol: SUBPROTOCOL_CONTROL,
      bindNonceHex: null,
      claimSecretBytes: null,
    };
  }

  if (roleHeader === ROLE_VALUE_LISTENER) {
    if (targetHeader !== null || inviteClaimHeader !== null) {
      return { ok: false, status: 400, error: "unexpected_listener_headers" };
    }
    if (bindHeader === null) {
      return { ok: false, status: HTTP_EQUIV_NOT_IMPLEMENTED, error: "static_relay_unsupported" };
    }
    const nonceBytes = parseLowerHex32(bindHeader);
    if (!nonceBytes || isAllZeroBytes(nonceBytes)) {
      return { ok: false, status: 400, error: "invalid_control_bind_header" };
    }
    return {
      ok: true,
      roleCode: ROLE_MANAGED_LISTENER,
      subprotocol: SUBPROTOCOL_DATA,
      bindNonceHex: bindHeader,
      claimSecretBytes: null,
    };
  }

  if (roleHeader === ROLE_VALUE_DIALER) {
    if (bindHeader !== null) {
      return { ok: false, status: 400, error: "unexpected_dialer_headers" };
    }
    if (targetHeader === null) {
      return { ok: false, status: HTTP_EQUIV_NOT_IMPLEMENTED, error: "static_relay_unsupported" };
    }
    const targetBytes = parseLowerHex32(targetHeader);
    if (!targetBytes) {
      return { ok: false, status: 400, error: "invalid_target_header" };
    }
    if (targetHeader !== requestedHostHex) {
      return { ok: false, status: HTTP_EQUIV_FORBIDDEN, error: "target_path_mismatch" };
    }
    if (inviteClaimHeader !== null) {
      const claimBytes = parseLowerHex32(inviteClaimHeader);
      if (!claimBytes || isAllZeroBytes(claimBytes)) {
        return { ok: false, status: 400, error: "invalid_invite_claim_header" };
      }
      return {
        ok: true,
        roleCode: ROLE_INVITE_DIALER,
        subprotocol: SUBPROTOCOL_DATA,
        bindNonceHex: null,
        claimSecretBytes: claimBytes,
      };
    }
    return {
      ok: true,
      roleCode: ROLE_SCOPED_DIALER,
      subprotocol: SUBPROTOCOL_DATA,
      bindNonceHex: null,
      claimSecretBytes: null,
    };
  }

  return { ok: false, status: 400, error: "invalid_role_header" };
}

function trySend(ws, bytes) {
  try {
    ws.send(bytes);
    return true;
  } catch {
    return false;
  }
}

function safeClose(ws, code, reason = "") {
  try {
    ws.close(code, String(reason).slice(0, 120));
  } catch {
    // Socket may already be closed.
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const localTestOnly = isLocalTestOnly(env);

    if (!localTestOnly && url.protocol !== "https:") {
      return jsonResponse({ error: "https_required" }, 400);
    }

    if (url.pathname === "/healthz") {
      return jsonResponse({
        ok: true,
        backend: "cloudflare-do",
        subprotocols: [SUBPROTOCOL_DATA, SUBPROTOCOL_CONTROL],
        authProtocol: AUTH_DOMAIN,
      });
    }

    let provisioned;
    try {
      provisioned = parseHostPublicKeys(env.HOST_PUBLIC_KEY);
    } catch {
      return jsonResponse({ error: "host_key_not_configured" }, 503);
    }

    try {
      parseAuthority(env.AUTHORITY);
    } catch {
      return jsonResponse({ error: "authority_not_configured" }, 503);
    }

    if (url.pathname === "/__debug/stats") {
      if (String(env.ENABLE_DEBUG_STATS ?? "") !== "1") {
        return jsonResponse({ error: "not_found" }, 404);
      }
      const queryHost = (url.searchParams.get("host") || provisioned.list[0]).toLowerCase();
      if (!provisioned.set.has(queryHost)) {
        return jsonResponse({ error: "unknown_target_host" }, 404);
      }
      const id = env.RELAY.idFromName(queryHost);
      return env.RELAY.get(id).fetch(
        new Request(`https://relay.internal/__debug/stats?host=${queryHost}`),
      );
    }

    const match = HOST_PATH_RE.exec(url.pathname);
    if (!match) {
      return jsonResponse({ error: "wrong_target_path" }, 404);
    }
    const requestedHostHex = match[1];
    if (!provisioned.set.has(requestedHostHex)) {
      return jsonResponse({ error: "unknown_target_host" }, 404);
    }

    const classified = classifyUpgradeRequest(request, requestedHostHex);
    if (!classified.ok) {
      return jsonResponse({ error: classified.error }, classified.status);
    }

    const id = env.RELAY.idFromName(requestedHostHex);
    return env.RELAY.get(id).fetch(request);
  },
};

export class HostRelay extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
    this.authority = parseAuthority(env.AUTHORITY);
    this.maxContacts = parseIntSetting(env.MAX_CONTACTS, DEFAULT_MAX_CONTACTS, 1, MAX_WIRE_CONTACTS);
    this.maxOpenInvites = parseIntSetting(
      env.MAX_OPEN_INVITES,
      DEFAULT_MAX_OPEN_INVITES,
      1,
      MAX_OPEN_INVITES_CAP,
    );
    this.maxInviteTtlMs = parseIntSetting(
      env.MAX_INVITE_TTL_MS,
      MAX_INVITE_TTL_MS,
      MIN_INVITE_TTL_MS,
      MAX_INVITE_TTL_MS,
    );
    this.authTtlMs = parseIntSetting(env.AUTH_TTL_MS, 5000, 10, 60000);
    this.bindTimeoutMs = parseIntSetting(env.BIND_TIMEOUT_MS, 10000, 100, 60000);
    this.inviteConfirmTimeoutMs = parseIntSetting(env.INVITE_CONFIRM_TIMEOUT_MS, 5000, 100, 30000);
    this.bufferLimit = parseIntSetting(
      env.RECEIVER_BUFFER_LIMIT_BYTES,
      262144,
      MAX_FRAME_BYTES,
      16 * 1024 * 1024,
    );
    this.maxLiveSessions = parseIntSetting(env.MAX_LIVE_SESSIONS, 256, 4, 4096);
    this.maxSessionsPerPeer = parseIntSetting(env.MAX_SESSIONS_PER_PEER, 16, 1, 256);
    this.debugStatsEnabled = String(env.ENABLE_DEBUG_STATS ?? "") === "1";

    this.ready = false;
    this.epoch = 0;
    this.hostHex = null;
    this.hostBytes = null;
    this.initSchema();
  }

  initSchema() {
    const sql = this.ctx.storage.sql;
    sql.exec(`CREATE TABLE IF NOT EXISTS meta (
      k TEXT PRIMARY KEY,
      v TEXT NOT NULL
    )`);
    sql.exec(`CREATE TABLE IF NOT EXISTS control_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      ctrl_conn_id TEXT,
      bind_nonce_hex TEXT NOT NULL DEFAULT '',
      bind_nonce_consumed INTEGER NOT NULL DEFAULT 0,
      bind_nonce_expires_ms INTEGER NOT NULL DEFAULT 0,
      listener_conn_id TEXT,
      listener_lease_id TEXT NOT NULL DEFAULT '0',
      applied_revision TEXT NOT NULL DEFAULT '0',
      applied_hash_hex TEXT NOT NULL DEFAULT ''
    )`);
    sql.exec(`INSERT OR IGNORE INTO control_state (id) VALUES (1)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS contacts (
      peer_hex TEXT PRIMARY KEY
    )`);
    sql.exec(`CREATE TABLE IF NOT EXISTS invites (
      invite_id TEXT PRIMARY KEY,
      lease_id TEXT NOT NULL,
      claim_hash_hex TEXT NOT NULL UNIQUE,
      target_peer_hex TEXT,
      expires_ms INTEGER NOT NULL,
      state TEXT NOT NULL,
      claimed_conn_id TEXT,
      claimed_route_id TEXT,
      claimed_peer_hex TEXT,
      confirm_deadline_ms INTEGER NOT NULL DEFAULT 0
    )`);
    sql.exec(`CREATE TABLE IF NOT EXISTS connections (
      conn_id TEXT PRIMARY KEY,
      epoch INTEGER NOT NULL,
      state TEXT NOT NULL,
      role_code INTEGER NOT NULL,
      subprotocol TEXT NOT NULL,
      path TEXT NOT NULL,
      peer_hex TEXT NOT NULL DEFAULT '',
      route_id TEXT NOT NULL DEFAULT '0',
      lease_id TEXT NOT NULL DEFAULT '0',
      invite_id TEXT NOT NULL DEFAULT '0',
      context_hex TEXT NOT NULL,
      challenge_hex TEXT NOT NULL,
      challenge_deadline_ms INTEGER NOT NULL,
      return_auth_lease_id TEXT NOT NULL DEFAULT '0',
      delivered_bytes INTEGER NOT NULL DEFAULT 0,
      acked_bytes INTEGER NOT NULL DEFAULT 0,
      created_ms INTEGER NOT NULL
    )`);
    sql.exec(`CREATE TABLE IF NOT EXISTS used_challenges (
      challenge_hex TEXT PRIMARY KEY,
      conn_id TEXT NOT NULL,
      expires_ms INTEGER NOT NULL,
      state TEXT NOT NULL
    )`);
  }

  getMeta(key) {
    const rows = this.ctx.storage.sql.exec("SELECT v FROM meta WHERE k = ?", key).toArray();
    return rows.length > 0 ? rows[0].v : null;
  }

  getMetaInt(key, fallback = 0) {
    const raw = this.getMeta(key);
    if (raw === null) return fallback;
    const parsed = Number.parseInt(raw, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  getMetaBigInt(key, fallback = 0n) {
    const raw = this.getMeta(key);
    if (raw === null) return fallback;
    try {
      return BigInt(raw);
    } catch {
      return fallback;
    }
  }

  setMeta(key, value) {
    this.ctx.storage.sql.exec(
      "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      key,
      String(value),
    );
  }

  incDebugStat(key, delta = 1) {
    if (!this.debugStatsEnabled) return 0;
    const next = this.getMetaInt(key, 0) + delta;
    this.setMeta(key, next);
    return next;
  }

  maxDebugStat(key, candidate) {
    if (!this.debugStatsEnabled) return 0;
    const cur = this.getMetaInt(key, 0);
    if (candidate > cur) {
      this.setMeta(key, candidate);
      return candidate;
    }
    return cur;
  }

  nextLeaseId() {
    const next = this.getMetaBigInt("next_lease_id", 0n) + 1n;
    this.setMeta("next_lease_id", next.toString());
    return next;
  }

  nextRouteSeq() {
    const next = this.getMetaBigInt("next_route_seq", 0n) + 1n;
    if ((next & ROUTE_ID_INVITE_FLAG) !== 0n) {
      throw new Error("route sequence exhausted");
    }
    this.setMeta("next_route_seq", next.toString());
    return next;
  }

  countRows(table) {
    const rows = this.ctx.storage.sql.exec(`SELECT COUNT(*) AS n FROM ${table}`).toArray();
    return Number(rows[0]?.n ?? 0);
  }

  ensureHostBound(candidateHostHex = null) {
    const allowed = parseHostPublicKeys(this.env.HOST_PUBLIC_KEY);
    let stored = this.hostHex || this.getMeta("host_hex");
    if (candidateHostHex) {
      if (!allowed.set.has(candidateHostHex)) {
        return false;
      }
      if (stored && stored !== candidateHostHex) {
        return false;
      }
      if (!stored) {
        stored = candidateHostHex;
        this.setMeta("host_hex", stored);
      }
    }
    if (!stored || !allowed.set.has(stored)) {
      return false;
    }
    this.hostHex = stored;
    this.hostBytes = hexToBytes(stored);
    return true;
  }

  getSocketByConnId(connId) {
    if (!connId) return null;
    const sockets = this.ctx.getWebSockets(connId);
    return sockets.length > 0 ? sockets[0] : null;
  }

  getControlState() {
    return this.ctx.storage.sql.exec("SELECT * FROM control_state WHERE id = 1").toArray()[0];
  }

  resetControlState() {
    const sql = this.ctx.storage.sql;
    sql.exec(`UPDATE control_state SET
      ctrl_conn_id = NULL,
      bind_nonce_hex = '',
      bind_nonce_consumed = 0,
      bind_nonce_expires_ms = 0,
      listener_conn_id = NULL,
      listener_lease_id = '0',
      applied_revision = '0',
      applied_hash_hex = ''
      WHERE id = 1`);
    sql.exec("DELETE FROM contacts");
    sql.exec("DELETE FROM invites");
  }

  getConnection(connId) {
    const rows = this.ctx.storage.sql
      .exec("SELECT * FROM connections WHERE conn_id = ?", connId)
      .toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  hasContact(peerHex) {
    const rows = this.ctx.storage.sql
      .exec("SELECT 1 FROM contacts WHERE peer_hex = ?", peerHex)
      .toArray();
    return rows.length > 0;
  }

  ensureInitialized() {
    if (this.ready) return;
    this.ready = true;
    this.incDebugStat("do_instances", 1);

    const liveSockets = this.ctx.getWebSockets();
    const prevEpoch = this.getMetaInt("epoch", 0);
    const staleConns = this.countRows("connections");
    const staleChallenges = this.countRows("used_challenges");
    const staleInvites = this.countRows("invites");
    const staleContacts = this.countRows("contacts");

    if (liveSockets.length === 0) {
      this.epoch = prevEpoch + 1;
      this.setMeta("epoch", this.epoch);
      if (prevEpoch > 0 || staleConns > 0 || staleChallenges > 0 || staleInvites > 0 || staleContacts > 0) {
        this.incDebugStat("restart_invalidations", Math.max(1, staleConns + staleChallenges + staleInvites));
      }
      this.ctx.storage.sql.exec("DELETE FROM connections");
      this.ctx.storage.sql.exec("DELETE FROM used_challenges");
      this.resetControlState();
      return;
    }

    // Hibernation wakeup: keep epoch, verify all SQLite connections still have live WebSockets.
    this.epoch = prevEpoch > 0 ? prevEpoch : 1;
    this.setMeta("epoch", this.epoch);
    this.incDebugStat("hibernation_recoveries", 1);
    this.ensureHostBound();

    const liveIds = new Set();
    for (const ws of liveSockets) {
      const att = ws.deserializeAttachment();
      if (att && typeof att.connId === "string" && att.epoch === this.epoch) {
        liveIds.add(att.connId);
      } else {
        safeClose(ws, closeCodeFor(ERROR_REASONS.restartFenced), ERROR_REASONS.restartFenced);
      }
    }

    const dbConns = this.ctx.storage.sql.exec("SELECT conn_id FROM connections").toArray();
    for (const row of dbConns) {
      if (!liveIds.has(row.conn_id)) {
        this.teardownConnection(row.conn_id, "hibernation_missing_socket");
      }
    }

    this.pruneExpired(Date.now());
  }

  async scheduleNextAlarm() {
    const sql = this.ctx.storage.sql;
    let nextMs = null;
    const consider = (ts) => {
      if (typeof ts === "number" && ts > 0 && (nextMs === null || ts < nextMs)) {
        nextMs = ts;
      }
    };

    const authRow = sql
      .exec("SELECT MIN(challenge_deadline_ms) AS m FROM connections WHERE state = 'pending_auth'")
      .toArray()[0];
    if (authRow?.m) consider(Number(authRow.m) + 250);

    const cs = this.getControlState();
    if (cs.ctrl_conn_id && !cs.listener_conn_id && cs.bind_nonce_expires_ms > 0) {
      consider(Number(cs.bind_nonce_expires_ms));
    }

    const invExpRow = sql.exec("SELECT MIN(expires_ms) AS m FROM invites").toArray()[0];
    if (invExpRow?.m) consider(Number(invExpRow.m));

    const invConfirmRow = sql
      .exec("SELECT MIN(confirm_deadline_ms) AS m FROM invites WHERE state = 'pending_confirm' AND confirm_deadline_ms > 0")
      .toArray()[0];
    if (invConfirmRow?.m) consider(Number(invConfirmRow.m));

    if (nextMs !== null) {
      try {
        await this.ctx.storage.setAlarm(Math.max(Date.now() + 10, nextMs));
      } catch {
        // Ignore alarm scheduling races on disposal.
      }
    }
  }

  failAndClose(ws, connId, httpEquivCode, reason) {
    if (httpEquivCode !== null) {
      trySend(ws, encodeRegisterError(httpEquivCode));
    }
    this.ctx.storage.sql.exec("DELETE FROM connections WHERE conn_id = ?", connId);
    safeClose(ws, closeCodeFor(reason), reason);
  }

  /**
   * Prune expired auth challenges, unbound control channels, and expired F2 invites
   * synchronously. Safe to call before every control/data/registration operation.
   */
  pruneExpired(now) {
    const sql = this.ctx.storage.sql;

    // 1. Expired pre-auth sockets (`now >= challenge_deadline_ms`).
    const expiredAuth = sql
      .exec("SELECT conn_id FROM connections WHERE state = 'pending_auth' AND challenge_deadline_ms <= ?", now)
      .toArray();
    for (const row of expiredAuth) {
      const ws = this.getSocketByConnId(row.conn_id);
      sql.exec("DELETE FROM connections WHERE conn_id = ?", row.conn_id);
      if (ws) {
        trySend(ws, encodeRegisterError(HTTP_EQUIV_FORBIDDEN));
        safeClose(ws, closeCodeFor(ERROR_REASONS.expired), ERROR_REASONS.expired);
      }
    }

    // 2. Prune expired challenge records (`now >= expires_ms`) so `used_challenges` never grows unboundedly.
    sql.exec("DELETE FROM used_challenges WHERE expires_ms <= ?", now);

    // 3. Unbound control channel whose binding nonce expired.
    const cs = this.getControlState();
    if (
      cs.ctrl_conn_id &&
      !cs.listener_conn_id &&
      cs.bind_nonce_expires_ms > 0 &&
      now >= Number(cs.bind_nonce_expires_ms)
    ) {
      const ctrlConnId = cs.ctrl_conn_id;
      this.teardownConnection(ctrlConnId, "bind_timeout");
    }

    // 4. Expired F2 invites (TTL expiry or pending_confirm deadline).
    const expiredInvites = sql
      .exec(
        "SELECT * FROM invites WHERE expires_ms <= ? OR (state = 'pending_confirm' AND confirm_deadline_ms > 0 AND confirm_deadline_ms <= ?)",
        now,
        now,
      )
      .toArray();
    if (expiredInvites.length > 0) {
      const curCs = this.getControlState();
      const ctrlWs = curCs.ctrl_conn_id ? this.getSocketByConnId(curCs.ctrl_conn_id) : null;
      for (const inv of expiredInvites) {
        sql.exec("DELETE FROM invites WHERE invite_id = ?", inv.invite_id);
        if (inv.claimed_conn_id) {
          const dialerWs = this.getSocketByConnId(inv.claimed_conn_id);
          const wasPending = inv.state === "pending_confirm";
          sql.exec("DELETE FROM connections WHERE conn_id = ?", inv.claimed_conn_id);
          if (dialerWs) {
            if (wasPending) {
              trySend(dialerWs, encodeRegisterError(HTTP_EQUIV_FORBIDDEN));
            }
            safeClose(dialerWs, 1001, "invite expired");
          }
        }
        if (ctrlWs && curCs.listener_lease_id === inv.lease_id && inv.lease_id !== "0") {
          trySend(
            ctrlWs,
            encodeCtrlInviteClosed(0n, BigInt(inv.lease_id), BigInt(inv.invite_id), INVITE_CLOSE_EXPIRED),
          );
        }
      }
    }
  }

  /**
   * Idempotent teardown for a closed or failed connection. Enforces RFC-0004
   * control <-> managed_listener <-> scoped/invite dialer lease coupling.
   */
  teardownConnection(connId, reason = "closed") {
    const sql = this.ctx.storage.sql;
    const conn = this.getConnection(connId);
    if (!conn) return;
    sql.exec("DELETE FROM connections WHERE conn_id = ?", connId);

    const cs = this.getControlState();

    if (conn.role_code === ROLE_CONTROL && cs.ctrl_conn_id === connId) {
      const boundLeaseId = cs.listener_lease_id;
      const listenerConnId = cs.listener_conn_id;
      this.resetControlState();

      const dialers = boundLeaseId !== "0"
        ? sql
            .exec(
              "SELECT conn_id, state FROM connections WHERE lease_id = ? AND role_code IN (?, ?)",
              boundLeaseId,
              ROLE_SCOPED_DIALER,
              ROLE_INVITE_DIALER,
            )
            .toArray()
        : [];
      for (const d of dialers) {
        sql.exec("DELETE FROM connections WHERE conn_id = ?", d.conn_id);
        const dws = this.getSocketByConnId(d.conn_id);
        if (dws) {
          if (d.state === "pending_invite_confirm") {
            trySend(dws, encodeRegisterError(HTTP_EQUIV_FORBIDDEN));
          }
          safeClose(dws, 1001, "host control lost");
        }
      }
      if (listenerConnId) {
        sql.exec("DELETE FROM connections WHERE conn_id = ?", listenerConnId);
        const lws = this.getSocketByConnId(listenerConnId);
        if (lws) safeClose(lws, 1001, "host control lost");
      }
      const cws = this.getSocketByConnId(connId);
      if (cws) safeClose(cws, 1001, reason);
      return;
    }

    if (conn.role_code === ROLE_MANAGED_LISTENER && cs.listener_conn_id === connId) {
      const boundLeaseId = cs.listener_lease_id;
      const ctrlConnId = cs.ctrl_conn_id;
      this.resetControlState();

      const dialers = boundLeaseId !== "0"
        ? sql
            .exec(
              "SELECT conn_id, state FROM connections WHERE lease_id = ? AND role_code IN (?, ?)",
              boundLeaseId,
              ROLE_SCOPED_DIALER,
              ROLE_INVITE_DIALER,
            )
            .toArray()
        : [];
      for (const d of dialers) {
        sql.exec("DELETE FROM connections WHERE conn_id = ?", d.conn_id);
        const dws = this.getSocketByConnId(d.conn_id);
        if (dws) {
          if (d.state === "pending_invite_confirm") {
            trySend(dws, encodeRegisterError(HTTP_EQUIV_FORBIDDEN));
          }
          safeClose(dws, 1001, "host listener closed");
        }
      }
      if (ctrlConnId) {
        sql.exec("DELETE FROM connections WHERE conn_id = ?", ctrlConnId);
        const cws = this.getSocketByConnId(ctrlConnId);
        if (cws) safeClose(cws, 1001, "host listener closed");
      }
      const lws = this.getSocketByConnId(connId);
      if (lws) safeClose(lws, 1001, reason);
      return;
    }

    if (conn.role_code === ROLE_INVITE_DIALER && conn.invite_id !== "0") {
      const invRows = sql
        .exec(
          "SELECT * FROM invites WHERE invite_id = ? AND claimed_conn_id = ?",
          conn.invite_id,
          connId,
        )
        .toArray();
      if (invRows.length > 0) {
        const inv = invRows[0];
        sql.exec("DELETE FROM invites WHERE invite_id = ?", inv.invite_id);
        if (cs.ctrl_conn_id && cs.listener_lease_id === inv.lease_id && inv.lease_id !== "0") {
          const cws = this.getSocketByConnId(cs.ctrl_conn_id);
          if (cws) {
            trySend(
              cws,
              encodeCtrlInviteClosed(
                0n,
                BigInt(inv.lease_id),
                BigInt(inv.invite_id),
                INVITE_CLOSE_DIALER_GONE,
              ),
            );
          }
        }
      }
    }
  }

  buildDebugStats() {
    const sql = this.ctx.storage.sql;
    const cs = this.getControlState();
    const liveConnections = sql
      .exec("SELECT * FROM connections WHERE state = 'ready' ORDER BY created_ms ASC")
      .toArray()
      .map((row) => ({
        connId: row.conn_id,
        peerHex: row.peer_hex,
        role: roleName(row.role_code),
        roleCode: row.role_code,
        routeId: row.route_id,
        leaseId: row.lease_id,
        epoch: row.epoch,
        deliveredBytes: Number(row.delivered_bytes),
        ackedBytes: Number(row.acked_bytes),
        inFlightBytes: Number(row.delivered_bytes) - Number(row.acked_bytes),
      }));
    const pendingChallenges = this.countRows("used_challenges");
    const contactsCount = this.countRows("contacts");
    const invitesCount = this.countRows("invites");

    const statKeys = [
      "do_instances",
      "hibernation_recoveries",
      "restart_invalidations",
      "auth_ok",
      "auth_failed",
      "forwarded_frames",
      "forwarded_bytes",
      "delivery_acks",
      "backpressure_rejects",
      "backpressure_rejected_bytes",
      "max_in_flight_bytes",
      "unavailable_sent",
    ];
    const stats = {};
    for (const key of statKeys) {
      stats[key] = this.getMetaInt(key, 0);
    }
    return {
      epoch: this.epoch,
      hostHex: this.hostHex,
      authority: this.authority,
      controlBound: Boolean(cs.ctrl_conn_id && cs.listener_conn_id && cs.listener_lease_id !== "0"),
      listenerLeaseId: cs.listener_lease_id,
      appliedRevision: cs.applied_revision,
      contactsCount,
      invitesCount,
      pendingChallenges,
      liveConnections,
      stats,
    };
  }

  async fetch(request) {
    this.ensureInitialized();
    const url = new URL(request.url);

    if (url.pathname === "/__debug/stats") {
      if (String(this.env.ENABLE_DEBUG_STATS ?? "") !== "1") {
        return jsonResponse({ error: "not_found" }, 404);
      }
      const queryHost = (url.searchParams.get("host") || "").toLowerCase() || null;
      this.ensureHostBound(queryHost);
      this.pruneExpired(Date.now());
      return jsonResponse(this.buildDebugStats());
    }

    const match = HOST_PATH_RE.exec(url.pathname);
    if (!match) {
      return jsonResponse({ error: "wrong_target_path" }, 404);
    }
    const requestedHostHex = match[1];
    if (!this.ensureHostBound(requestedHostHex)) {
      return jsonResponse({ error: "unknown_target_host" }, 404);
    }

    const classified = classifyUpgradeRequest(request, requestedHostHex);
    if (!classified.ok) {
      return jsonResponse({ error: classified.error }, classified.status);
    }

    const now = Date.now();
    this.pruneExpired(now);

    // Bound pending pre-auth sockets & challenge rows to prevent unauthenticated table growth.
    const pendingAuthCount = Number(
      this.ctx.storage.sql
        .exec("SELECT COUNT(*) AS n FROM connections WHERE state = 'pending_auth'")
        .toArray()[0]?.n ?? 0,
    );
    if (pendingAuthCount >= this.maxLiveSessions) {
      return jsonResponse({ error: "relay_capacity_reached" }, HTTP_EQUIV_SERVICE_UNAVAILABLE);
    }

    let contextHex = ZERO_HEX_32;
    if (classified.roleCode === ROLE_MANAGED_LISTENER) {
      contextHex = classified.bindNonceHex;
    } else if (classified.roleCode === ROLE_INVITE_DIALER) {
      const claimHash = await hashInviteClaimSecret(classified.claimSecretBytes);
      classified.claimSecretBytes.fill(0);
      contextHex = bytesToHex(claimHash);
    }

    const connId = randomIdHex(16);
    const challenge = randomBytes(AUTH_CHALLENGE_BYTES);
    const challengeHex = bytesToHex(challenge);
    const deadlineMs = now + this.authTtlMs;

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server, [connId]);
    server.serializeAttachment({ connId, epoch: this.epoch });

    const sql = this.ctx.storage.sql;
    sql.exec(
      `INSERT INTO connections (
        conn_id, epoch, state, role_code, subprotocol, path,
        peer_hex, route_id, lease_id, invite_id,
        context_hex, challenge_hex, challenge_deadline_ms,
        return_auth_lease_id, delivered_bytes, acked_bytes, created_ms
      ) VALUES (?, ?, 'pending_auth', ?, ?, ?, '', '0', '0', '0', ?, ?, ?, '0', 0, 0, ?)`,
      connId,
      this.epoch,
      classified.roleCode,
      classified.subprotocol,
      url.pathname,
      contextHex,
      challengeHex,
      deadlineMs,
      now,
    );
    sql.exec(
      `INSERT INTO used_challenges (challenge_hex, conn_id, expires_ms, state) VALUES (?, ?, ?, 'pending')`,
      challengeHex,
      connId,
      deadlineMs,
    );

    trySend(server, encodeAuthChallenge(challenge, deadlineMs));
    await this.scheduleNextAlarm();

    const responseHeaders = new Headers();
    responseHeaders.set("Sec-WebSocket-Protocol", classified.subprotocol);
    if (
      classified.roleCode === ROLE_SCOPED_DIALER ||
      classified.roleCode === ROLE_INVITE_DIALER
    ) {
      responseHeaders.set(HEADER_SCOPE, requestedHostHex);
    }
    return new Response(null, { status: 101, webSocket: client, headers: responseHeaders });
  }

  async alarm() {
    this.ensureInitialized();
    this.pruneExpired(Date.now());
    await this.scheduleNextAlarm();
  }

  async webSocketMessage(ws, message) {
    this.ensureInitialized();
    const att = ws.deserializeAttachment();
    if (!att || typeof att.connId !== "string" || att.epoch !== this.epoch) {
      safeClose(ws, closeCodeFor(ERROR_REASONS.restartFenced), ERROR_REASONS.restartFenced);
      return;
    }

    const connId = att.connId;
    let conn = this.getConnection(connId);
    if (!conn || conn.epoch !== this.epoch) {
      safeClose(ws, closeCodeFor(ERROR_REASONS.restartFenced), ERROR_REASONS.restartFenced);
      return;
    }

    if (conn.state !== "pending_auth") {
      this.pruneExpired(Date.now());
      conn = this.getConnection(connId);
      if (!conn || conn.epoch !== this.epoch) {
        safeClose(ws, closeCodeFor(ERROR_REASONS.restartFenced), ERROR_REASONS.restartFenced);
        return;
      }
    }

    if (typeof message === "string") {
      this.teardownConnection(connId, ERROR_REASONS.malformed);
      safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
      return;
    }

    let bytes;
    try {
      bytes = asBytes(message);
    } catch {
      this.teardownConnection(connId, ERROR_REASONS.malformed);
      safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
      return;
    }

    if (bytes.length === 0 || bytes.length > MAX_FRAME_BYTES) {
      const reason = bytes.length > MAX_FRAME_BYTES ? ERROR_REASONS.oversize : ERROR_REASONS.malformed;
      this.teardownConnection(connId, reason);
      safeClose(ws, closeCodeFor(reason), reason);
      return;
    }

    if (conn.state === "pending_auth") {
      await this.handleAuthProof(ws, conn, bytes);
      await this.scheduleNextAlarm();
      return;
    }

    if (conn.state === "pending_invite_confirm") {
      // Strictly zero traffic allowed before Host confirms `0x25 CTRL_INVITE_CLAIM_ACK(accept)`!
      this.teardownConnection(connId, ERROR_REASONS.wrongFrame);
      safeClose(ws, closeCodeFor(ERROR_REASONS.wrongFrame), ERROR_REASONS.wrongFrame);
      return;
    }

    if (conn.state !== "ready") {
      this.teardownConnection(connId, ERROR_REASONS.wrongFrame);
      safeClose(ws, closeCodeFor(ERROR_REASONS.wrongFrame), ERROR_REASONS.wrongFrame);
      return;
    }

    if (conn.role_code === ROLE_CONTROL) {
      await this.handleControlMessage(ws, conn, bytes);
      await this.scheduleNextAlarm();
      return;
    }

    this.handleDataMessage(ws, conn, bytes);
  }

  async webSocketClose(ws, code, reason) {
    this.ensureInitialized();
    const att = ws.deserializeAttachment();
    if (att && typeof att.connId === "string") {
      this.teardownConnection(att.connId, "peer_closed");
      await this.scheduleNextAlarm();
    }
    safeClose(ws, typeof code === "number" && code >= 1000 ? code : 1000, reason || "closed");
  }

  async webSocketError(ws) {
    this.ensureInitialized();
    const att = ws.deserializeAttachment();
    if (att && typeof att.connId === "string") {
      this.teardownConnection(att.connId, "socket_error");
      await this.scheduleNextAlarm();
    }
    safeClose(ws, 1011, "socket_error");
  }

  async handleAuthProof(ws, conn, bytes) {
    if (bytes[0] !== FRAME_AUTH_PROOF) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.preauth);
      return;
    }

    let proof;
    try {
      proof = decodeAuthProof(bytes);
    } catch {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.malformed);
      return;
    }

    const nowBeforeVerify = Date.now();
    if (nowBeforeVerify >= Number(conn.challenge_deadline_ms)) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.expired);
      this.pruneExpired(nowBeforeVerify);
      return;
    }
    if (proof.roleCode !== conn.role_code) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongRole);
      return;
    }
    if (proof.deadlineMs !== Number(conn.challenge_deadline_ms)) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.authFailed);
      return;
    }
    if (!this.ensureHostBound()) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongTarget);
      return;
    }

    const transcript = canonicalAuthTranscript({
      path: conn.path,
      authority: this.authority,
      subprotocol: conn.subprotocol,
      roleCode: conn.role_code,
      targetHost: this.hostBytes,
      challenge: hexToBytes(conn.challenge_hex),
      devicePeerId: proof.devicePeerId,
      deadlineMs: Number(conn.challenge_deadline_ms),
      context: hexToBytes(conn.context_hex),
    });

    // Async crypto verify runs BEFORE the synchronous SQLite critical section.
    const sigOk = await verifyEd25519(proof.devicePeerId, proof.signature, transcript);
    if (!sigOk) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.authFailed);
      return;
    }

    // ---- SYNCHRONOUS CRITICAL SECTION (ZERO `await`s below!) ----
    const now = Date.now();
    this.pruneExpired(now);

    const freshConn = this.getConnection(conn.conn_id);
    if (!freshConn || freshConn.state !== "pending_auth" || freshConn.epoch !== this.epoch) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.replay);
      return;
    }
    if (now >= Number(freshConn.challenge_deadline_ms)) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.expired);
      return;
    }

    const sql = this.ctx.storage.sql;
    const chRows = sql
      .exec(
        "SELECT state FROM used_challenges WHERE challenge_hex = ? AND conn_id = ?",
        freshConn.challenge_hex,
        freshConn.conn_id,
      )
      .toArray();
    if (chRows.length === 0 || chRows[0].state !== "pending") {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.replay);
      return;
    }
    sql.exec(
      "UPDATE used_challenges SET state = 'consumed' WHERE challenge_hex = ?",
      freshConn.challenge_hex,
    );

    const devicePeerHex = bytesToHex(proof.devicePeerId);

    // Capacity checks (excluding the current pending_auth row).
    const activeTotal = Number(
      sql.exec("SELECT COUNT(*) AS n FROM connections WHERE state != 'pending_auth'").toArray()[0]?.n ?? 0,
    );
    if (activeTotal >= this.maxLiveSessions) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_SERVICE_UNAVAILABLE, ERROR_REASONS.unavailable);
      return;
    }
    const peerSessions = Number(
      sql
        .exec(
          "SELECT COUNT(*) AS n FROM connections WHERE state != 'pending_auth' AND peer_hex = ?",
          devicePeerHex,
        )
        .toArray()[0]?.n ?? 0,
    );
    if (peerSessions >= this.maxSessionsPerPeer) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_SERVICE_UNAVAILABLE, ERROR_REASONS.unavailable);
      return;
    }

    if (freshConn.role_code === ROLE_CONTROL) {
      this.completeControlRegistrationSync(ws, freshConn, devicePeerHex, now);
    } else if (freshConn.role_code === ROLE_MANAGED_LISTENER) {
      this.completeManagedListenerRegistrationSync(ws, freshConn, devicePeerHex, now);
    } else if (freshConn.role_code === ROLE_SCOPED_DIALER) {
      this.completeScopedDialerRegistrationSync(ws, freshConn, devicePeerHex);
    } else if (freshConn.role_code === ROLE_INVITE_DIALER) {
      this.completeInviteDialerRegistrationSync(ws, freshConn, proof.devicePeerId, devicePeerHex, now);
    } else {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongRole);
    }
  }

  completeControlRegistrationSync(ws, conn, devicePeerHex, now) {
    if (devicePeerHex !== this.hostHex) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongPeer);
      return;
    }
    const cs = this.getControlState();
    if (cs.ctrl_conn_id && this.getSocketByConnId(cs.ctrl_conn_id)) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_CONFLICT, ERROR_REASONS.listenerConflict);
      return;
    }
    if (cs.ctrl_conn_id) {
      this.teardownConnection(cs.ctrl_conn_id, "stale_control");
    }

    const bindNonce = randomBytes(32);
    const bindNonceHex = bytesToHex(bindNonce);
    const bindExpiresMs = now + this.bindTimeoutMs;

    const sql = this.ctx.storage.sql;
    this.resetControlState();
    sql.exec(
      `UPDATE control_state SET
        ctrl_conn_id = ?,
        bind_nonce_hex = ?,
        bind_nonce_consumed = 0,
        bind_nonce_expires_ms = ?
      WHERE id = 1`,
      conn.conn_id,
      bindNonceHex,
      bindExpiresMs,
    );
    sql.exec(
      "UPDATE connections SET state = 'ready', peer_hex = ? WHERE conn_id = ?",
      devicePeerHex,
      conn.conn_id,
    );

    this.incDebugStat("auth_ok", 1);
    trySend(ws, encodeCtrlHello(CAP_REQUIRED_F2, this.maxContacts, bindNonce));
  }

  completeManagedListenerRegistrationSync(ws, conn, devicePeerHex, now) {
    if (devicePeerHex !== this.hostHex) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongPeer);
      return;
    }
    const cs = this.getControlState();
    const ctrlWs = cs.ctrl_conn_id ? this.getSocketByConnId(cs.ctrl_conn_id) : null;
    if (!ctrlWs) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.authFailed);
      return;
    }
    if (
      cs.bind_nonce_consumed !== 0 ||
      cs.listener_conn_id !== null ||
      !cs.bind_nonce_hex ||
      now >= Number(cs.bind_nonce_expires_ms)
    ) {
      const code = cs.listener_conn_id !== null ? HTTP_EQUIV_CONFLICT : HTTP_EQUIV_FORBIDDEN;
      const reason = cs.listener_conn_id !== null ? ERROR_REASONS.listenerConflict : ERROR_REASONS.authFailed;
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, code, reason);
      return;
    }
    if (!bytesEqual(hexToBytes(cs.bind_nonce_hex), hexToBytes(conn.context_hex))) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.authFailed);
      return;
    }

    const leaseId = this.nextLeaseId();
    const leaseIdStr = leaseId.toString();

    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM contacts");
    sql.exec("DELETE FROM invites");
    sql.exec(
      `UPDATE control_state SET
        bind_nonce_hex = '',
        bind_nonce_consumed = 1,
        bind_nonce_expires_ms = 0,
        listener_conn_id = ?,
        listener_lease_id = ?,
        applied_revision = '0',
        applied_hash_hex = ''
      WHERE id = 1`,
      conn.conn_id,
      leaseIdStr,
    );
    sql.exec(
      "UPDATE connections SET state = 'ready', peer_hex = ?, route_id = '0', lease_id = ?, context_hex = ? WHERE conn_id = ?",
      devicePeerHex,
      leaseIdStr,
      ZERO_HEX_32,
      conn.conn_id,
    );

    this.incDebugStat("auth_ok", 1);
    if (!trySend(ws, encodeRegistered(0n))) {
      this.teardownConnection(conn.conn_id, "register_write_failed");
      return;
    }
    if (!trySend(ctrlWs, encodeCtrlBound(leaseId))) {
      this.teardownConnection(conn.conn_id, "control_bound_write_failed");
    }
  }

  completeScopedDialerRegistrationSync(ws, conn, devicePeerHex) {
    if (devicePeerHex === this.hostHex) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongPeer);
      return;
    }
    const cs = this.getControlState();
    const ctrlLive = cs.ctrl_conn_id && this.getSocketByConnId(cs.ctrl_conn_id);
    const listenerLive = cs.listener_conn_id && this.getSocketByConnId(cs.listener_conn_id);
    if (!ctrlLive || !listenerLive || cs.listener_lease_id === "0" || cs.applied_revision === "0") {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_SERVICE_UNAVAILABLE, ERROR_REASONS.unavailable);
      return;
    }
    if (!this.hasContact(devicePeerHex)) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongTarget);
      return;
    }

    const routeId = this.nextRouteSeq();
    const routeIdStr = routeId.toString();
    this.ctx.storage.sql.exec(
      "UPDATE connections SET state = 'ready', peer_hex = ?, route_id = ?, lease_id = ? WHERE conn_id = ?",
      devicePeerHex,
      routeIdStr,
      cs.listener_lease_id,
      conn.conn_id,
    );

    this.incDebugStat("auth_ok", 1);
    if (!trySend(ws, encodeRegistered(routeId))) {
      this.teardownConnection(conn.conn_id, "register_write_failed");
    }
  }

  completeInviteDialerRegistrationSync(ws, conn, devicePeerBytes, devicePeerHex, now) {
    if (devicePeerHex === this.hostHex) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongPeer);
      return;
    }
    const cs = this.getControlState();
    const ctrlWs = cs.ctrl_conn_id ? this.getSocketByConnId(cs.ctrl_conn_id) : null;
    const listenerLive = cs.listener_conn_id && this.getSocketByConnId(cs.listener_conn_id);
    if (!ctrlWs || !listenerLive || cs.listener_lease_id === "0") {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongTarget);
      return;
    }

    const sql = this.ctx.storage.sql;
    const rows = sql
      .exec(
        "SELECT * FROM invites WHERE claim_hash_hex = ? AND lease_id = ? AND state = 'open'",
        conn.context_hex,
        cs.listener_lease_id,
      )
      .toArray();
    if (rows.length === 0) {
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongTarget);
      return;
    }
    const inv = rows[0];
    if (now >= Number(inv.expires_ms)) {
      this.pruneExpired(now);
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.expired);
      return;
    }
    if (inv.target_peer_hex !== null && inv.target_peer_hex !== devicePeerHex) {
      // Targeted repair invite for a different peer: reject WITHOUT consuming the invite!
      this.incDebugStat("auth_failed", 1);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.wrongPeer);
      return;
    }

    // Atomic single-use claim transition (`open` -> `pending_confirm`).
    // ZERO forwarding and ZERO `0x01 REGISTERED` until Host sends `0x25 CTRL_INVITE_CLAIM_ACK(accept)`!
    const routeId = ROUTE_ID_INVITE_FLAG | this.nextRouteSeq();
    const routeIdStr = routeId.toString();
    const confirmDeadlineMs = Math.min(Number(inv.expires_ms), now + this.inviteConfirmTimeoutMs);

    sql.exec(
      `UPDATE invites SET
        state = 'pending_confirm',
        claimed_conn_id = ?,
        claimed_route_id = ?,
        claimed_peer_hex = ?,
        confirm_deadline_ms = ?
      WHERE invite_id = ?`,
      conn.conn_id,
      routeIdStr,
      devicePeerHex,
      confirmDeadlineMs,
      inv.invite_id,
    );
    sql.exec(
      `UPDATE connections SET
        state = 'pending_invite_confirm',
        peer_hex = ?,
        route_id = ?,
        lease_id = ?,
        invite_id = ?,
        context_hex = ?
      WHERE conn_id = ?`,
      devicePeerHex,
      routeIdStr,
      cs.listener_lease_id,
      inv.invite_id,
      ZERO_HEX_32,
      conn.conn_id,
    );

    this.incDebugStat("auth_ok", 1);
    const claimedFrame = encodeCtrlInviteClaimed(
      BigInt(cs.listener_lease_id),
      BigInt(inv.invite_id),
      routeId,
      devicePeerBytes,
    );
    if (!trySend(ctrlWs, claimedFrame)) {
      sql.exec("DELETE FROM invites WHERE invite_id = ?", inv.invite_id);
      this.failAndClose(ws, conn.conn_id, HTTP_EQUIV_FORBIDDEN, ERROR_REASONS.unavailable);
    }
  }

  async handleControlMessage(ws, conn, bytes) {
    const opcode = bytes[0];
    if (opcode === FRAME_CTRL_SYNC_CONTACTS) {
      let msg;
      try {
        msg = decodeCtrlSyncContacts(bytes);
      } catch {
        this.teardownConnection(conn.conn_id, ERROR_REASONS.malformed);
        safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
        return;
      }
      await this.handleSyncContacts(ws, conn, msg);
      return;
    }

    if (opcode === FRAME_CTRL_OPEN_INVITE) {
      let msg;
      try {
        msg = decodeCtrlOpenInvite(bytes);
      } catch {
        this.teardownConnection(conn.conn_id, ERROR_REASONS.malformed);
        safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
        return;
      }
      this.handleOpenInvite(ws, conn, msg);
      return;
    }

    if (opcode === FRAME_CTRL_CLOSE_INVITE) {
      let msg;
      try {
        msg = decodeCtrlCloseInvite(bytes);
      } catch {
        this.teardownConnection(conn.conn_id, ERROR_REASONS.malformed);
        safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
        return;
      }
      this.handleCloseInvite(ws, conn, msg);
      return;
    }

    if (opcode === FRAME_CTRL_INVITE_CLAIM_ACK) {
      let msg;
      try {
        msg = decodeCtrlInviteClaimAck(bytes);
      } catch {
        this.teardownConnection(conn.conn_id, ERROR_REASONS.malformed);
        safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
        return;
      }
      this.handleInviteClaimAck(ws, conn, msg);
      return;
    }

    this.teardownConnection(conn.conn_id, ERROR_REASONS.wrongFrame);
    safeClose(ws, closeCodeFor(ERROR_REASONS.wrongFrame), ERROR_REASONS.wrongFrame);
  }

  async handleSyncContacts(ws, conn, msg) {
    const { requestId, listenerLeaseId, revision, contacts } = msg;
    if (revision === 0n) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, revision, CTRL_ERR_STALE_REVISION));
      return;
    }
    if (contacts.length > this.maxContacts || contacts.length > MAX_WIRE_CONTACTS) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, revision, CTRL_ERR_QUOTA_EXCEEDED));
      return;
    }
    for (let i = 0; i < contacts.length; i++) {
      if (bytesEqual(contacts[i], this.hostBytes)) {
        trySend(ws, encodeCtrlError(requestId, listenerLeaseId, revision, CTRL_ERR_INVALID_CONTACT));
        return;
      }
      if (i > 0 && compareBytes(contacts[i - 1], contacts[i]) >= 0) {
        trySend(ws, encodeCtrlError(requestId, listenerLeaseId, revision, CTRL_ERR_INVALID_CONTACT));
        return;
      }
    }

    const newHashHex = await hashCanonicalContacts(contacts);

    // ---- SYNCHRONOUS CRITICAL SECTION ----
    const cs = this.getControlState();
    if (cs.ctrl_conn_id !== conn.conn_id) return;
    if (cs.listener_lease_id === "0" || !cs.listener_conn_id || !this.getSocketByConnId(cs.listener_conn_id)) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, revision, CTRL_ERR_NOT_BOUND));
      return;
    }
    const boundLeaseId = BigInt(cs.listener_lease_id);
    if (listenerLeaseId !== boundLeaseId) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, revision, CTRL_ERR_LEASE_MISMATCH));
      return;
    }

    const appliedRevision = BigInt(cs.applied_revision);
    if (appliedRevision !== 0n) {
      if (revision < appliedRevision) {
        trySend(ws, encodeCtrlError(requestId, listenerLeaseId, revision, CTRL_ERR_STALE_REVISION));
        return;
      }
      if (revision === appliedRevision) {
        if (newHashHex === cs.applied_hash_hex) {
          trySend(ws, encodeCtrlSyncAck(requestId, boundLeaseId, appliedRevision, this.countRows("contacts")));
          return;
        }
        trySend(ws, encodeCtrlError(requestId, listenerLeaseId, revision, CTRL_ERR_CONFLICTING_REVISION));
        return;
      }
    }

    const sql = this.ctx.storage.sql;
    const oldRows = sql.exec("SELECT peer_hex FROM contacts").toArray();
    const newSet = new Set(contacts.map((peer) => bytesToHex(peer)));
    const removed = [];
    for (const row of oldRows) {
      if (!newSet.has(row.peer_hex)) removed.push(row.peer_hex);
    }

    sql.exec("DELETE FROM contacts");
    for (const peerHex of newSet) {
      sql.exec("INSERT INTO contacts (peer_hex) VALUES (?)", peerHex);
    }
    sql.exec(
      "UPDATE control_state SET applied_revision = ?, applied_hash_hex = ? WHERE id = 1",
      revision.toString(),
      newHashHex,
    );

    // Immediately terminate active scoped dialers for removed contacts while preserving
    // all unchanged contacts and active F2 invite dialers.
    for (const removedPeerHex of removed) {
      const dialers = sql
        .exec(
          "SELECT conn_id FROM connections WHERE role_code = ? AND peer_hex = ? AND lease_id = ?",
          ROLE_SCOPED_DIALER,
          removedPeerHex,
          cs.listener_lease_id,
        )
        .toArray();
      for (const d of dialers) {
        sql.exec("DELETE FROM connections WHERE conn_id = ?", d.conn_id);
        const dws = this.getSocketByConnId(d.conn_id);
        if (dws) safeClose(dws, 1001, "contact removed");
      }
    }

    trySend(ws, encodeCtrlSyncAck(requestId, boundLeaseId, revision, contacts.length));
  }

  handleOpenInvite(ws, conn, msg) {
    const { requestId, listenerLeaseId, inviteId, ttlMs, claimHash, targetPeer } = msg;
    if (targetPeer && bytesEqual(targetPeer, this.hostBytes)) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_INVALID_CONTACT));
      return;
    }

    const now = Date.now();
    this.pruneExpired(now);

    const cs = this.getControlState();
    if (cs.ctrl_conn_id !== conn.conn_id) return;
    if (cs.listener_lease_id === "0" || !cs.listener_conn_id || !this.getSocketByConnId(cs.listener_conn_id)) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_NOT_BOUND));
      return;
    }
    const boundLeaseId = BigInt(cs.listener_lease_id);
    if (listenerLeaseId !== boundLeaseId) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_LEASE_MISMATCH));
      return;
    }

    const sql = this.ctx.storage.sql;
    const inviteIdStr = inviteId.toString();
    const claimHashHex = bytesToHex(claimHash);

    const dup = sql
      .exec(
        "SELECT 1 FROM invites WHERE invite_id = ? OR claim_hash_hex = ?",
        inviteIdStr,
        claimHashHex,
      )
      .toArray();
    if (dup.length > 0) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_INVITE_CONFLICT));
      return;
    }
    if (this.countRows("invites") >= this.maxOpenInvites) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_QUOTA_EXCEEDED));
      return;
    }

    const effectiveTtlMs = Math.min(ttlMs, this.maxInviteTtlMs);
    const expiresMs = now + effectiveTtlMs;
    const targetPeerHex = targetPeer ? bytesToHex(targetPeer) : null;

    sql.exec(
      `INSERT INTO invites (
        invite_id, lease_id, claim_hash_hex, target_peer_hex,
        expires_ms, state, claimed_conn_id, claimed_route_id, claimed_peer_hex, confirm_deadline_ms
      ) VALUES (?, ?, ?, ?, ?, 'open', NULL, NULL, NULL, 0)`,
      inviteIdStr,
      cs.listener_lease_id,
      claimHashHex,
      targetPeerHex,
      expiresMs,
    );

    trySend(ws, encodeCtrlInviteAck(requestId, boundLeaseId, inviteId, effectiveTtlMs));
  }

  handleCloseInvite(ws, conn, msg) {
    const { requestId, listenerLeaseId, inviteId } = msg;
    const cs = this.getControlState();
    if (cs.ctrl_conn_id !== conn.conn_id) return;
    if (cs.listener_lease_id === "0" || !cs.listener_conn_id || !this.getSocketByConnId(cs.listener_conn_id)) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_NOT_BOUND));
      return;
    }
    const boundLeaseId = BigInt(cs.listener_lease_id);
    if (listenerLeaseId !== boundLeaseId) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_LEASE_MISMATCH));
      return;
    }

    const sql = this.ctx.storage.sql;
    const inviteIdStr = inviteId.toString();
    const rows = sql.exec("SELECT * FROM invites WHERE invite_id = ?", inviteIdStr).toArray();
    if (rows.length > 0) {
      const inv = rows[0];
      sql.exec("DELETE FROM invites WHERE invite_id = ?", inviteIdStr);
      if (inv.claimed_conn_id) {
        const dialerWs = this.getSocketByConnId(inv.claimed_conn_id);
        const wasPending = inv.state === "pending_confirm";
        sql.exec("DELETE FROM connections WHERE conn_id = ?", inv.claimed_conn_id);
        if (dialerWs) {
          if (wasPending) {
            trySend(dialerWs, encodeRegisterError(HTTP_EQUIV_FORBIDDEN));
          }
          safeClose(dialerWs, 1001, "invite closed by host");
        }
      }
    }

    trySend(ws, encodeCtrlInviteClosed(requestId, boundLeaseId, inviteId, INVITE_CLOSE_HOST_CLOSED));
  }

  handleInviteClaimAck(ws, conn, msg) {
    const { requestId, listenerLeaseId, inviteId, dialerRouteId, action } = msg;
    const now = Date.now();
    const cs = this.getControlState();
    if (cs.ctrl_conn_id !== conn.conn_id) return;
    if (cs.listener_lease_id === "0" || !cs.listener_conn_id || !this.getSocketByConnId(cs.listener_conn_id)) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_NOT_BOUND));
      return;
    }
    const boundLeaseId = BigInt(cs.listener_lease_id);
    if (listenerLeaseId !== boundLeaseId) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_LEASE_MISMATCH));
      return;
    }

    const sql = this.ctx.storage.sql;
    const inviteIdStr = inviteId.toString();
    const rows = sql.exec("SELECT * FROM invites WHERE invite_id = ?", inviteIdStr).toArray();
    if (rows.length === 0) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_INVITE_NOT_FOUND));
      return;
    }
    const inv = rows[0];
    if (
      inv.lease_id !== cs.listener_lease_id ||
      inv.state !== "pending_confirm" ||
      inv.claimed_route_id !== dialerRouteId.toString() ||
      !inv.claimed_conn_id
    ) {
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_INVITE_NOT_FOUND));
      return;
    }

    const dialerWs = this.getSocketByConnId(inv.claimed_conn_id);
    if (!dialerWs) {
      sql.exec("DELETE FROM invites WHERE invite_id = ?", inviteIdStr);
      sql.exec("DELETE FROM connections WHERE conn_id = ?", inv.claimed_conn_id);
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_INVITE_NOT_FOUND));
      return;
    }

    if (now >= Number(inv.expires_ms)) {
      sql.exec("DELETE FROM invites WHERE invite_id = ?", inviteIdStr);
      sql.exec("DELETE FROM connections WHERE conn_id = ?", inv.claimed_conn_id);
      trySend(dialerWs, encodeRegisterError(HTTP_EQUIV_FORBIDDEN));
      safeClose(dialerWs, 1001, "invite expired");
      trySend(ws, encodeCtrlError(requestId, listenerLeaseId, inviteId, CTRL_ERR_INVITE_EXPIRED));
      return;
    }

    if (action === INVITE_CLAIM_ACTION_ACCEPT) {
      sql.exec(
        "UPDATE invites SET state = 'confirmed', confirm_deadline_ms = 0 WHERE invite_id = ?",
        inviteIdStr,
      );
      sql.exec(
        "UPDATE connections SET state = 'ready' WHERE conn_id = ?",
        inv.claimed_conn_id,
      );
      if (!trySend(dialerWs, encodeRegistered(dialerRouteId))) {
        this.teardownConnection(inv.claimed_conn_id, "register_write_failed");
      }
      return;
    }

    // Host rejected the claim: delete invite, fail dialer, confirm closure to Host.
    sql.exec("DELETE FROM invites WHERE invite_id = ?", inviteIdStr);
    sql.exec("DELETE FROM connections WHERE conn_id = ?", inv.claimed_conn_id);
    trySend(dialerWs, encodeRegisterError(HTTP_EQUIV_FORBIDDEN));
    safeClose(dialerWs, 1008, "invite claim rejected");
    trySend(ws, encodeCtrlInviteClosed(0n, boundLeaseId, inviteId, INVITE_CLOSE_CLAIM_REJECTED));
  }

  handleDataMessage(ws, src, bytes) {
    const opcode = bytes[0];

    if (opcode === FRAME_DELIVER_ACK) {
      let ack;
      try {
        ack = decodeDeliverAck(bytes);
      } catch {
        this.teardownConnection(src.conn_id, ERROR_REASONS.malformed);
        safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
        return;
      }
      const prevAcked = Number(src.acked_bytes);
      const delivered = Number(src.delivered_bytes);
      if (ack.ackedBytes < prevAcked || ack.ackedBytes > delivered) {
        this.teardownConnection(src.conn_id, ERROR_REASONS.malformed);
        safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
        return;
      }
      this.ctx.storage.sql.exec(
        "UPDATE connections SET acked_bytes = ? WHERE conn_id = ?",
        ack.ackedBytes,
        src.conn_id,
      );
      this.incDebugStat("delivery_acks", 1);
      return;
    }

    if (opcode !== FRAME_SEND) {
      this.teardownConnection(src.conn_id, ERROR_REASONS.wrongFrame);
      safeClose(ws, closeCodeFor(ERROR_REASONS.wrongFrame), ERROR_REASONS.wrongFrame);
      return;
    }

    let sendFrame;
    try {
      sendFrame = decodeSend(bytes);
    } catch {
      this.teardownConnection(src.conn_id, ERROR_REASONS.malformed);
      safeClose(ws, closeCodeFor(ERROR_REASONS.malformed), ERROR_REASONS.malformed);
      return;
    }

    const { dstPeer, dstRouteId, payload } = sendFrame;
    if (payload.length < 1 || payload.length > MAX_PAYLOAD_BYTES) {
      this.sendUnavailable(ws, dstPeer, dstRouteId);
      return;
    }

    const now = Date.now();
    const cs = this.getControlState();
    const dstPeerHex = bytesToHex(dstPeer);

    let dst = null;
    if (src.role_code === ROLE_SCOPED_DIALER) {
      // Scoped dialer may ONLY send to its exact bound Host listener lease (`dstRouteId == 0`) while granted.
      if (
        dstRouteId !== 0n ||
        dstPeerHex !== this.hostHex ||
        !cs.listener_conn_id ||
        cs.listener_lease_id !== src.lease_id ||
        !this.hasContact(src.peer_hex)
      ) {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      dst = this.getConnection(cs.listener_conn_id);
      if (!dst || dst.state !== "ready" || dst.lease_id !== src.lease_id) {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      if (src.return_auth_lease_id !== dst.lease_id) {
        this.ctx.storage.sql.exec(
          "UPDATE connections SET return_auth_lease_id = ? WHERE conn_id = ?",
          dst.lease_id,
          src.conn_id,
        );
      }
    } else if (src.role_code === ROLE_INVITE_DIALER) {
      // Invite dialer may ONLY send to its exact bound Host listener lease (`dstRouteId == 0`)
      // while Host-confirmed and strictly before expiry.
      if (
        dstRouteId !== 0n ||
        dstPeerHex !== this.hostHex ||
        !cs.listener_conn_id ||
        cs.listener_lease_id !== src.lease_id ||
        !this.hasConfirmedInvite(src.invite_id, src.lease_id, src.route_id, src.peer_hex, now)
      ) {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      dst = this.getConnection(cs.listener_conn_id);
      if (!dst || dst.state !== "ready" || dst.lease_id !== src.lease_id) {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      if (src.return_auth_lease_id !== dst.lease_id) {
        this.ctx.storage.sql.exec(
          "UPDATE connections SET return_auth_lease_id = ? WHERE conn_id = ?",
          dst.lease_id,
          src.conn_id,
        );
      }
    } else if (src.role_code === ROLE_MANAGED_LISTENER) {
      // Managed-only Host may ONLY return to a live dialer on the SAME listener lease that
      // previously contacted it (`return_auth_lease_id == src.lease_id`), with strict bit63
      // partition and active contact/confirmed-invite authorization.
      if (dstRouteId === 0n || cs.listener_conn_id !== src.conn_id || cs.listener_lease_id !== src.lease_id) {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      const rows = this.ctx.storage.sql
        .exec(
          "SELECT * FROM connections WHERE route_id = ? AND state = 'ready' AND peer_hex = ? AND lease_id = ?",
          dstRouteId.toString(),
          dstPeerHex,
          src.lease_id,
        )
        .toArray();
      if (rows.length === 0) {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      const cand = rows[0];
      if (cand.return_auth_lease_id !== src.lease_id) {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      const inviteBit = isInviteRouteId(dstRouteId);
      if (inviteBit !== (cand.role_code === ROLE_INVITE_DIALER)) {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      if (cand.role_code === ROLE_SCOPED_DIALER) {
        if (!this.hasContact(cand.peer_hex)) {
          this.sendUnavailable(ws, dstPeer, dstRouteId);
          return;
        }
      } else if (cand.role_code === ROLE_INVITE_DIALER) {
        if (!this.hasConfirmedInvite(cand.invite_id, src.lease_id, cand.route_id, cand.peer_hex, now)) {
          this.sendUnavailable(ws, dstPeer, dstRouteId);
          return;
        }
      } else {
        this.sendUnavailable(ws, dstPeer, dstRouteId);
        return;
      }
      dst = cand;
    } else {
      this.sendUnavailable(ws, dstPeer, dstRouteId);
      return;
    }

    const dstWs = this.getSocketByConnId(dst.conn_id);
    if (!dstWs) {
      this.teardownConnection(dst.conn_id, "missing_dst_socket");
      this.sendUnavailable(ws, dstPeer, dstRouteId);
      return;
    }

    // Bounded receiver backpressure enforced via `0x83` cumulative payload credit.
    const inFlight = Number(dst.delivered_bytes) - Number(dst.acked_bytes);
    if (inFlight + payload.length > this.bufferLimit) {
      this.incDebugStat("backpressure_rejects", 1);
      this.incDebugStat("backpressure_rejected_bytes", payload.length);
      this.sendUnavailable(ws, dstPeer, dstRouteId);
      return;
    }

    const deliverFrame = encodeDeliver(hexToBytes(src.peer_hex), BigInt(src.route_id), payload);
    if (!trySend(dstWs, deliverFrame)) {
      this.teardownConnection(dst.conn_id, "deliver_write_failed");
      this.sendUnavailable(ws, dstPeer, dstRouteId);
      return;
    }

    const nextDelivered = Number(dst.delivered_bytes) + payload.length;
    const nextInFlight = nextDelivered - Number(dst.acked_bytes);
    this.ctx.storage.sql.exec(
      "UPDATE connections SET delivered_bytes = ? WHERE conn_id = ?",
      nextDelivered,
      dst.conn_id,
    );
    this.incDebugStat("forwarded_frames", 1);
    this.incDebugStat("forwarded_bytes", payload.length);
    this.maxDebugStat("max_in_flight_bytes", nextInFlight);
  }

  hasConfirmedInvite(inviteIdStr, leaseIdStr, routeIdStr, peerHex, now) {
    if (!inviteIdStr || inviteIdStr === "0") return false;
    const rows = this.ctx.storage.sql
      .exec(
        "SELECT expires_ms FROM invites WHERE invite_id = ? AND lease_id = ? AND state = 'confirmed' AND claimed_route_id = ? AND claimed_peer_hex = ?",
        inviteIdStr,
        leaseIdStr,
        routeIdStr,
        peerHex,
      )
      .toArray();
    if (rows.length === 0) return false;
    return now < Number(rows[0].expires_ms);
  }

  sendUnavailable(ws, dstPeer, dstRouteId) {
    this.incDebugStat("unavailable_sent", 1);
    trySend(ws, encodeUnavailable(dstPeer, dstRouteId));
  }
}
