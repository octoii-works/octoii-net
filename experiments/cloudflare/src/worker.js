// Local Cloudflare Workers + SQLite Durable Object feasibility prototype.
// One Worker and one pre-provisioned Host Ed25519 public key. The Durable Object
// is addressed by the target Host public key and holds the authenticated
// connections itself. Data frames use the fixed octoii-relay.v1 layout; the
// connection authentication layer is experiment-specific and does not claim
// wire compatibility with the unmodified v0.5.0 SDK or Go Relay.

import {
  DurableObject,
} from "cloudflare:workers";

import {
  AUTH_CHALLENGE_BYTES,
  AUTH_PROOF_BYTES,
  ERROR_REASONS,
  FRAME_AUTH_CHALLENGE,
  FRAME_AUTH_PROOF,
  FRAME_DELIVER,
  FRAME_DELIVER_ACK,
  FRAME_REGISTERED,
  FRAME_SEND,
  FRAME_UNAVAILABLE,
  MAX_FRAME_BYTES,
  MAX_PAYLOAD_BYTES,
  ROLE_DIALER,
  ROLE_LISTENER,
  asBytes,
  bytesEqual,
  bytesToHex,
  canonicalAuthTranscript,
  closeCodeFor,
  decodeAuthProof,
  decodeDeliverAck,
  decodeSend,
  encodeAuthChallenge,
  encodeDeliver,
  encodeRegistered,
  encodeUnavailable,
  hexToBytes,
} from "./protocol.mjs";

const SUBPROTOCOL = "octoii-cloudflare-feasibility.v1";

const HOST_PATH = /^\/v1\/hosts\/([0-9a-f]{64})\/relay$/;

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

function parseHostPublicKey(value) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/i.test(value)) {
    throw new Error("HOST_PUBLIC_KEY must be 64 hex characters");
  }
  return {
    hex: value.toLowerCase(),
    bytes: hexToBytes(value.toLowerCase()),
  };
}

function randomBytes(length) {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

function randomIdHex(bytesLength = 16) {
  return bytesToHex(randomBytes(bytesLength));
}

function nowMs() {
  return Date.now();
}

function closeWithReason(ws, reason, detail = "") {
  const text = detail ? `${reason}:${detail}` : reason;
  try {
    ws.close(closeCodeFor(reason), text.slice(0, 120));
  } catch {
    // Socket may already be closed.
  }
}

async function verifyEd25519(publicKey, signature, message) {
  const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "Ed25519" }, key, signature, message);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") {
      return jsonResponse({
        ok: true,
        experiment: "octoii-cloudflare-feasibility",
        runtime: "workerd-local",
        frameProtocol: "octoii-relay.v1-frames",
        authProtocol: "octoii-net/cloudflare-feasibility/auth/v1",
      });
    }

    let provisioned;
    try {
      provisioned = parseHostPublicKey(env.HOST_PUBLIC_KEY);
    } catch {
      return jsonResponse({ error: "host_key_not_configured" }, 503);
    }

    if (url.pathname === "/__debug/stats") {
      if (String(env.ENABLE_DEBUG_STATS ?? "") !== "1") {
        return jsonResponse({ error: "not_found" }, 404);
      }
      const id = env.RELAY.idFromName(provisioned.hex);
      return env.RELAY.get(id).fetch(new Request("https://relay.internal/__debug/stats"));
    }

    const match = HOST_PATH.exec(url.pathname);
    if (!match) {
      return jsonResponse({ error: "wrong_target_path" }, 404);
    }
    const requestedHost = match[1].toLowerCase();
    if (requestedHost !== provisioned.hex) {
      return jsonResponse({ error: "unknown_target_host" }, 404);
    }
    if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return jsonResponse({ error: "websocket_upgrade_required" }, 426);
    }
    const protocols = (request.headers.get("Sec-WebSocket-Protocol") || "")
      .split(",")
      .map((value) => value.trim());
    if (!protocols.includes(SUBPROTOCOL)) {
      return jsonResponse({ error: "unsupported_subprotocol" }, 400);
    }

    const id = env.RELAY.idFromName(provisioned.hex);
    return env.RELAY.get(id).fetch(request);
  },
};

export class HostRelay extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
    this.host = parseHostPublicKey(env.HOST_PUBLIC_KEY);
    this.deploymentId = String(env.DEPLOYMENT_ID || "octoii-cf-feasibility-local-v1");
    this.authority = String(env.AUTHORITY || "cf-feasibility.local");
    this.protocol = String(env.PROTOCOL || "octoii-relay.v1");
    this.authTtlMs = Math.max(10, Number.parseInt(env.AUTH_TTL_MS || "5000", 10) || 5000);
    this.bufferLimit = Math.max(65536, Number.parseInt(env.RECEIVER_BUFFER_LIMIT_BYTES || "262144", 10) || 262144);
    this.instanceReady = false;
    this.instanceEpoch = 0;
    this.stats = {};
    this.initSchema();
  }

  initSchema() {
    const sql = this.ctx.storage.sql;
    sql.exec(`CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS connections (
      conn_id TEXT PRIMARY KEY,
      peer_hex TEXT NOT NULL,
      role TEXT NOT NULL,
      route_id TEXT NOT NULL,
      epoch INTEGER NOT NULL,
      state TEXT NOT NULL,
      created_ms INTEGER NOT NULL,
      closed_ms INTEGER
    )`);
    sql.exec(`CREATE TABLE IF NOT EXISTS challenges (
      challenge_hex TEXT PRIMARY KEY,
      conn_id TEXT NOT NULL,
      deadline_ms INTEGER NOT NULL,
      state TEXT NOT NULL,
      created_ms INTEGER NOT NULL
    )`);
  }

  getMeta(key) {
    const rows = this.ctx.storage.sql.exec("SELECT v FROM meta WHERE k = ?", key).toArray();
    return rows.length ? rows[0].v : null;
  }

  setMeta(key, value) {
    this.ctx.storage.sql.exec(
      "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      key,
      String(value),
    );
  }

  incMetaInt(key, delta = 1) {
    const raw = this.getMeta(key);
    const next = (raw === null ? 0 : Number.parseInt(raw, 10) || 0) + delta;
    this.setMeta(key, next);
    return next;
  }

  loadStats() {
    const rows = this.ctx.storage.sql.exec("SELECT k, v FROM meta WHERE k LIKE 'stat:%'").toArray();
    this.stats = {};
    for (const row of rows) {
      this.stats[row.k.slice(5)] = Number.parseInt(row.v, 10) || 0;
    }
  }

  bumpStat(name, delta = 1) {
    if (delta === 0) return;
    const next = (this.stats[name] || 0) + delta;
    this.stats[name] = next;
    this.setMeta(`stat:${name}`, next);
  }

  setMaxStat(name, value) {
    const current = this.stats[name] || 0;
    if (value > current) {
      this.stats[name] = value;
      this.setMeta(`stat:${name}`, value);
    }
  }

  liveWebSockets() {
    try {
      return this.ctx.getWebSockets();
    } catch {
      return [];
    }
  }

  activeAttachments() {
    const out = [];
    for (const ws of this.liveWebSockets()) {
      let attachment = null;
      try {
        attachment = ws.deserializeAttachment();
      } catch {
        attachment = null;
      }
      if (attachment && attachment.authenticated && attachment.epoch === this.instanceEpoch) {
        out.push({ ws, attachment });
      }
    }
    return out;
  }

  ensureInstance() {
    if (this.instanceReady) return;
    this.loadStats();

    const live = this.liveWebSockets();
    const persistedActive = this.ctx.storage.sql
      .exec("SELECT COUNT(*) AS c FROM connections WHERE state = 'active'")
      .toArray()[0].c;
    const existingEpochRaw = this.getMeta("epoch");
    let epoch = existingEpochRaw === null ? 0 : Number.parseInt(existingEpochRaw, 10) || 0;

    if (existingEpochRaw === null) {
      epoch = 1;
      this.setMeta("epoch", epoch);
    } else if (live.length > 0) {
      // WebSockets surviving memory eviction: keep the epoch and restore from
      // SQLite + WebSocket attachments in the hibernation handlers.
      this.bumpStat("hibernation_recoveries");
    } else {
      // Full runtime restart with persisted state but no surviving sockets:
      // fence every prior route/challenge by advancing the local epoch.
      epoch += 1;
      this.setMeta("epoch", epoch);
      const now = nowMs();
      if (persistedActive > 0) {
        this.ctx.storage.sql.exec(
          "UPDATE connections SET state = 'stale', closed_ms = ? WHERE state = 'active'",
          now,
        );
        this.bumpStat("stale_connections_fenced", persistedActive);
      }
      this.ctx.storage.sql.exec(
        "UPDATE challenges SET state = 'restart_stale' WHERE state = 'pending'",
      );
      this.bumpStat("restart_invalidations");
    }
    this.bumpStat("do_instances");
    this.instanceEpoch = epoch;
    this.instanceReady = true;
  }

  attachmentFor(ws) {
    try {
      return ws.deserializeAttachment();
    } catch {
      return null;
    }
  }

  async fetch(request) {
    this.ensureInstance();
    const url = new URL(request.url);

    if (url.pathname === "/__debug/stats") {
      const connections = this.activeAttachments().map(({ attachment }) => ({
        connId: attachment.connId,
        role: attachment.role,
        peerHex: attachment.peerHex,
        routeId: attachment.routeId,
        epoch: attachment.epoch,
        deliveredBytes: Number(attachment.deliveredBytes || 0),
        ackedBytes: Number(attachment.ackedBytes || 0),
        inFlightBytes: Number(attachment.inFlightBytes || 0),
      }));
      const dbActive = this.ctx.storage.sql
        .exec("SELECT conn_id, peer_hex, role, route_id, epoch, state FROM connections WHERE state = 'active' ORDER BY created_ms")
        .toArray();
      const challenges = this.ctx.storage.sql
        .exec("SELECT state, COUNT(*) AS c FROM challenges GROUP BY state")
        .toArray();
      return jsonResponse({
        hostHex: this.host.hex,
        epoch: this.instanceEpoch,
        config: {
          deploymentId: this.deploymentId,
          authority: this.authority,
          protocol: this.protocol,
          authTtlMs: this.authTtlMs,
          receiverBufferLimitBytes: this.bufferLimit,
        },
        stats: this.stats,
        liveConnections: connections,
        persistedActiveConnections: dbActive,
        challengeStates: Object.fromEntries(challenges.map((row) => [row.state, row.c])),
        sqliteDatabaseSize: this.ctx.storage.sql.databaseSize,
      });
    }

    if (url.pathname !== `/v1/hosts/${this.host.hex}/relay`) {
      return jsonResponse({ error: "not_found" }, 404);
    }
    if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return jsonResponse({ error: "websocket_upgrade_required" }, 426);
    }
    const protocols = (request.headers.get("Sec-WebSocket-Protocol") || "")
      .split(",")
      .map((value) => value.trim());
    if (!protocols.includes(SUBPROTOCOL)) {
      return jsonResponse({ error: "unsupported_subprotocol" }, 400);
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    const connId = randomIdHex(16);
    const challenge = randomBytes(AUTH_CHALLENGE_BYTES);
    const challengeHex = bytesToHex(challenge);
    const deadlineMs = nowMs() + this.authTtlMs;

    this.ctx.acceptWebSocket(server, [connId]);
    server.serializeAttachment({
      connId,
      authenticated: false,
      challengeHex,
      deadlineMs,
      epoch: this.instanceEpoch,
    });
    this.ctx.storage.sql.exec(
      "INSERT INTO challenges (challenge_hex, conn_id, deadline_ms, state, created_ms) VALUES (?, ?, ?, 'pending', ?)",
      challengeHex,
      connId,
      deadlineMs,
      nowMs(),
    );
    this.bumpStat("connections_opened");
    server.send(encodeAuthChallenge(challenge, deadlineMs));

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { "Sec-WebSocket-Protocol": SUBPROTOCOL },
    });
  }

  async webSocketMessage(ws, message) {
    this.ensureInstance();

    let attachment = this.attachmentFor(ws);
    if (!attachment) {
      closeWithReason(ws, ERROR_REASONS.malformed);
      this.bumpStat("rejected_malformed_attachment");
      return;
    }

    let frame;
    try {
      if (typeof message === "string") throw new RangeError("text frame");
      frame = asBytes(message);
    } catch {
      closeWithReason(ws, ERROR_REASONS.malformed);
      this.bumpStat("rejected_non_binary");
      return;
    }
    if (frame.length === 0 || frame.length > MAX_FRAME_BYTES) {
      closeWithReason(ws, ERROR_REASONS.oversize);
      this.bumpStat("rejected_frame_size");
      return;
    }

    if (!attachment.authenticated) {
      await this.handleAuthProof(ws, attachment, frame);
      return;
    }

    if (frame[0] === FRAME_AUTH_PROOF) {
      // AUTH_PROOF is valid at most once per connection/challenge.
      this.bumpStat("auth_rejected_replay");
      closeWithReason(ws, ERROR_REASONS.replay);
      return;
    }
    if (frame[0] === FRAME_DELIVER_ACK) {
      this.handleDeliverAck(ws, attachment, frame);
      return;
    }
    if (frame[0] !== FRAME_SEND) {
      closeWithReason(ws, ERROR_REASONS.wrongFrame);
      this.bumpStat("rejected_wrong_direction");
      return;
    }
    this.handleSend(ws, attachment, frame);
  }

  handleDeliverAck(ws, attachment, frame) {
    let ack;
    try {
      ack = decodeDeliverAck(frame);
    } catch {
      closeWithReason(ws, ERROR_REASONS.malformed);
      this.bumpStat("rejected_malformed_ack");
      return;
    }
    const delivered = Number(attachment.deliveredBytes || 0);
    const previousAcked = Number(attachment.ackedBytes || 0);
    const nextAcked = Math.min(delivered, Math.max(previousAcked, ack.ackedBytes));
    attachment.ackedBytes = nextAcked;
    attachment.inFlightBytes = delivered - nextAcked;
    ws.serializeAttachment(attachment);
    this.bumpStat("delivery_acks");
  }

  async handleAuthProof(ws, attachment, frame) {
    if (frame[0] !== FRAME_AUTH_PROOF) {
      closeWithReason(ws, ERROR_REASONS.preauth);
      this.bumpStat("preauth_rejected");
      return;
    }
    if (frame.length !== 106) {
      closeWithReason(ws, ERROR_REASONS.malformed);
      this.bumpStat("auth_rejected_malformed");
      return;
    }
    let proof;
    try {
      proof = decodeAuthProof(frame);
    } catch {
      closeWithReason(ws, ERROR_REASONS.malformed);
      this.bumpStat("auth_rejected_malformed");
      return;
    }

    const now = nowMs();
    if (proof.deadlineMs !== attachment.deadlineMs || now > attachment.deadlineMs) {
      this.bumpStat("auth_rejected_expired");
      closeWithReason(ws, ERROR_REASONS.expired);
      return;
    }
    if (proof.role === "listener" && !bytesEqual(proof.devicePeerId, this.host.bytes)) {
      this.bumpStat("auth_rejected_wrong_peer");
      closeWithReason(ws, ERROR_REASONS.wrongPeer);
      return;
    }

    const challengeRow = this.ctx.storage.sql
      .exec("SELECT conn_id, deadline_ms, state FROM challenges WHERE challenge_hex = ?", attachment.challengeHex)
      .toArray()[0];
    if (!challengeRow || challengeRow.conn_id !== attachment.connId) {
      this.bumpStat("auth_rejected_replay");
      closeWithReason(ws, ERROR_REASONS.replay);
      return;
    }
    if (challengeRow.state === "consumed") {
      // Second proof for an already-consumed challenge (same connection or replay).
      this.bumpStat("auth_rejected_replay");
      closeWithReason(ws, ERROR_REASONS.replay);
      return;
    }
    if (challengeRow.state !== "pending" || Number(challengeRow.deadline_ms) !== attachment.deadlineMs) {
      this.bumpStat("auth_rejected_replay");
      closeWithReason(ws, ERROR_REASONS.replay);
      return;
    }

    const transcript = canonicalAuthTranscript({
      deploymentId: this.deploymentId,
      authority: this.authority,
      protocol: this.protocol,
      role: proof.role,
      targetHost: this.host.bytes,
      challenge: hexToBytes(attachment.challengeHex),
      devicePeerId: proof.devicePeerId,
      deadlineMs: proof.deadlineMs,
    });

    let verified = false;
    try {
      verified = await verifyEd25519(proof.devicePeerId, proof.signature, transcript);
    } catch {
      verified = false;
    }
    if (!verified) {
      this.bumpStat("auth_rejected_signature");
      closeWithReason(ws, ERROR_REASONS.authFailed);
      return;
    }

    // Re-read after the async WebCrypto verification: only one proof may consume
    // the challenge, and another message may have raced the pending connection.
    attachment = this.attachmentFor(ws) || attachment;
    if (attachment.authenticated) {
      this.bumpStat("auth_rejected_replay");
      closeWithReason(ws, ERROR_REASONS.replay);
      return;
    }
    const pendingAgain = this.ctx.storage.sql
      .exec("SELECT conn_id, state FROM challenges WHERE challenge_hex = ?", attachment.challengeHex)
      .toArray()[0];
    if (!pendingAgain || pendingAgain.conn_id !== attachment.connId || pendingAgain.state !== "pending") {
      this.bumpStat("auth_rejected_replay");
      closeWithReason(ws, ERROR_REASONS.replay);
      return;
    }

    const peerHex = bytesToHex(proof.devicePeerId);
    if (proof.role === "listener") {
      const existingListener = this.activeAttachments().find(({ attachment: other }) => other.role === "listener");
      if (existingListener) {
        this.bumpStat("auth_rejected_listener_conflict");
        closeWithReason(ws, ERROR_REASONS.listenerConflict);
        return;
      }
    }

    this.ctx.storage.sql.exec(
      "UPDATE challenges SET state = 'consumed' WHERE challenge_hex = ? AND state = 'pending'",
      attachment.challengeHex,
    );
    const consumedCheck = this.ctx.storage.sql
      .exec("SELECT state FROM challenges WHERE challenge_hex = ?", attachment.challengeHex)
      .toArray()[0];
    if (!consumedCheck || consumedCheck.state !== "consumed") {
      this.bumpStat("auth_rejected_replay");
      closeWithReason(ws, ERROR_REASONS.replay);
      return;
    }

    let routeId;
    if (proof.role === "listener") {
      // Any closed or stale listener rows must not block the fresh listener.
      const liveListener = this.activeAttachments().some(({ attachment: other }) => other.role === "listener");
      if (liveListener) {
        this.bumpStat("auth_rejected_listener_conflict");
        closeWithReason(ws, ERROR_REASONS.listenerConflict);
        return;
      }
      this.ctx.storage.sql.exec(
        "UPDATE connections SET state = 'closed', closed_ms = ? WHERE state = 'active' AND role = 'listener'",
        now,
      );
      routeId = 0n;
    } else {
      const nextRaw = this.getMeta("next_route_id");
      const next = nextRaw === null ? 1n : BigInt(nextRaw);
      this.setMeta("next_route_id", (next + 1n).toString());
      routeId = next;
    }
    const routeHex = routeId.toString(16).padStart(16, "0");
    const routeDecimal = routeId.toString();

    this.ctx.storage.sql.exec(
      `INSERT INTO connections (conn_id, peer_hex, role, route_id, epoch, state, created_ms)
       VALUES (?, ?, ?, ?, ?, 'active', ?)
       ON CONFLICT(conn_id) DO UPDATE SET
         peer_hex = excluded.peer_hex,
         role = excluded.role,
         route_id = excluded.route_id,
         epoch = excluded.epoch,
         state = 'active',
         created_ms = excluded.created_ms,
         closed_ms = NULL`,
      attachment.connId,
      peerHex,
      proof.role,
      routeDecimal,
      this.instanceEpoch,
      now,
    );
    const nextAttachment = {
      connId: attachment.connId,
      authenticated: true,
      role: proof.role,
      peerHex,
      routeId: routeDecimal,
      routeHex,
      epoch: this.instanceEpoch,
      challengeHex: attachment.challengeHex,
      deadlineMs: attachment.deadlineMs,
      deliveredBytes: 0,
      ackedBytes: 0,
      inFlightBytes: 0,
    };
    ws.serializeAttachment(nextAttachment);
    this.bumpStat("auth_success");
    ws.send(encodeRegistered(routeId));
  }

  handleSend(ws, attachment, frame) {
    let send;
    try {
      send = decodeSend(frame);
    } catch {
      closeWithReason(ws, ERROR_REASONS.malformed);
      this.bumpStat("rejected_malformed_send");
      return;
    }
    const dstPeerHex = bytesToHex(send.dstPeer);
    const dstRouteId = send.dstRouteId;
    const srcPeerBytes = hexToBytes(attachment.peerHex);
    const srcRouteId = BigInt(attachment.routeId);

    let authorizedShape = false;
    if (attachment.role === "dialer") {
      authorizedShape = dstRouteId === 0n && dstPeerHex === this.host.hex;
    } else if (attachment.role === "listener") {
      authorizedShape = dstRouteId !== 0n && dstPeerHex !== this.host.hex;
    }

    let destination = null;
    if (authorizedShape) {
      for (const { ws: candidateWs, attachment: other } of this.activeAttachments()) {
        if (candidateWs === ws) continue;
        if (other.peerHex !== dstPeerHex) continue;
        if (BigInt(other.routeId) !== dstRouteId) continue;
        if (attachment.role === "dialer" && other.role !== "listener") continue;
        if (attachment.role === "listener" && other.role !== "dialer") continue;
        destination = { ws: candidateWs, attachment: other };
        break;
      }
    }

    if (!destination) {
      this.bumpStat("unavailable_frames");
      ws.send(encodeUnavailable(send.dstPeer, dstRouteId));
      return;
    }

    const deliverFrame = encodeDeliver(srcPeerBytes, srcRouteId, send.payload);
    const destAttachment = destination.attachment;
    const payloadBytes = send.payload.length;
    const inFlightBytes = Number(destAttachment.inFlightBytes || 0);
    const bufferedBefore = Number(destination.ws.bufferedAmount || 0);
    this.setMaxStat("max_in_flight_bytes", inFlightBytes);
    this.setMaxStat("max_receiver_buffered_bytes", bufferedBefore);

    // Per-receiver bounded flow control. The cumulative DELIVER_ACK credit is
    // the primary deterministic bound; bufferedAmount is an additional guard.
    const exceedsCreditWindow = inFlightBytes + payloadBytes > this.bufferLimit;
    const exceedsRuntimeBuffer = bufferedBefore + deliverFrame.length > this.bufferLimit;
    if (exceedsCreditWindow || exceedsRuntimeBuffer) {
      this.bumpStat("backpressure_rejects");
      this.bumpStat("backpressure_rejected_bytes", payloadBytes);
      this.setMaxStat("backpressure_reject_bytes", deliverFrame.length);
      ws.send(encodeUnavailable(send.dstPeer, dstRouteId));
      return;
    }

    destination.ws.send(deliverFrame);
    destAttachment.deliveredBytes = Number(destAttachment.deliveredBytes || 0) + payloadBytes;
    destAttachment.inFlightBytes = inFlightBytes + payloadBytes;
    destination.ws.serializeAttachment(destAttachment);
    const bufferedAfter = Number(destination.ws.bufferedAmount || 0);
    this.setMaxStat("max_in_flight_bytes", destAttachment.inFlightBytes);
    this.setMaxStat("max_receiver_buffered_bytes", bufferedAfter);
    this.bumpStat("forwarded_frames");
    this.bumpStat("forwarded_bytes", payloadBytes);
  }

  markClosed(ws) {
    this.ensureInstance();
    const attachment = this.attachmentFor(ws);
    if (!attachment) return;
    if (attachment.authenticated) {
      this.ctx.storage.sql.exec(
        "UPDATE connections SET state = 'closed', closed_ms = ? WHERE conn_id = ? AND state = 'active'",
        nowMs(),
        attachment.connId,
      );
      this.bumpStat("connections_closed");
    } else if (attachment.challengeHex) {
      this.ctx.storage.sql.exec(
        "UPDATE challenges SET state = 'abandoned' WHERE challenge_hex = ? AND state = 'pending'",
        attachment.challengeHex,
      );
    }
  }

  webSocketClose(ws) {
    this.markClosed(ws);
  }

  webSocketError(ws) {
    this.markClosed(ws);
  }
}
