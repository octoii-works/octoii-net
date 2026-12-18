import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import WebSocket from "ws";

import {
  HEADER_CONTROL_BIND,
  HEADER_INVITE_CLAIM,
  HEADER_ROLE,
  HEADER_SCOPE,
  HEADER_TARGET,
  ROLE_CONTROL,
  ROLE_INVITE_DIALER,
  ROLE_MANAGED_LISTENER,
  ROLE_SCOPED_DIALER,
  ROLE_VALUE_DIALER,
  ROLE_VALUE_LISTENER,
  SUBPROTOCOL_CONTROL,
  SUBPROTOCOL_DATA,
  asBytes,
  bytesToHex,
  canonicalAuthTranscript,
  compareBytes,
  decodeAuthChallenge,
  decodeCtrlBound,
  decodeCtrlError,
  decodeCtrlHello,
  decodeCtrlInviteAck,
  decodeCtrlInviteClaimed,
  decodeCtrlInviteClosed,
  decodeCtrlSyncAck,
  decodeDeliver,
  decodeRegisterError,
  decodeRegistered,
  decodeUnavailable,
  encodeAuthProof,
  encodeCtrlSyncContacts,
  hashInviteClaimSecret,
} from "../src/protocol.mjs";

export const ZERO_CONTEXT = new Uint8Array(32);

export const DEFAULT_CONFIG = Object.freeze({
  authority: "localhost:9443",
  authTtlMs: 5000,
  bindTimeoutMs: 10000,
  inviteConfirmTimeoutMs: 5000,
  bufferLimitBytes: 262144,
  maxContacts: 4,
  maxOpenInvites: 2,
});

export { bytesToHex } from "../src/protocol.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(HERE, "..");

export async function generateIdentity() {
  const pair = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  );
  const publicKey = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey),
  );
  return {
    publicKey,
    publicKeyHex: bytesToHex(publicKey),
    privateKey: pair.privateKey,
  };
}

export async function signWithIdentity(identity, message) {
  return new Uint8Array(
    await crypto.subtle.sign(
      { name: "Ed25519" },
      identity.privateKey,
      message,
    ),
  );
}

export function sortPeers(peers) {
  return [...peers].sort(compareBytes);
}

export function hostRelayPath(hostHex) {
  return `/v1/hosts/${hostHex}/relay`;
}

export async function buildProofFrame({
  roleCode,
  subprotocol,
  path: reqPath,
  authority,
  identity,
  signIdentity = identity,
  claimedPeerId = identity.publicKey,
  targetHost,
  challenge,
  deadlineMs,
  context = ZERO_CONTEXT,
  transcriptOverrides = {},
}) {
  const transcript = canonicalAuthTranscript({
    path: reqPath,
    authority,
    subprotocol,
    roleCode,
    targetHost,
    challenge,
    devicePeerId: claimedPeerId,
    deadlineMs,
    context,
    ...transcriptOverrides,
  });
  const signature = await signWithIdentity(signIdentity, transcript);
  return encodeAuthProof({
    roleCode,
    devicePeerId: claimedPeerId,
    deadlineMs,
    signature,
  });
}

async function getFreePort() {
  return await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

export async function startRelay({
  hostPublicKeyHex,
  hostPublicKeys,
  config = {},
  persistPath,
  scriptName = "octoii-relay",
  enableDebugStats = true,
  localTestOnly = true,
  rawBindings = {},
}) {
  const merged = { ...DEFAULT_CONFIG, ...config };
  const hostKeysList = hostPublicKeys ?? (hostPublicKeyHex ? [hostPublicKeyHex] : []);
  const port = await getFreePort();
  const bindings = {
    HOST_PUBLIC_KEY: hostKeysList.join(","),
    AUTHORITY: merged.authority,
    AUTH_TTL_MS: String(merged.authTtlMs),
    BIND_TIMEOUT_MS: String(merged.bindTimeoutMs),
    INVITE_CONFIRM_TIMEOUT_MS: String(merged.inviteConfirmTimeoutMs),
    RECEIVER_BUFFER_LIMIT_BYTES: String(merged.bufferLimitBytes),
    MAX_CONTACTS: String(merged.maxContacts),
    MAX_OPEN_INVITES: String(merged.maxOpenInvites),
    ENABLE_DEBUG_STATS: enableDebugStats ? "1" : "0",
    ...(localTestOnly ? { LOCAL_TEST_ONLY: "1" } : {}),
    ...rawBindings,
  };

  const options = convertV4MiniflareOptions({
    name: scriptName,
    rootPath: PROJECT_ROOT,
    modules: [
      { type: "ESModule", path: "src/worker.js" },
      { type: "ESModule", path: "src/protocol.mjs" },
    ],
    compatibilityDate: "2026-12-16",
    host: "127.0.0.1",
    port,
    cf: false,
    telemetry: { enabled: false },
    unsafeDirectSockets: [{ host: "127.0.0.1", port: 0 }],
    ...(persistPath ? { resourcePersistencePath: persistPath } : {}),
    durableObjects: {
      RELAY: { className: "HostRelay", useSQLite: true },
    },
    bindings,
  });
  options.enableDevRegistry = false;
  const mf = new Miniflare(options);

  const ready = await mf.ready;
  const directUrl = await mf.unsafeGetDirectURL();
  const origin = directUrl.origin;
  const wsOrigin = `ws://${directUrl.host}`;
  const primaryHostHex = hostKeysList[0] || "";
  return {
    mf,
    port,
    ready,
    directUrl,
    origin,
    wsOrigin,
    scriptName,
    hostPublicKeyHex: primaryHostHex,
    hostPublicKeys: hostKeysList,
    config: merged,
    relayPath: primaryHostHex ? hostRelayPath(primaryHostHex) : "",
    pathForHost(hostHex) {
      return hostRelayPath(hostHex);
    },
    async stats(hostHex = primaryHostHex) {
      const response = await mf.dispatchFetch(`${origin}/__debug/stats?host=${hostHex}`);
      if (!response.ok) {
        throw new Error(`stats failed: ${response.status} ${await response.text()}`);
      }
      return await response.json();
    },
    async health() {
      const response = await mf.dispatchFetch(`${origin}/healthz`);
      return { status: response.status, body: await response.json() };
    },
    async dispose() {
      await mf.dispose();
    },
  };
}

export class WsClient {
  constructor(url, { subprotocol = SUBPROTOCOL_DATA, headers } = {}) {
    this.url = url;
    this.messages = [];
    this.waiters = [];
    this.closed = null;
    this.errors = [];
    this.open = false;
    this.upgradeHeaders = null;
    this.negotiatedProtocol = "";
    this.ws = new WebSocket(url, subprotocol, { headers });
    this.ws.on("upgrade", (res) => {
      this.upgradeHeaders = res.headers;
    });
    this.ws.on("open", () => {
      this.open = true;
      this.negotiatedProtocol = this.ws.protocol;
      this._wakeWaiters();
    });
    this.ws.on("message", (data, isBinary) => {
      const entry = { data: asBytes(data), isBinary };
      if (this.waiters.length > 0) {
        const waiter = this.waiters.shift();
        clearTimeout(waiter.timer);
        waiter.resolve(entry);
      } else {
        this.messages.push(entry);
      }
    });
    this.ws.on("close", (code, reason) => {
      this.closed = { code, reason: reason.toString() };
      this._wakeWaiters();
    });
    this.ws.on("error", (error) => {
      this.errors.push(error);
      this._wakeWaiters();
    });
  }

  _wakeWaiters() {
    while (this.waiters.length > 0) {
      const waiter = this.waiters[0];
      if (this.closed || this.errors.length > 0) {
        this.waiters.shift();
        clearTimeout(waiter.timer);
        if (this.closed) {
          waiter.reject(new Error(`socket closed before message: ${JSON.stringify(this.closed)}`));
        } else {
          waiter.reject(this.errors[0]);
        }
        continue;
      }
      if (waiter.predicate === "open" && this.open) {
        this.waiters.shift();
        clearTimeout(waiter.timer);
        waiter.resolve();
        continue;
      }
      break;
    }
  }

  async opened(timeoutMs = 3000) {
    if (this.open) return;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error("timed out waiting for websocket open"));
      }, timeoutMs);
      const onOpen = () => {
        cleanup();
        resolve();
      };
      const onClose = () => {
        cleanup();
        reject(new Error(`websocket closed before open: ${JSON.stringify(this.closed)}`));
      };
      const onError = (error) => {
        cleanup();
        reject(error);
      };
      const cleanup = () => {
        clearTimeout(timer);
        this.ws.off("open", onOpen);
        this.ws.off("close", onClose);
        this.ws.off("error", onError);
      };
      this.ws.once("open", onOpen);
      this.ws.once("close", onClose);
      this.ws.once("error", onError);
    });
  }

  nextMessage(timeoutMs = 3000) {
    if (this.messages.length > 0) return Promise.resolve(this.messages.shift());
    if (this.closed) {
      return Promise.reject(new Error(`socket already closed: ${JSON.stringify(this.closed)}`));
    }
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve,
        reject,
        predicate: "message",
        timer: setTimeout(() => {
          const index = this.waiters.indexOf(waiter);
          if (index >= 0) this.waiters.splice(index, 1);
          reject(new Error("timed out waiting for message"));
        }, timeoutMs),
      };
      this.waiters.push(waiter);
    });
  }

  async waitClosed(timeoutMs = 3000) {
    if (this.closed) return this.closed;
    const callerErr = new Error("timed out waiting for websocket close");
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        cleanup();
        reject(callerErr);
      }, timeoutMs);
      const onClose = () => {
        cleanup();
        resolve();
      };
      const cleanup = () => {
        clearTimeout(timer);
        this.ws.off("close", onClose);
      };
      this.ws.once("close", onClose);
    });
    return this.closed;
  }

  send(frame) {
    const bytes = asBytes(frame);
    this.ws.send(bytes, { binary: true });
  }

  async expectSilence(timeoutMs = 200) {
    if (this.messages.length > 0) return false;
    try {
      await this.nextMessage(timeoutMs);
      return false;
    } catch {
      return true;
    }
  }

  pause() {
    if (typeof this.ws.pause === "function") this.ws.pause();
  }

  resume() {
    if (typeof this.ws.resume === "function") this.ws.resume();
  }

  async close(code = 1000, reason = "") {
    if (this.closed) return;
    this.ws.close(code, reason);
    try {
      await this.waitClosed(1000);
    } catch {
      // Ignore close wait failures in cleanup paths.
    }
  }
}

export async function openAndReceiveChallenge(relay, {
  hostHex = relay.hostPublicKeyHex,
  subprotocol = SUBPROTOCOL_DATA,
  headers = {},
} = {}) {
  const reqPath = hostRelayPath(hostHex);
  const client = new WsClient(`${relay.wsOrigin}${reqPath}`, { subprotocol, headers });
  await client.opened();
  const msg = await client.nextMessage();
  if (msg.isBinary !== true) throw new Error("expected binary AUTH_CHALLENGE");
  const challenge = decodeAuthChallenge(msg.data);
  return { client, challenge, path: reqPath, subprotocol };
}

export async function expectRegistered(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  if (msg.isBinary !== true) throw new Error("expected binary REGISTERED");
  return decodeRegistered(msg.data);
}

export async function expectRegisterError(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  if (msg.isBinary !== true) throw new Error("expected binary REGISTER_ERROR");
  return decodeRegisterError(msg.data);
}

export async function expectDeliver(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  if (msg.isBinary !== true) throw new Error("expected binary DELIVER");
  return decodeDeliver(msg.data);
}

export async function expectUnavailable(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  if (msg.isBinary !== true) throw new Error("expected binary UNAVAILABLE");
  return decodeUnavailable(msg.data);
}

export async function expectCtrlHello(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  return decodeCtrlHello(msg.data);
}

export async function expectCtrlBound(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  return decodeCtrlBound(msg.data);
}

export async function expectCtrlSyncAck(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  return decodeCtrlSyncAck(msg.data);
}

export async function expectCtrlError(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  return decodeCtrlError(msg.data);
}

export async function expectCtrlInviteAck(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  return decodeCtrlInviteAck(msg.data);
}

export async function expectCtrlInviteClaimed(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  return decodeCtrlInviteClaimed(msg.data);
}

export async function expectCtrlInviteClosed(client, timeoutMs = 3000) {
  const msg = await client.nextMessage(timeoutMs);
  return decodeCtrlInviteClosed(msg.data);
}

export async function connectControl(relay, hostId) {
  const opened = await openAndReceiveChallenge(relay, {
    hostHex: hostId.publicKeyHex,
    subprotocol: SUBPROTOCOL_CONTROL,
    headers: {},
  });
  const proof = await buildProofFrame({
    roleCode: ROLE_CONTROL,
    subprotocol: SUBPROTOCOL_CONTROL,
    path: opened.path,
    authority: relay.config.authority,
    identity: hostId,
    targetHost: hostId.publicKey,
    challenge: opened.challenge.challenge,
    deadlineMs: opened.challenge.deadlineMs,
    context: ZERO_CONTEXT,
  });
  opened.client.send(proof);
  const hello = await expectCtrlHello(opened.client);
  return { client: opened.client, hello, challenge: opened.challenge };
}

export async function connectManagedListener(relay, hostId, bindNonce) {
  const opened = await openAndReceiveChallenge(relay, {
    hostHex: hostId.publicKeyHex,
    subprotocol: SUBPROTOCOL_DATA,
    headers: {
      [HEADER_ROLE]: ROLE_VALUE_LISTENER,
      [HEADER_CONTROL_BIND]: bytesToHex(bindNonce),
    },
  });
  const proof = await buildProofFrame({
    roleCode: ROLE_MANAGED_LISTENER,
    subprotocol: SUBPROTOCOL_DATA,
    path: opened.path,
    authority: relay.config.authority,
    identity: hostId,
    targetHost: hostId.publicKey,
    challenge: opened.challenge.challenge,
    deadlineMs: opened.challenge.deadlineMs,
    context: bindNonce,
  });
  opened.client.send(proof);
  const reg = await expectRegistered(opened.client);
  return { client: opened.client, routeId: reg.routeId, challenge: opened.challenge };
}

export async function connectManagedHost(relay, hostId) {
  const ctrl = await connectControl(relay, hostId);
  const listener = await connectManagedListener(relay, hostId, ctrl.hello.nonce);
  const bound = await expectCtrlBound(ctrl.client);
  return {
    control: ctrl.client,
    listener: listener.client,
    leaseId: bound.listenerLeaseId,
    hello: ctrl.hello,
  };
}

export async function syncContacts(controlClient, leaseId, requestId, revision, contacts) {
  const sorted = sortPeers(contacts);
  controlClient.send(encodeCtrlSyncContacts(requestId, leaseId, revision, sorted));
  return await expectCtrlSyncAck(controlClient);
}

export async function connectScopedDialer(relay, hostId, dialerId, { expectSuccess = true } = {}) {
  const opened = await openAndReceiveChallenge(relay, {
    hostHex: hostId.publicKeyHex,
    subprotocol: SUBPROTOCOL_DATA,
    headers: {
      [HEADER_ROLE]: ROLE_VALUE_DIALER,
      [HEADER_TARGET]: hostId.publicKeyHex,
    },
  });
  const scopeHeader = opened.client.upgradeHeaders?.[HEADER_SCOPE.toLowerCase()];
  if (scopeHeader !== hostId.publicKeyHex) {
    throw new Error(`expected ${HEADER_SCOPE}=${hostId.publicKeyHex}, got ${scopeHeader}`);
  }
  const proof = await buildProofFrame({
    roleCode: ROLE_SCOPED_DIALER,
    subprotocol: SUBPROTOCOL_DATA,
    path: opened.path,
    authority: relay.config.authority,
    identity: dialerId,
    targetHost: hostId.publicKey,
    challenge: opened.challenge.challenge,
    deadlineMs: opened.challenge.deadlineMs,
    context: ZERO_CONTEXT,
  });
  opened.client.send(proof);
  if (!expectSuccess) {
    return { client: opened.client, challenge: opened.challenge };
  }
  const reg = await expectRegistered(opened.client);
  return { client: opened.client, routeId: reg.routeId, challenge: opened.challenge };
}

export async function connectInviteDialer(
  relay,
  hostId,
  dialerId,
  claimSecret,
  { waitRegistered = true } = {},
) {
  const opened = await openAndReceiveChallenge(relay, {
    hostHex: hostId.publicKeyHex,
    subprotocol: SUBPROTOCOL_DATA,
    headers: {
      [HEADER_ROLE]: ROLE_VALUE_DIALER,
      [HEADER_TARGET]: hostId.publicKeyHex,
      [HEADER_INVITE_CLAIM]: bytesToHex(claimSecret),
    },
  });
  const scopeHeader = opened.client.upgradeHeaders?.[HEADER_SCOPE.toLowerCase()];
  if (scopeHeader !== hostId.publicKeyHex) {
    throw new Error(`expected ${HEADER_SCOPE}=${hostId.publicKeyHex}, got ${scopeHeader}`);
  }
  const claimHash = await hashInviteClaimSecret(claimSecret);
  const proof = await buildProofFrame({
    roleCode: ROLE_INVITE_DIALER,
    subprotocol: SUBPROTOCOL_DATA,
    path: opened.path,
    authority: relay.config.authority,
    identity: dialerId,
    targetHost: hostId.publicKey,
    challenge: opened.challenge.challenge,
    deadlineMs: opened.challenge.deadlineMs,
    context: claimHash,
  });
  opened.client.send(proof);
  if (!waitRegistered) {
    return { client: opened.client, challenge: opened.challenge };
  }
  const reg = await expectRegistered(opened.client);
  return { client: opened.client, routeId: reg.routeId, challenge: opened.challenge };
}

export async function waitForStats(relay, predicate, timeoutMs = 4000, hostHex = relay.hostPublicKeyHex) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    last = await relay.stats(hostHex);
    if (predicate(last)) return last;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`timed out waiting for stats predicate; last=${JSON.stringify(last)}`);
}
