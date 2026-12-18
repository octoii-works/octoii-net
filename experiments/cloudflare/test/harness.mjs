import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import WebSocket from "ws";

import {
  ROLE_DIALER,
  ROLE_LISTENER,
  asBytes,
  bytesToHex,
  canonicalAuthTranscript,
  decodeAuthChallenge,
  decodeDeliver,
  decodeRegistered,
  decodeUnavailable,
  encodeAuthProof,
  encodeSend,
} from "../src/protocol.mjs";

export const SUBPROTOCOL = "octoii-cloudflare-feasibility.v1";
export const DEFAULT_CONFIG = Object.freeze({
  deploymentId: "octoii-cf-feasibility-local-v1",
  authority: "cf-feasibility.local",
  protocol: "octoii-relay.v1",
  authTtlMs: 5000,
  bufferLimitBytes: 262144,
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

export async function buildProofFrame({
  role,
  identity,
  signIdentity = identity,
  claimedPeerId = identity.publicKey,
  targetHost,
  challenge,
  deadlineMs,
  config = DEFAULT_CONFIG,
  transcriptOverrides = {},
}) {
  const transcript = canonicalAuthTranscript({
    deploymentId: config.deploymentId,
    authority: config.authority,
    protocol: config.protocol,
    role,
    targetHost,
    challenge,
    devicePeerId: claimedPeerId,
    deadlineMs,
    ...transcriptOverrides,
  });
  const signature = await signWithIdentity(signIdentity, transcript);
  return encodeAuthProof({
    role,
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

export function sockAddrToWsUrl(host) {
  return `ws://${host}`;
}

export async function startRelay({
  hostPublicKeyHex,
  config = DEFAULT_CONFIG,
  persistPath,
  scriptName = "octoii-cloudflare-feasibility",
  enableDebugStats = true,
}) {
  const port = await getFreePort();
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
    telemetry: { enabled: false },
    unsafeDirectSockets: [{ host: "127.0.0.1", port: 0 }],
    ...(persistPath ? { resourcePersistencePath: persistPath } : {}),
    durableObjects: {
      RELAY: { className: "HostRelay", useSQLite: true },
    },
    bindings: {
      HOST_PUBLIC_KEY: hostPublicKeyHex,
      DEPLOYMENT_ID: config.deploymentId,
      AUTHORITY: config.authority,
      PROTOCOL: config.protocol,
      AUTH_TTL_MS: String(config.authTtlMs),
      RECEIVER_BUFFER_LIMIT_BYTES: String(config.bufferLimitBytes),
      ENABLE_DEBUG_STATS: enableDebugStats ? "1" : "0",
    },
  });
  options.enableDevRegistry = false;
  const mf = new Miniflare(options);

  const ready = await mf.ready;
  const directUrl = await mf.unsafeGetDirectURL();
  const origin = directUrl.origin;
  const wsOrigin = `ws://${directUrl.host}`;
  const proxyOrigin = `http://127.0.0.1:${port}`;
  return {
    mf,
    port,
    ready,
    directUrl,
    origin,
    proxyOrigin,
    wsOrigin,
    scriptName,
    hostPublicKeyHex,
    config,
    relayPath: `/v1/hosts/${hostPublicKeyHex}/relay`,
    async stats() {
      const response = await mf.dispatchFetch(`${origin}/__debug/stats`);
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
  constructor(url, { subprotocol = SUBPROTOCOL, headers } = {}) {
    this.url = url;
    this.messages = [];
    this.waiters = [];
    this.closed = null;
    this.errors = [];
    this.open = false;
    this.ws = new WebSocket(url, subprotocol, { headers });
    this.ws.on("open", () => {
      this.open = true;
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
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error("timed out waiting for websocket close"));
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

export async function connectWebSocket(relay, identity, { role, proofBuilder, headers } = {}) {
  const client = new WsClient(`${relay.wsOrigin}${relay.relayPath}`, { headers });
  await client.opened();
  const challengeMsg = await client.nextMessage();
  if (challengeMsg.isBinary !== true) {
    throw new Error("expected binary AUTH_CHALLENGE");
  }
  const challenge = decodeAuthChallenge(challengeMsg.data);
  return { client, challenge, role, identity, proofBuilder };
}

export async function authenticate(client, {
  role,
  identity,
  targetHost,
  challenge,
  config,
  signIdentity,
  claimedPeerId,
  transcriptOverrides,
}) {
  const proof = await buildProofFrame({
    role,
    identity,
    signIdentity,
    claimedPeerId,
    targetHost,
    challenge: challenge.challenge,
    deadlineMs: challenge.deadlineMs,
    config,
    transcriptOverrides,
  });
  client.send(proof);
  return proof;
}

export async function connectAuthenticated(relay, hostPublicKey, {
  identity,
  role,
}) {
  const { client, challenge } = await connectWebSocket(relay, identity, { role });
  await authenticate(client, {
    role,
    identity,
    targetHost: hostPublicKey,
    challenge,
    config: relay.config,
  });
  const { routeId } = await expectRegistered(client);
  return { client, challenge, routeId };
}

export async function waitForStats(relay, predicate, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    last = await relay.stats();
    if (predicate(last)) return last;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`timed out waiting for stats: ${JSON.stringify(last)}`);
}

export async function expectRegistered(client) {
  const message = await client.nextMessage();
  if (!message.isBinary) throw new Error("expected binary REGISTERED");
  const registered = decodeRegistered(message.data);
  return registered;
}

export async function expectDeliver(client) {
  const message = await client.nextMessage();
  if (!message.isBinary) throw new Error("expected binary DELIVER");
  return decodeDeliver(message.data);
}

export async function expectUnavailable(client) {
  const message = await client.nextMessage();
  if (!message.isBinary) throw new Error("expected binary PEER_UNAVAILABLE");
  return decodeUnavailable(message.data);
}

export const HEX_HOST_A = "a".repeat(64);
export const HEX_HOST_B = "b".repeat(64);

// Placeholder host key kept only for schema tests; real tests generate keys.
export const ROLE_CODES = Object.freeze({
  listener: ROLE_LISTENER,
  dialer: ROLE_DIALER,
});
