// The TLS terminator models the edge on loopback. It has no Relay implementation.
// All routing and authorization run in the Worker and SQLite Durable Objects.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { createServer } from "node:tls";
import { fileURLToPath } from "node:url";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

const root = fileURLToPath(new URL("../", import.meta.url));
const probe = resolve(process.argv[2]);
const dir = mkdtempSync(join(tmpdir(), "octoii-do-"));
const cert = join(dir, "server.crt");
const key = join(dir, "server.key");
const loopback = "127.0.0.1";
const peers = [0x61, 0x62].map((seed) => {
  const privateKey = createPrivateKey({
    format: "der", type: "pkcs8",
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]),
  });
  return createPublicKey(privateKey).export({ type: "spki", format: "der" }).subarray(-32).toString("hex");
});
const connections = new Set();
let worker, destination, edge, child, watchdog;
async function restart() {
  destination = undefined;
  for (const sock of connections) sock.destroy();
  await worker?.dispose();
  const options = convertV4MiniflareOptions({
    name: "octoii-relay", rootPath: root, host: loopback, port: 0,
    cf: false, telemetry: { enabled: false }, compatibilityDate: "2026-12-16",
    modules: readdirSync(join(root, "src")).filter(f => /\.m?js$/.test(f))
      .sort((a, b) => Number(b === "worker.js") - Number(a === "worker.js"))
      .map(f => ({ type: "ESModule", path: "src/" + f })),
    unsafeDirectSockets: [{ host: loopback, port: 0 }],
    resourcePersistencePath: join(dir, "state"),
    durableObjects: { RELAY: { className: "HostRelay", useSQLite: true } },
    bindings: {
      HOST_PUBLIC_KEY: peers.join(","), AUTHORITY: "localhost:" + edge.address().port,
      MAX_CONTACTS: "4", MAX_OPEN_INVITES: "2", LOCAL_TEST_ONLY: "1",
    },
  });
  options.enableDevRegistry = false;
  worker = new Miniflare(options);
  await worker.ready;
  destination = await worker.unsafeGetDirectURL();
  assert.equal(destination.hostname, loopback);
}

try {
  const cfg = join(dir, "test.cnf");
  writeFileSync(cfg, "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\nextendedKeyUsage=serverAuth\n");
  execFileSync("openssl", ["req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-days", "1", "-config", cfg, "-out", cert, "-keyout", key], { stdio: "pipe" });
  edge = createServer({ cert: readFileSync(cert), key: readFileSync(key), minVersion: "TLSv1.3" }, socket => {
    if (!destination) return socket.destroy();
    const local = connect({ host: loopback, port: Number(destination.port) });
    for (const conn of [local, socket]) {
      connections.add(conn);
      conn.on("error", () => conn.destroy());
      conn.once("close", () => {
        connections.delete(conn);
        local.destroy();
        socket.destroy();
      });
    }
    socket.pipe(local).pipe(socket);
  });
  edge.listen(0, loopback);
  await once(edge, "listening");
  await restart();
  const endpoint = loopback + ":" + edge.address().port;
  child = spawn(probe, [endpoint, endpoint, cert, join(dir, "approvals"), "--cloudflare"],
    { stdio: ["pipe", "pipe", "inherit"] });
  const done = once(child, "exit");
  watchdog = setTimeout(() => child.kill("SIGKILL"), 90000);
  let passes = 0, restarts = 0, marker = false;
  for await (const line of createInterface({ input: child.stdout })) {
    console.log(line);
    if (line === "CMD:RESTART_MANAGED_RELAY") {
      await restart();
      restarts++;
      if (child.exitCode === null) child.stdin.write("OK:RESTARTED\n");
    }
    if (/^PASS \d+\/10 /.test(line)) passes++;
    if (line === "PASS_ALL_F2_INVITE") marker = true;
  }
  const [code, signal] = await done;
  assert.equal(code, 0, "Zig probe failed: " + (signal || code));
  assert.equal(restarts, 3);
  assert.equal(passes, 10);
  assert.ok(marker);
  console.log("PASS: Zig SDK + local TLS + workerd + SQLite DO, 10 checks, 3 restarts, no Go Relay");
} finally {
  clearTimeout(watchdog);
  if (child && child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  for (const sock of connections) sock.destroy();
  edge?.close();
  await worker?.dispose();
  rmSync(dir, { recursive: true, force: true });
}
