# Octoii Net Relay for Cloudflare

Optional, experimental backend for the matching **0.6.1** Zig SDK. The standalone Go Relay on a Linux VPS remains the default. This option uses a Worker and one SQLite Durable Object per provisioned Host. Connections terminate at Cloudflare and the object forwards opaque application datagrams. No VPS or Go service participates.

## Before you deploy

Use a dedicated Worker name and a Cloudflare account that permits this workload. Review the [service agreement](https://www.cloudflare.com/terms/) and applicable service terms. Check usage limits and billing before sustained traffic. The local test suite cannot establish edge performance, account eligibility or operating costs.

Use Node.js 22.19 or newer and npm. Start from the verified Cloudflare release archive, in its extracted directory. No global Wrangler installation is required.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run check
```

The check runs a Wrangler dry run. It does not publish the Worker. The local tests use Miniflare and workerd. The full source checkout also provides `zig build exp-cloudflare-relay -Doptimize=ReleaseSafe` to test the Zig SDK over local TLS.

## Operator setup

1. In the supplied Wrangler configuration, choose an unused Worker name. Set `HOST_PUBLIC_KEY` to the Host's 64-character hexadecimal public PeerId. Keep private keys on devices. Never paste a pairing proof or an invitation into deployment settings.
2. Set `AUTHORITY` to the lowercase public DNS name with the HTTPS port, for example `my-relay.example.workers.dev:443`. Match the exact hostname clients use. For a custom domain, configure its Worker route and disable any unused public hostname. Keep preview URLs disabled. Never enable local-only test options on a hosted service.
3. Keep the SQLite binding and class name unchanged when updating the same deployment. Review the per-Host contact and invitation limits. The defaults are 128 contacts and four simultaneous invitations.
4. With the intended account selected, confirm the dry run again. Only an operator who intends to publish should authenticate and deploy.

```sh
npx wrangler login
npx wrangler whoami
npm run check
npm run deploy
```

## Connect

Choose `.backend = .cloudflare` explicitly on both the Host and every dialing device. Resolve the service name to a numeric IP address through the system resolver. Use the original DNS name as `server_name`, the configured port in `address`, and the default Relay path. The SDK selects the Host-specific WebSocket URL. Do not supply an arbitrary URL or a static peer route. The client verifies the TLS server before responding to a fresh challenge with its device key.

```zig
const relay: net.RelayConfig = .{
    .backend = .cloudflare,
    .address = resolved_address,
    .server_name = "my-relay.example.workers.dev",
};
try host.attachRelayHost(relay);
_ = try host.syncRelayContacts(1, &.{}, .{ .timeout_ms = 5000 });
```

The example starts with an empty contact set. On restart restore the application approval store instead. Synchronize it on each new listener generation. The endpoint must register and admit its pairing protocol separately. Complete application verification, persist approval, synchronize contacts, finish the pairing receipt and close the invitation before dialing the ordinary service on a fresh connection. A Relay grant alone never authorizes execution.

## Verification and recovery

- With direct UDP disabled, test an unapproved device, a single-use invitation, a fresh service connection and a second active client. Confirm that revocation affects only the selected device.
- Use the same authority on both ends. A TLS name error, unexpected protocol or failed proof must stop the connection. Never downgrade to an unauthenticated route.
- Treat listener replacement or a deployment restart as a new generation. Resubmit contacts and issue fresh invitations. Do not replay in-flight application commands.
- WebSocket traffic, including encrypted application probes, can prevent hibernation. Measure active duration, message volume, rate limits and slow-reader behavior before relying on a plan's allowance.
- Roll back clients and the Worker as a coordinated set. To return to a VPS, configure both sides explicitly for the standalone Relay and restore Host contacts from the application.
