# vclient-web

TypeScript client and command-line interface for the authenticated local web panel built into VC — VPNClient.

The package talks only to the loopback address `127.0.0.1`. It reads the port and access key from VC's local `web-control.json` file; it does not accept a remote host or send the access key to a remote service.

## Install

Download `vclient-web-0.4.2.tgz` from the VC 0.4.2 GitHub Release, then install it:

```bash
npm install --global ./vclient-web-0.4.2.tgz
```

Node.js 18.18 or newer is required. Start VC on the same computer before using the package.

## CLI

```bash
vclient-web web
vclient-web web off
vclient-web status
vclient-web connect
vclient-web disconnect
vclient-web ping
vclient-web select <server-id>
vclient-web import "vless://..."
```

`web off` disables browser access but does not close VC or stop its VPN session.

## TypeScript API

```typescript
import { VClientWebClient } from "vclient-web";

const vc = new VClientWebClient();

const state = await vc.state();
console.log(state.connection, state.current_server);

await vc.connect();
await vc.selectServer(state.servers[0].id);
await vc.ping();
await vc.disconnect();
```

Import server or subscription data:

```typescript
const result = await vc.import("vless://...");
console.log(result.message);
```

For a non-standard VC bootstrap location, pass `controlFile`:

```typescript
const vc = new VClientWebClient({
  controlFile: "D:/VC/bootstrap/web-control.json",
  timeoutMs: 5000
});
```

## Security notes

- The local access key remains in memory and is sent only in the `Authorization` header to `127.0.0.1`.
- Never publish or log the contents of `web-control.json`.
- The package does not expose a configurable remote API host.
- The API can control the current VC instance, so do not give untrusted local processes access to the control file.
