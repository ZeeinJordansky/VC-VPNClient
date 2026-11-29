#!/usr/bin/env node

import process from "node:process";
import { VClientWebClient, VClientWebError } from "./index.js";

function printHelp(): void {
  process.stdout.write(
    [
      "vclient-web — VC VPNClient local web API",
      "",
      "Usage:",
      "  vclient-web web [off]",
      "  vclient-web status",
      "  vclient-web connect",
      "  vclient-web disconnect",
      "  vclient-web ping",
      "  vclient-web select <server-id>",
      "  vclient-web import <links-or-subscription-text>",
      "",
      "The VC desktop application must be running. The CLI reads its local",
      "control file and sends authenticated requests to 127.0.0.1 only.",
      ""
    ].join("\n")
  );
}

async function main(args: string[]): Promise<void> {
  const [command, ...parameters] = args;
  if (!command || command === "help" || command === "--help" || command === "-h") {
    printHelp();
    return;
  }

  const client = new VClientWebClient();
  switch (command) {
    case "web": {
      if (parameters.length === 0) {
        await client.openWebPanel();
        process.stdout.write("VC web panel opened in the default browser.\n");
        return;
      }
      if (parameters.length === 1 && parameters[0] === "off") {
        const result = await client.disableWebPanel();
        process.stdout.write(`${result.message ?? "VC web panel disabled."}\n`);
        return;
      }
      throw new Error("Usage: vclient-web web [off]");
    }
    case "status": {
      const state = await client.state();
      process.stdout.write(`${JSON.stringify(state, null, 2)}\n`);
      return;
    }
    case "connect": {
      await client.connect();
      process.stdout.write("VPN connection requested.\n");
      return;
    }
    case "disconnect": {
      await client.disconnect();
      process.stdout.write("VPN disconnect requested.\n");
      return;
    }
    case "ping": {
      await client.ping();
      process.stdout.write("Server latency check requested.\n");
      return;
    }
    case "select": {
      const id = parameters[0];
      if (!id || parameters.length !== 1) {
        throw new Error("Usage: vclient-web select <server-id>");
      }
      await client.selectServer(id);
      process.stdout.write("Server selection requested.\n");
      return;
    }
    case "import": {
      const text = parameters.join(" ");
      if (!text) {
        throw new Error("Usage: vclient-web import <links-or-subscription-text>");
      }
      const result = await client.import(text);
      process.stdout.write(`${result.message ?? "Import requested."}\n`);
      return;
    }
    default:
      throw new Error(`Unknown command: ${command}`);
  }
}

main(process.argv.slice(2)).catch((error: unknown) => {
  const message = error instanceof VClientWebError || error instanceof Error ? error.message : "Unexpected error.";
  process.stderr.write(`vclient-web: ${message}\n`);
  process.exitCode = 1;
});
