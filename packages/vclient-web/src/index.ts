import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";

export type ConnectionState = "disconnected" | "connecting" | "connected";

export interface ControlInfo {
  port: number;
  token: string;
}

export interface VClientServer {
  id: string;
  name: string;
  protocol: string;
  endpoint: string;
  selected: boolean;
  ping: string;
}

export interface VClientState {
  connection: ConnectionState;
  connection_label: string;
  current_server: string | null;
  mode: string;
  servers: VClientServer[];
}

export interface ApiResult {
  ok?: boolean;
  state?: string;
  message?: string;
}

export interface VClientWebOptions {
  controlFile?: string;
  timeoutMs?: number;
}

export class VClientWebError extends Error {
  readonly status: number | undefined;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "VClientWebError";
    this.status = status;
  }
}

/** Resolves the VC bootstrap control file without exposing its contents. */
export function defaultControlFilePath(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform
): string {
  if (platform === "win32") {
    const appData = env.APPDATA;
    if (!appData) {
      throw new VClientWebError("APPDATA is not available; pass controlFile explicitly.");
    }
    return path.win32.join(appData, "VC-VPNClient", "web-control.json");
  }

  const home = env.HOME;
  if (!home) {
    throw new VClientWebError("HOME is not available; pass controlFile explicitly.");
  }
  return path.posix.join(home, ".config", "VC-VPNClient", "web-control.json");
}

/** Validates the control file shape before using its local port and bearer token. */
export function parseControlInfo(value: unknown): ControlInfo {
  if (typeof value !== "object" || value === null) {
    throw new VClientWebError("The VC control file has an invalid format.");
  }

  const data = value as Record<string, unknown>;
  if (
    typeof data.port !== "number" ||
    !Number.isInteger(data.port) ||
    data.port < 1 ||
    data.port > 65535 ||
    typeof data.token !== "string" ||
    !/^[a-f0-9]{64}$/i.test(data.token)
  ) {
    throw new VClientWebError("The VC control file has an invalid port or access key.");
  }

  return { port: data.port, token: data.token };
}

async function readControlInfo(controlFile: string): Promise<ControlInfo> {
  let contents: string;
  try {
    contents = await readFile(controlFile, "utf8");
  } catch {
    throw new VClientWebError(
      "VC is not running or its web control file is unavailable. Open VC and enable the local web panel."
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(contents);
  } catch {
    throw new VClientWebError("The VC web control file is corrupted.");
  }
  return parseControlInfo(parsed);
}

export class VClientWebClient {
  private readonly controlFile: string;
  private readonly timeoutMs: number;

  constructor(options: VClientWebOptions = {}) {
    this.controlFile = options.controlFile ?? defaultControlFilePath();
    this.timeoutMs = options.timeoutMs ?? 5000;
    if (!Number.isInteger(this.timeoutMs) || this.timeoutMs < 250 || this.timeoutMs > 30000) {
      throw new RangeError("timeoutMs must be an integer between 250 and 30000.");
    }
  }

  /** Returns a typed snapshot of the VPN connection and configured servers. */
  async state(): Promise<VClientState> {
    return this.request<VClientState>("GET", "/api/state");
  }

  /** Requests a VPN connection using the selected VC server. */
  async connect(): Promise<ApiResult> {
    return this.request<ApiResult>("POST", "/api/connect", {});
  }

  /** Disconnects the current VPN session. */
  async disconnect(): Promise<ApiResult> {
    return this.request<ApiResult>("POST", "/api/disconnect", {});
  }

  /** Starts a latency check for the configured servers. */
  async ping(): Promise<ApiResult> {
    return this.request<ApiResult>("POST", "/api/ping", {});
  }

  /** Selects a server by the stable server ID returned by state(). */
  async selectServer(id: string): Promise<ApiResult> {
    if (!id.trim() || id.length > 128 || /[\u0000-\u001f]/.test(id)) {
      throw new TypeError("Server ID must contain between 1 and 128 printable characters.");
    }
    return this.request<ApiResult>("POST", "/api/select", { id });
  }

  /** Imports server links or a subscription payload through VC's QR/import endpoint. */
  async import(text: string): Promise<ApiResult> {
    if (!text.trim() || Buffer.byteLength(text, "utf8") > 8192) {
      throw new RangeError("Import text must contain 1 to 8192 UTF-8 bytes.");
    }
    return this.request<ApiResult>("POST", "/api/import", text, "text/plain; charset=utf-8");
  }

  /** Enables browser access to the already-running VC local panel. */
  async enableWebPanel(): Promise<ApiResult> {
    return this.request<ApiResult>("POST", "/__control/web/start", {});
  }

  /** Disables browser access without terminating the VC application. */
  async disableWebPanel(): Promise<ApiResult> {
    return this.request<ApiResult>("POST", "/__control/web/off", {});
  }

  /** Opens the VC panel in the operating system's default browser. */
  async openWebPanel(): Promise<void> {
    await this.enableWebPanel();
    const info = await this.credentials();
    const url = `http://127.0.0.1:${info.port}/#token=${info.token}`;
    await openExternalUrl(url);
  }

  private async credentials(): Promise<ControlInfo> {
    return readControlInfo(this.controlFile);
  }

  private async request<T>(
    method: "GET" | "POST",
    endpoint: string,
    body?: unknown,
    contentType = "application/json"
  ): Promise<T> {
    const info = await this.credentials();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${info.token}`
      };
      if (body !== undefined) {
        headers["Content-Type"] = contentType;
      }

      const request: RequestInit = {
        method,
        headers,
        signal: controller.signal
      };
      if (body !== undefined) {
        request.body = contentType.startsWith("text/") ? String(body) : JSON.stringify(body) ?? "";
      }
      const response = await fetch(`http://127.0.0.1:${info.port}${endpoint}`, request);

      const raw = await response.text();
      let payload: unknown = {};
      if (raw) {
        try {
          payload = JSON.parse(raw);
        } catch {
          payload = { error: "VC returned an invalid response." };
        }
      }

      if (!response.ok) {
        const message =
          typeof payload === "object" &&
          payload !== null &&
          "error" in payload &&
          typeof payload.error === "string"
            ? payload.error
            : `VC request failed with HTTP ${response.status}.`;
        throw new VClientWebError(message, response.status);
      }

      return payload as T;
    } catch (error) {
      if (error instanceof VClientWebError) {
        throw error;
      }
      if (error instanceof Error && error.name === "AbortError") {
        throw new VClientWebError("VC did not respond before the request timed out.");
      }
      throw new VClientWebError("Could not reach the VC local web panel. Check that VC is running.");
    } finally {
      clearTimeout(timeout);
    }
  }
}

async function openExternalUrl(url: string): Promise<void> {
  const command = process.platform === "win32" ? "explorer.exe" : process.platform === "darwin" ? "open" : "xdg-open";
  await new Promise<void>((resolve, reject) => {
    const child = spawn(command, [url], {
      detached: true,
      stdio: "ignore",
      windowsHide: true
    });
    child.once("error", reject);
    child.once("spawn", () => {
      child.unref();
      resolve();
    });
  });
}
