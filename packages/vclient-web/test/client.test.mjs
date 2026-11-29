import assert from "node:assert/strict";
import { test } from "node:test";
import path from "node:path";
import {
  defaultControlFilePath,
  parseControlInfo
} from "../dist/index.js";

const token = "a".repeat(64);

test("validates a local VC control file", () => {
  assert.deepEqual(parseControlInfo({ port: 43210, token }), { port: 43210, token });
});

test("rejects malformed control file values", () => {
  assert.throws(() => parseControlInfo(null), /invalid format/i);
  assert.throws(() => parseControlInfo({ port: 0, token }), /invalid port or access key/i);
  assert.throws(() => parseControlInfo({ port: 65536, token }), /invalid port or access key/i);
  assert.throws(() => parseControlInfo({ port: 43210, token: "short" }), /invalid port or access key/i);
  assert.throws(() => parseControlInfo({ port: 43210, token: "a".repeat(64) + ";x" }), /invalid port or access key/i);
});

test("resolves the Windows VC bootstrap control file", () => {
  const result = defaultControlFilePath({ APPDATA: "C:\\Users\\Test\\AppData\\Roaming" }, "win32");
  assert.equal(result, path.win32.join("C:\\Users\\Test\\AppData\\Roaming", "VC-VPNClient", "web-control.json"));
});

test("resolves the Unix VC bootstrap control file", () => {
  const result = defaultControlFilePath({ HOME: "/home/test" }, "linux");
  assert.equal(result, path.posix.join("/home/test", ".config", "VC-VPNClient", "web-control.json"));
});
