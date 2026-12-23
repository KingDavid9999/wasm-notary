import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, symlinkSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Keypair } from "@stellar/stellar-sdk";
import { createServer, resolveInside, type ServerConfig } from "./mcp.js";
import { sha256Hex } from "./report.js";
import { DEFAULT_REGISTRY } from "./verify-cli.js";

const scannerRoot = fileURLToPath(new URL("..", import.meta.url));
const WASM = "c".repeat(64);
const TRUSTED = Keypair.random().publicKey();
const STRANGER = Keypair.random().publicKey();

async function connect(overrides: Partial<ServerConfig> = {}) {
  const config: ServerConfig = {
    root: scannerRoot,
    registryId: DEFAULT_REGISTRY,
    trustedAttesters: [],
    chain: { wasmHash: async () => WASM, attestation: async () => null },
    ...overrides,
  };
  const [a, b] = InMemoryTransport.createLinkedPair();
  await createServer(config).connect(a);
  const client = new Client({ name: "test", version: "1" });
  await client.connect(b);
  return client;
}

async function call(client: Client, name: string, args: Record<string, unknown>) {
  const res = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: Array<{ text: string }> };
  return { isError: res.isError === true, text: res.content[0]!.text };
}

test("scan_contract scans the vulnerable fixture and returns a hash without writing anything", async () => {
  const client = await connect();
  const r = await call(client, "scan_contract", { source_dir: "fixtures/vulnerable", wasm_hash: WASM });
  assert.equal(r.isError, false, r.text);
  const out = JSON.parse(r.text);
  assert.equal(out.report.critical, 1);
  assert.equal(out.report.reachable_high_plus, 4);
  assert.equal(out.findings.length, 8);
  assert.equal(out.written, undefined);
  assert.match(out.report.report_hash, /^[0-9a-f]{64}$/);
});

test("scan_contract refuses paths outside the root, and needs exactly one of wasm_path or wasm_hash", async () => {
  const client = await connect();
  const outside = await call(client, "scan_contract", { source_dir: "..", wasm_hash: WASM });
  assert.equal(outside.isError, true);
  assert.match(outside.text, /outside the allowed root/);
  const writeOutside = await call(client, "scan_contract", { source_dir: "fixtures/vulnerable", wasm_hash: WASM, out_dir: "../x" });
  assert.equal(writeOutside.isError, true);
  const neither = await call(client, "scan_contract", { source_dir: "fixtures/vulnerable" });
  assert.match(neither.text, /exactly one/);
});

test("scan_contract writes a verifiable report when out_dir is inside the root", async () => {
  const root = mkdtempSync(join(tmpdir(), "wn-"));
  const client = await connect({ root });
  const { mkdirSync, writeFileSync } = await import("node:fs");
  mkdirSync(join(root, "c"));
  writeFileSync(join(root, "c", "lib.rs"), "#[contractimpl]\nimpl C { pub fn f() {} }\n");
  const r = await call(client, "scan_contract", { source_dir: "c", wasm_hash: WASM, out_dir: "out" });
  assert.equal(r.isError, false, r.text);
  assert.equal(sha256Hex(readFileSync(join(root, "out", "report.full.json"))), JSON.parse(r.text).report.report_hash);
  assert.ok(existsSync(join(root, "out", "report.contract.json")));
});

test("resolveInside blocks symlinks that escape the root", (t) => {
  const root = mkdtempSync(join(tmpdir(), "wn-"));
  const elsewhere = mkdtempSync(join(tmpdir(), "wn-"));
  try {
    symlinkSync(elsewhere, join(root, "link"), "junction");
  } catch {
    return t.skip("cannot create links on this system");
  }
  assert.throws(() => resolveInside(root, "link/file"), /outside the allowed root/);
});

test("with a configured trusted list, the agent cannot trust anyone else", async () => {
  const client = await connect({ trustedAttesters: [TRUSTED] });
  const bad = await call(client, "verify_contract", { contract_id: DEFAULT_REGISTRY, attesters: [STRANGER] });
  assert.equal(bad.isError, true);
  assert.match(bad.text, /not in the configured trusted list/);
  const ok = await call(client, "verify_contract", { contract_id: DEFAULT_REGISTRY });
  assert.equal(JSON.parse(ok.text).verdict, "no_attestation");
});

test("get_attestation needs attesters and reports records", async () => {
  const none = await call(await connect(), "get_attestation", { wasm_hash: WASM });
  assert.match(none.text, /No attesters/);
  const r = await call(await connect(), "get_attestation", { wasm_hash: WASM, attesters: [TRUSTED] });
  assert.deepEqual(JSON.parse(r.text).attestations, [{ attester: TRUSTED, record: null }]);
});

test("the real stdio server starts, lists its three tools and runs a scan", async () => {
  const client = new Client({ name: "test", version: "1" });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [fileURLToPath(new URL("./mcp-main.js", import.meta.url))],
      cwd: scannerRoot,
    }),
  );
  try {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((x) => x.name).sort(), ["get_attestation", "scan_contract", "verify_contract"]);
    const r = await call(client, "scan_contract", { source_dir: "fixtures/vulnerable", wasm_hash: WASM });
    assert.equal(r.isError, false, r.text);
  } finally {
    await client.close();
  }
});
