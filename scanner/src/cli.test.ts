import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

const cli = fileURLToPath(new URL("./cli.js", import.meta.url));
const sarif = fileURLToPath(new URL("../fixtures/sample.sarif", import.meta.url));
const notSarif = fileURLToPath(new URL("../fixtures/not-sarif.json", import.meta.url));
const WASM = "c36c0c4e0d9eb9710377f9e2a895d8a1932422665c41a82bddda3bc923a2065e";

function runCli(args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
}

test("report command writes outputs whose hash anyone can re-check", () => {
  const out = mkdtempSync(join(tmpdir(), "wn-"));
  const stdout = execFileSync(
    process.execPath,
    [cli, "report", "--sarif", sarif, "--wasm-hash", WASM, "--ruleset", "example-analyzer@0.0.1", "--out-dir", out, "--uri", "ipfs://example"],
    { encoding: "utf8" },
  );

  const contract = JSON.parse(readFileSync(join(out, "report.contract.json"), "utf8"));
  const fullBytes = readFileSync(join(out, "report.full.json"));

  // sha256 of the file on disk is exactly the on-chain report_hash
  assert.equal(createHash("sha256").update(fullBytes).digest("hex"), contract.report_hash);
  assert.deepEqual(Object.keys(contract), [
    "report_hash",
    "ruleset",
    "critical",
    "high",
    "medium",
    "low",
    "reachable_high_plus",
    "report_uri",
  ]);
  assert.equal(contract.critical, 2);
  assert.equal(contract.report_uri, "ipfs://example");

  const full = JSON.parse(fullBytes.toString("utf8"));
  assert.equal(full.wasm_hash, WASM);
  assert.equal(full.schema, "wasm-notary/report@0.1");

  assert.match(stdout, new RegExp(contract.report_hash));
  assert.match(stdout, /stellar contract invoke/);
});

test("--source marks findings reachable or unreachable, and unreachable ones drop out of reachable_high_plus", () => {
  const out = mkdtempSync(join(tmpdir(), "wn-"));
  const reach = fileURLToPath(new URL("../fixtures/reach.sarif", import.meta.url));
  const source = fileURLToPath(new URL("../fixtures/contract", import.meta.url));
  const stdout = execFileSync(
    process.execPath,
    [cli, "report", "--sarif", reach, "--wasm-hash", WASM, "--ruleset", "r", "--out-dir", out, "--source", source],
    { encoding: "utf8" },
  );
  const contract = JSON.parse(readFileSync(join(out, "report.contract.json"), "utf8"));
  assert.equal(contract.critical, 2);
  assert.equal(contract.high, 1);
  assert.equal(contract.reachable_high_plus, 2); // the dead-code critical finding is excluded

  const full = JSON.parse(readFileSync(join(out, "report.full.json"), "utf8"));
  assert.deepEqual(full.high_plus_reachability, { reachable: 2, unreachable: 1, unknown: 0 });
  assert.deepEqual(full.reachability_analysis.entry_points, ["Vault::set_admin", "Vault::withdraw"]);
  const notes = full.findings.map((f: { startLine: number; reachabilityNote: string }) => [f.startLine, f.reachabilityNote]);
  assert.deepEqual(notes, [
    [14, "entry point Vault::withdraw"],
    [19, "call path: set_admin -> store_admin"],
    [23, "not referenced from any #[contractimpl] entry point"],
  ]);
  assert.match(stdout, /2 reachable, 1 unreachable, 0 unknown/);

  // still verifiable: sha256(file) is the on-chain report_hash
  assert.equal(createHash("sha256").update(readFileSync(join(out, "report.full.json"))).digest("hex"), contract.report_hash);
});

test("--source with no .rs files is an error", () => {
  const empty = mkdtempSync(join(tmpdir(), "wn-"));
  const r = runCli(["report", "--sarif", sarif, "--wasm-hash", WASM, "--ruleset", "r", "--source", empty]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /No \.rs files found/);
});

test("severity override changes the counts", () => {
  const out = mkdtempSync(join(tmpdir(), "wn-"));
  const r = runCli(["report", "--sarif", sarif, "--wasm-hash", WASM, "--ruleset", "r", "--out-dir", out, "--override", "unprotected-admin=low"]);
  assert.equal(r.status, 0, r.stderr);
  const contract = JSON.parse(readFileSync(join(out, "report.contract.json"), "utf8"));
  assert.equal(contract.critical, 0);
  assert.equal(contract.low, 3);
});

test("fails with a clear message on bad input", () => {
  const cases: Array<[string[], RegExp]> = [
    [["report", "--sarif", notSarif, "--wasm-hash", WASM, "--ruleset", "r"], /Unsupported SARIF version/],
    [["report", "--sarif", sarif, "--wasm-hash", "abc", "--ruleset", "r"], /64 hex/],
    [["report", "--sarif", sarif, "--wasm-hash", WASM], /Missing required option --ruleset/],
    [["report", "--sarif", sarif, "--wasm-hash", WASM, "--ruleset", "r", "--override", "x=bogus"], /Bad --override/],
    [["nope"], /Unknown command/],
  ];
  for (const [args, pattern] of cases) {
    const r = runCli(args);
    assert.equal(r.status, 1, `expected failure for: ${args.join(" ")}`);
    assert.match(r.stderr, pattern);
  }
});

test("--help prints usage and exits 0", () => {
  const r = runCli(["--help"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Usage:/);
});

// ---- scan command -----------------------------------------------------------

const vulnerable = fileURLToPath(new URL("../fixtures/vulnerable", import.meta.url));
const registry = fileURLToPath(new URL("../../contracts/registry", import.meta.url));

function readJson(path: string) {
  return JSON.parse(readFileSync(path, "utf8"));
}

test("scan: built-in checks plus reachability on the vulnerable fixture", () => {
  const out = mkdtempSync(join(tmpdir(), "wn-"));
  const r = runCli(["scan", "--source", vulnerable, "--wasm-hash", WASM, "--out-dir", out]);
  assert.equal(r.status, 0, r.stderr);

  const contract = readJson(join(out, "report.contract.json"));
  assert.equal(contract.ruleset, "wn-builtin-0.1+reach-0.1");
  assert.equal(contract.critical, 1);
  assert.equal(contract.high, 3);
  assert.equal(contract.medium, 2);
  assert.equal(contract.low, 2);
  assert.equal(contract.reachable_high_plus, 4);

  const full = readJson(join(out, "report.full.json"));
  assert.deepEqual(full.tools, ["wasm-notary-builtin@0.1"]);
  assert.deepEqual(full.high_plus_reachability, { reachable: 4, unreachable: 0, unknown: 0 });
  assert.equal(createHash("sha256").update(readFileSync(join(out, "report.full.json"))).digest("hex"), contract.report_hash);

  assert.match(r.stdout, /\[critical\] wn\/unprotected-upgrade src\/lib\.rs:20 - reachable/);
  assert.match(r.stdout, /\[low\] wn\/panic-in-contract-code src\/lib\.rs:35 - unreachable/);
});

test("scan: the registry contract itself comes back clean", () => {
  const out = mkdtempSync(join(tmpdir(), "wn-"));
  const r = runCli(["scan", "--source", registry, "--wasm-hash", WASM, "--out-dir", out]);
  assert.equal(r.status, 0, r.stderr);
  const contract = readJson(join(out, "report.contract.json"));
  assert.deepEqual([contract.critical, contract.high, contract.medium, contract.low, contract.reachable_high_plus], [0, 0, 0, 0, 0]);
  const full = readJson(join(out, "report.full.json"));
  assert.deepEqual(full.reachability_analysis.entry_points, [
    "AttestationRegistry::attest",
    "AttestationRegistry::bump",
    "AttestationRegistry::get",
  ]);
});

test("scan: --wasm hashes the file, and giving both --wasm and --wasm-hash is an error", () => {
  const out = mkdtempSync(join(tmpdir(), "wn-"));
  const wasmFile = join(out, "c.wasm");
  const bytes = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]);
  writeFileSync(wasmFile, bytes);

  const r = runCli(["scan", "--source", registry, "--wasm", wasmFile, "--out-dir", out]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(readJson(join(out, "report.full.json")).wasm_hash, createHash("sha256").update(bytes).digest("hex"));

  const both = runCli(["scan", "--source", registry, "--wasm", wasmFile, "--wasm-hash", WASM]);
  assert.equal(both.status, 1);
  assert.match(both.stderr, /either --wasm or --wasm-hash/);
});

test("scan: --source is required, and --override applies to built-in rules", () => {
  const missing = runCli(["scan", "--wasm-hash", WASM]);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /Missing required option --source/);

  const out = mkdtempSync(join(tmpdir(), "wn-"));
  const r = runCli(["scan", "--source", vulnerable, "--wasm-hash", WASM, "--out-dir", out, "--override", "wn/panic-in-contract-code=medium"]);
  assert.equal(r.status, 0, r.stderr);
  const contract = readJson(join(out, "report.contract.json"));
  assert.equal(contract.low, 0);
  assert.equal(contract.medium, 4);
});

test("scan: --sarif adds another tool's findings to the built-in ones", () => {
  const out = mkdtempSync(join(tmpdir(), "wn-"));
  const reach = fileURLToPath(new URL("../fixtures/reach.sarif", import.meta.url));
  const r = runCli(["scan", "--source", vulnerable, "--sarif", reach, "--wasm-hash", WASM, "--out-dir", out]);
  assert.equal(r.status, 0, r.stderr);
  const full = readJson(join(out, "report.full.json"));
  assert.deepEqual(full.tools, ["wasm-notary-builtin@0.1", "example-analyzer@0.0.1"]);
  assert.equal(full.findings.length, 8 + 3);
  assert.equal(readJson(join(out, "report.contract.json")).ruleset, "wn-builtin-0.1+reach-0.1+sarif");
});
