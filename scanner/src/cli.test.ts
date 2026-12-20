import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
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
