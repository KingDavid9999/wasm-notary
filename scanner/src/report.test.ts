import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseSarif, type Finding } from "./sarif.js";
import {
  buildReport,
  canonicalize,
  normalizeWasmHash,
  sha256Hex,
  validateContractReport,
  type ContractReport,
} from "./report.js";

const sample = readFileSync(new URL("../fixtures/sample.sarif", import.meta.url), "utf8");
const WASM = "c36c0c4e0d9eb9710377f9e2a895d8a1932422665c41a82bddda3bc923a2065e";

function build(findings: Finding[], overrides: Partial<Parameters<typeof buildReport>[0]> = {}) {
  return buildReport({ findings, tools: ["t@1"], ruleset: "t@1+reach-0.1", wasmHash: WASM, ...overrides });
}

test("canonicalize sorts keys, drops undefined, and rejects non-integers", () => {
  assert.equal(canonicalize({ b: 1, a: [true, null, "x"], c: undefined }), '{"a":[true,null,"x"],"b":1}');
  assert.equal(canonicalize({ a: { z: 1, y: 2 } }), '{"a":{"y":2,"z":1}}');
  assert.throws(() => canonicalize({ a: 1.5 }), /non-integer/);
  assert.throws(() => canonicalize({ a: () => 1 }), /unsupported/);
});

test("report_hash is sha256 of the canonical bytes and is stable across runs", () => {
  const { findings, tools } = parseSarif(sample);
  const a = buildReport({ findings, tools, ruleset: "r", wasmHash: WASM });
  const b = buildReport({ findings, tools, ruleset: "r", wasmHash: WASM });
  assert.equal(a.contract.report_hash, sha256Hex(a.canonical));
  assert.equal(a.contract.report_hash, b.contract.report_hash);
  assert.match(a.contract.report_hash, /^[0-9a-f]{64}$/);
});

test("finding order in the input does not change the hash", () => {
  const { findings } = parseSarif(sample);
  const forward = build(findings);
  const reversed = build([...findings].reverse());
  assert.equal(forward.contract.report_hash, reversed.contract.report_hash);
});

test("the hash binds the report to its wasm hash, ruleset and findings", () => {
  const { findings } = parseSarif(sample);
  const base = build(findings).contract.report_hash;
  assert.notEqual(base, build(findings, { wasmHash: "1".repeat(64) }).contract.report_hash);
  assert.notEqual(base, build(findings, { ruleset: "other" }).contract.report_hash);
  assert.notEqual(base, build(findings.slice(1)).contract.report_hash);
});

test("counts match the findings", () => {
  const { findings } = parseSarif(sample);
  const { contract, full } = build(findings);
  assert.equal(contract.critical, 2);
  assert.equal(contract.high, 1);
  assert.equal(contract.medium, 1);
  assert.equal(contract.low, 1);
  assert.deepEqual(full.counts, { critical: 2, high: 1, medium: 1, low: 1 });
});

test("with no reachability analysis, every high/critical finding counts (conservative)", () => {
  const { findings } = parseSarif(sample);
  const { contract, full } = build(findings);
  assert.equal(contract.reachable_high_plus, 3);
  assert.deepEqual(full.high_plus_reachability, { reachable: 0, unreachable: 0, unknown: 3 });
});

test("findings proven unreachable are not counted; reachable and unknown are", () => {
  const { findings } = parseSarif(sample);
  const high = findings.filter((f) => f.severity === "critical" || f.severity === "high");
  assert.equal(high.length, 3);
  high[0]!.reachability = "unreachable";
  high[1]!.reachability = "reachable";
  // high[2] stays "unknown"
  const { contract, full } = build(findings);
  assert.equal(contract.reachable_high_plus, 2);
  assert.deepEqual(full.high_plus_reachability, { reachable: 1, unreachable: 1, unknown: 1 });
});

test("normalizeWasmHash lowercases and rejects bad input", () => {
  assert.equal(normalizeWasmHash(WASM.toUpperCase()), WASM);
  assert.throws(() => normalizeWasmHash("abc"), /64 hex/);
  assert.throws(() => normalizeWasmHash("g".repeat(64)), /64 hex/);
});

const valid: ContractReport = {
  report_hash: "a".repeat(64),
  ruleset: "r",
  critical: 1,
  high: 1,
  medium: 0,
  low: 0,
  reachable_high_plus: 2,
  report_uri: "",
};

test("validateContractReport accepts a valid report and mirrors the contract's limits", () => {
  validateContractReport(valid);
  assert.throws(() => validateContractReport({ ...valid, ruleset: "" }), /ruleset/);
  assert.throws(() => validateContractReport({ ...valid, ruleset: "x".repeat(65) }), /ruleset/);
  validateContractReport({ ...valid, ruleset: "x".repeat(64) });
  assert.throws(() => validateContractReport({ ...valid, report_uri: "x".repeat(257) }), /report_uri/);
  validateContractReport({ ...valid, report_uri: "x".repeat(256) });
  assert.throws(() => validateContractReport({ ...valid, reachable_high_plus: 3 }), /exceed/);
  assert.throws(() => validateContractReport({ ...valid, critical: -1 }), /u32/);
  assert.throws(() => validateContractReport({ ...valid, report_hash: "zz" }), /report_hash/);
});

test("ruleset length is measured in bytes, like the contract's String::len", () => {
  // 33 two-byte characters = 66 bytes > 64, even though it is only 33 characters
  assert.throws(() => validateContractReport({ ...valid, ruleset: "é".repeat(33) }), /ruleset/);
});

test("buildReport refuses a ruleset the contract would reject", () => {
  assert.throws(() => build([], { ruleset: "" }), /ruleset/);
});
