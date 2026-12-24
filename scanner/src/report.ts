import { createHash } from "node:crypto";
import type { Finding, Severity } from "./sarif.js";
import type { ReachabilityAnalysis } from "./reachability.js";
import type { BuildInfo } from "./build.js";

export const REPORT_SCHEMA = "wasm-notary/report@0.1";

/** Mirrors the limits enforced by contracts/registry (byte lengths). */
export const MAX_RULESET_BYTES = 64;
export const MAX_URI_BYTES = 256;

export interface Counts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface FullReport {
  schema: typeof REPORT_SCHEMA;
  /** The contract the report is about. Hashed into the report so it cannot be re-used for another contract. */
  wasm_hash: string;
  ruleset: string;
  tools: string[];
  counts: Counts;
  /** Reachability of critical/high findings. */
  high_plus_reachability: { reachable: number; unreachable: number; unknown: number };
  /** How reachability was decided; absent when no source was analyzed. */
  reachability_analysis?: ReachabilityAnalysis;
  /** Present when the scanned source was compiled and produced exactly this wasm. */
  build?: Omit<BuildInfo, "wasm_hash">;
  findings: Finding[];
}

/** Matches the `Report` struct in contracts/registry (field names and order). */
export interface ContractReport {
  report_hash: string;
  ruleset: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  reachable_high_plus: number;
  report_uri: string;
}

export interface BuildInput {
  findings: Finding[];
  tools: string[];
  ruleset: string;
  wasmHash: string;
  reportUri?: string;
  analysis?: ReachabilityAnalysis;
  build?: Omit<BuildInfo, "wasm_hash">;
}

export interface BuiltReport {
  full: FullReport;
  /** Exact bytes to write to disk. sha256(canonical) === contract.report_hash. */
  canonical: string;
  contract: ContractReport;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0; // code-unit order, independent of locale
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (x, y) =>
      cmp(x.file ?? "", y.file ?? "") ||
      (x.startLine ?? 0) - (y.startLine ?? 0) ||
      cmp(x.ruleId, y.ruleId) ||
      cmp(x.message, y.message),
  );
}

/**
 * Deterministic JSON: object keys sorted, no whitespace, undefined skipped.
 * Only strings, integers, booleans, null, arrays and objects are allowed, so the
 * output is stable across machines and Node versions.
 */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error("canonicalize: non-integer numbers are not allowed");
    return String(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k])).join(",") + "}";
  }
  throw new Error(`canonicalize: unsupported value of type ${typeof value}`);
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function normalizeWasmHash(input: string): string {
  const h = input.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) throw new Error("wasm hash must be 64 hex characters (32 bytes)");
  return h;
}

function countBy(findings: Finding[]): Counts {
  const counts: Counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity as Severity] += 1;
  return counts;
}

/**
 * Fail fast on anything the contract would reject, so a bad report costs no transaction.
 * Mirrors validate() in contracts/registry/src/lib.rs.
 */
export function validateContractReport(r: ContractReport): void {
  if (!/^[0-9a-f]{64}$/.test(r.report_hash)) throw new Error("report_hash must be 64 lowercase hex characters");
  const rulesetBytes = Buffer.byteLength(r.ruleset, "utf8");
  if (rulesetBytes === 0 || rulesetBytes > MAX_RULESET_BYTES) {
    throw new Error(`ruleset must be 1-${MAX_RULESET_BYTES} bytes (got ${rulesetBytes})`);
  }
  if (Buffer.byteLength(r.report_uri, "utf8") > MAX_URI_BYTES) {
    throw new Error(`report_uri must be at most ${MAX_URI_BYTES} bytes`);
  }
  for (const k of ["critical", "high", "medium", "low", "reachable_high_plus"] as const) {
    const n = r[k];
    if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) throw new Error(`${k} must be a u32`);
  }
  if (r.reachable_high_plus > r.critical + r.high) {
    throw new Error("reachable_high_plus cannot exceed critical + high");
  }
}

export function buildReport(input: BuildInput): BuiltReport {
  const wasm_hash = normalizeWasmHash(input.wasmHash);
  const findings = sortFindings(input.findings);
  const counts = countBy(findings);

  const highPlus = findings.filter((f) => f.severity === "critical" || f.severity === "high");
  const high_plus_reachability = {
    reachable: highPlus.filter((f) => f.reachability === "reachable").length,
    unreachable: highPlus.filter((f) => f.reachability === "unreachable").length,
    unknown: highPlus.filter((f) => f.reachability === "unknown").length,
  };

  const full: FullReport = {
    schema: REPORT_SCHEMA,
    wasm_hash,
    ruleset: input.ruleset,
    tools: input.tools,
    counts,
    high_plus_reachability,
    reachability_analysis: input.analysis,
    build: input.build,
    findings,
  };

  const canonical = canonicalize(full);
  const report_hash = sha256Hex(canonical);

  // Conservative on purpose: a high/critical finding counts here unless it was PROVEN
  // unreachable. With no reachability analysis yet, that is every high/critical finding.
  const contract: ContractReport = {
    report_hash,
    ruleset: input.ruleset,
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    low: counts.low,
    reachable_high_plus: high_plus_reachability.reachable + high_plus_reachability.unknown,
    report_uri: input.reportUri ?? "",
  };
  validateContractReport(contract);

  return { full, canonical, contract };
}
