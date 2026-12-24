/** The scan pipeline shared by the CLI and the MCP server. */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseSarif, type Finding, type Severity } from "./sarif.js";
import { buildReport, normalizeWasmHash, type BuiltReport } from "./report.js";
import { buildFromSource } from "./build.js";
import { analyzeReachability } from "./reachability.js";
import { loadManifests, loadRustSources } from "./sources.js";
import { BUILTIN_RULESET, BUILTIN_TOOL, runBuiltinRules } from "./rules.js";

export interface ScanOptions {
  /** Rust source root. Required for built-in checks; enables reachability. */
  sourceDir?: string;
  sarifPath?: string;
  /** Run the built-in checks (the `scan` command). */
  builtin: boolean;
  /** Required unless `build` is set; with `build` it is the hash the source must produce. */
  wasmHash?: string;
  /** Compile the source and refuse if it does not produce `wasmHash`. */
  build?: boolean;
  ruleset?: string;
  uri?: string;
  stripPrefix?: string;
  overrides?: Record<string, Severity>;
}

export function buildScan(o: ScanOptions): BuiltReport {
  const overrides = o.overrides ?? {};
  let findings: Finding[] = [];
  const tools: string[] = [];

  if (o.sarifPath) {
    const parsed = parseSarif(readFileSync(o.sarifPath, "utf8"), { severityOverrides: overrides, stripPrefix: o.stripPrefix });
    findings = parsed.findings;
    tools.push(...parsed.tools);
  }

  let analysis;
  if (o.sourceDir) {
    const sources = loadRustSources(o.sourceDir);
    if (sources.length === 0) throw new Error(`No .rs files found under ${o.sourceDir}`);
    if (o.builtin) {
      const own = runBuiltinRules({ sources, manifests: loadManifests(o.sourceDir) }).map((f) =>
        overrides[f.ruleId] ? { ...f, severity: overrides[f.ruleId] as Severity } : f,
      );
      findings = [...own, ...findings];
      tools.unshift(BUILTIN_TOOL);
    }
    ({ findings, analysis } = analyzeReachability(findings, sources));
  }

  let wasmHash = o.wasmHash === undefined ? undefined : normalizeWasmHash(o.wasmHash);
  let build;
  if (o.build) {
    if (!o.sourceDir) throw new Error("--build needs --source");
    const { wasm_hash, ...info } = buildFromSource(o.sourceDir);
    if (wasmHash !== undefined && wasmHash !== wasm_hash) {
      throw new Error(
        `Refusing: this source builds to ${wasm_hash}, not ${wasmHash}. Either it is not the deployed code, or your rustc or Stellar CLI version differs.`,
      );
    }
    wasmHash = wasm_hash;
    build = info;
  }
  if (wasmHash === undefined) throw new Error("A wasm hash is required");

  const ruleset = o.ruleset ?? `${BUILTIN_RULESET}+reach-0.1${build ? "+build" : ""}${o.sarifPath ? "+sarif" : ""}`;
  return buildReport({ findings, tools, ruleset, wasmHash, reportUri: o.uri, analysis, build });
}

export function writeReport(built: BuiltReport, outDir: string): { full: string; contract: string } {
  mkdirSync(outDir, { recursive: true });
  const full = join(outDir, "report.full.json");
  const contract = join(outDir, "report.contract.json");
  // Write the canonical string exactly: no trailing newline, so sha256(file) === report_hash.
  writeFileSync(full, built.canonical, "utf8");
  writeFileSync(contract, JSON.stringify(built.contract, null, 2) + "\n", "utf8");
  return { full, contract };
}
