#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Severity } from "./sarif.js";
import { sha256Hex, type BuiltReport } from "./report.js";
import { buildScan, writeReport } from "./scan.js";
import { BUILTIN_RULESET } from "./rules.js";

const USAGE = `wasm-notary scanner

Usage:
  node dist/cli.js scan   --source <dir> (--wasm <file.wasm> | --wasm-hash <64-hex>) [options]
  node dist/cli.js report --sarif <file> (--wasm <file.wasm> | --wasm-hash <64-hex>) --ruleset <name> [options]

scan    runs the built-in checks and the reachability analysis on a contract's Rust source
        (nothing to install). Add --sarif to include another tool's findings.
report  turns a tool's SARIF file into a report; add --source to get reachability.
verify  checks a deployed contract against the on-chain registry (node dist/cli.js verify --help).

Options:
  --source <dir>          Rust source root (required for scan; enables reachability for report)
  --build                 compile --source and refuse unless it produces the given wasm hash
                          (needs Rust and Stellar CLI; compiling runs build scripts and macros)
  --sarif <file>          SARIF 2.1.0 results from another analyzer (required for report)
  --wasm <file>           the compiled contract; its SHA-256 is the wasm hash
  --wasm-hash <hex>       the wasm hash directly (64 hex characters)
  --ruleset <name>        label stored on-chain, max 64 bytes (default for scan: ${BUILTIN_RULESET}+reach-0.1)
  --out-dir <dir>         where to write the outputs (default: .)
  --uri <report_uri>      where the full report will be published (default: empty)
  --strip-prefix <path>   remove this prefix from SARIF file paths (reproducible hashes across machines)
  --override <rule=sev>   force a severity for a rule id; repeatable (critical|high|medium|low)

Writes:
  report.full.json        the full report, byte-for-byte what was hashed (sha256 = report_hash)
  report.contract.json    the Report struct for the registry's attest function
`;

const SEVERITIES = new Set(["critical", "high", "medium", "low"]);
const MAX_LISTED = 25;

function parseArgs(argv: string[]): { command: string; flags: Map<string, string[]> } {
  const [command = "", ...rest] = argv;
  const flags = new Map<string, string[]>();
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] as string;
    if (!arg.startsWith("--")) throw new Error(`Unexpected argument: ${arg}`);
    if (arg === "--build") {
      flags.set(arg, ["true"]);
      continue;
    }
    const value = rest[i + 1];
    if (value === undefined || value.startsWith("--")) throw new Error(`Missing value for ${arg}`);
    const list = flags.get(arg) ?? [];
    list.push(value);
    flags.set(arg, list);
    i++;
  }
  return { command, flags };
}

function one(flags: Map<string, string[]>, name: string, required: true): string;
function one(flags: Map<string, string[]>, name: string, required: false): string | undefined;
function one(flags: Map<string, string[]>, name: string, required: boolean): string | undefined;
function one(flags: Map<string, string[]>, name: string, required: boolean): string | undefined {
  const v = flags.get(name);
  if (!v || v.length === 0) {
    if (required) throw new Error(`Missing required option ${name}`);
    return undefined;
  }
  if (v.length > 1) throw new Error(`Option ${name} given more than once`);
  return v[0];
}

function resolveWasmHash(flags: Map<string, string[]>): string {
  const file = one(flags, "--wasm", false);
  const hex = one(flags, "--wasm-hash", false);
  if (file && hex) throw new Error("Give either --wasm or --wasm-hash, not both");
  if (file) return sha256Hex(readFileSync(file));
  if (hex) return hex;
  throw new Error("Missing required option --wasm-hash (or --wasm <file>)");
}

function parseOverrides(flags: Map<string, string[]>): Record<string, Severity> {
  const overrides: Record<string, Severity> = {};
  for (const o of flags.get("--override") ?? []) {
    const [rule, sev] = o.split("=");
    if (!rule || !sev || !SEVERITIES.has(sev)) throw new Error(`Bad --override "${o}" (use rule=critical|high|medium|low)`);
    overrides[rule] = sev as Severity;
  }
  return overrides;
}

function emit(built: BuiltReport, outDir: string): void {
  writeReport(built, outDir);

  const c = built.contract;
  const full = built.full;
  console.log(`Findings: critical=${c.critical} high=${c.high} medium=${c.medium} low=${c.low}`);
  console.log(`High/critical not proven unreachable: ${c.reachable_high_plus}`);
  if (full.reachability_analysis) {
    const r = full.high_plus_reachability;
    console.log(
      `Reachability (high/critical): ${r.reachable} reachable, ${r.unreachable} unreachable, ${r.unknown} unknown; ` +
        `${full.reachability_analysis.entry_points.length} entry points in ${full.reachability_analysis.files_analyzed} files`,
    );
  }
  if (full.findings.length > 0) {
    console.log("");
    for (const f of full.findings.slice(0, MAX_LISTED)) {
      const where = f.file ? `${f.file}${f.startLine ? `:${f.startLine}` : ""}` : "(no location)";
      console.log(`  [${f.severity}] ${f.ruleId} ${where} - ${f.reachability}`);
    }
    if (full.findings.length > MAX_LISTED) console.log(`  ... and ${full.findings.length - MAX_LISTED} more (see report.full.json)`);
    console.log("");
  }
  console.log(`report_hash: ${c.report_hash}`);
  console.log(`wasm_hash:   ${full.wasm_hash}`);
  console.log(`Wrote ${join(outDir, "report.full.json")} and ${join(outDir, "report.contract.json")}`);
  console.log(
    `\nAttest with:\n  stellar contract invoke --id <registry-contract-id> --source <identity> --network testnet -- attest ` +
      `--attester <identity> --wasm_hash ${full.wasm_hash} --report-file-path ${join(outDir, "report.contract.json")}`,
  );
}

function run(argv: string[]): number {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    console.log(USAGE);
    return 0;
  }
  const { command, flags } = parseArgs(argv);
  if (command !== "report" && command !== "scan") throw new Error(`Unknown command: ${command}`);

  const sarifPath = one(flags, "--sarif", command === "report");
  const sourceDir = one(flags, "--source", command === "scan");
  if (command === "report") one(flags, "--ruleset", true); // report needs an explicit label
  const build = flags.has("--build");
  // With --build the source decides the hash; a given hash becomes the value it must match.
  const wasmHash = build && !flags.has("--wasm") && !flags.has("--wasm-hash") ? undefined : resolveWasmHash(flags);
  const outDir = one(flags, "--out-dir", false) ?? ".";
  const uri = one(flags, "--uri", false);
  const stripPrefix = one(flags, "--strip-prefix", false);
  const overrides = parseOverrides(flags);

  const built = buildScan({
    sourceDir,
    sarifPath,
    builtin: command === "scan",
    wasmHash,
    build,
    ruleset: one(flags, "--ruleset", false),
    uri,
    stripPrefix,
    overrides,
  });
  emit(built, outDir);
  return 0;
}

try {
  const argv = process.argv.slice(2);
  // verify is loaded on demand so scan and report never load the Stellar SDK.
  process.exitCode = argv[0] === "verify" ? await (await import("./verify-cli.js")).runVerify(argv.slice(1)) : run(argv);
} catch (err) {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
}
