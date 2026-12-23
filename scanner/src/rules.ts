/**
 * Built-in checks. Zero install, runs anywhere Node runs.
 *
 * These are HEURISTICS over a token-level view of the source plus the name-based call
 * graph from reachability.ts. They are meant to catch common, mechanical mistakes, not to
 * prove anything. Expect false positives (e.g. auth done through a mechanism the check
 * does not know) and false negatives (e.g. storage handles passed around by variable).
 * For deeper analysis, feed a real analyzer's SARIF output to the same pipeline.
 *
 * Rules:
 *   wn/unprotected-upgrade      critical  a contract upgrade call reachable from an entry point with no require_auth
 *   wn/missing-auth             high      entry point writes storage with no require_auth in it or anything it references
 *   wn/reinitializable          high      initialize-style entry point writes storage with no existence check
 *   wn/ttl-not-extended         medium    persistent storage written with no extend_ttl in the function or what it references
 *   wn/overflow-checks-disabled medium    release profile does not enable overflow-checks
 *   wn/panic-in-contract-code   low       unwrap/expect/panic!/todo!/unimplemented! in non-test code
 */

import type { Finding, Severity } from "./sarif.js";
import { buildCallGraph, closureOf, type CallGraph, type FnInfo, type SourceFile, type Tok } from "./reachability.js";

export const BUILTIN_TOOL = "wasm-notary-builtin@0.1";
export const BUILTIN_RULESET = "wn-builtin-0.1";

const AUTH_NAMES = ["require_auth", "require_auth_for_args"];
/** SDK 30 deprecates the first name in favour of the second; both replace the contract code. */
const UPGRADE_CALLS = ["update_current_contract_wasm", "update_current_contract"];
const INIT_NAMES = new Set(["initialize", "initialise", "init", "setup"]);

function hasIdent(toks: Tok[], names: string[]): boolean {
  return toks.some((t) => t.k === "id" && names.includes(t.s));
}

function methodCalls(toks: Tok[], names: string[]): Tok[] {
  const out: Tok[] = [];
  for (let i = 1; i < toks.length - 1; i++) {
    const t = toks[i]!;
    if (t.k === "id" && names.includes(t.s) && toks[i - 1]!.s === "." && toks[i + 1]!.s === "(") out.push(t);
  }
  return out;
}

function anyCalls(toks: Tok[], names: string[]): Tok[] {
  const out: Tok[] = [];
  for (let i = 0; i < toks.length - 1; i++) {
    const t = toks[i]!;
    if (t.k === "id" && names.includes(t.s) && toks[i + 1]!.s === "(") out.push(t);
  }
  return out;
}

function macroCalls(toks: Tok[], names: string[]): Tok[] {
  const out: Tok[] = [];
  for (let i = 0; i < toks.length - 1; i++) {
    const t = toks[i]!;
    if (t.k === "id" && names.includes(t.s) && toks[i + 1]!.s === "!") out.push(t);
  }
  return out;
}

const writesStorage = (f: FnInfo): boolean => hasIdent(f.body, ["storage"]) && methodCalls(f.body, ["set", "remove"]).length > 0;
const hasAuth = (fns: FnInfo[]): boolean => fns.some((f) => hasIdent(f.body, AUTH_NAMES));

class Collector {
  readonly findings: Finding[] = [];
  private readonly seen = new Set<string>();

  add(ruleId: string, severity: Severity, file: string, line: number, message: string): void {
    const key = `${ruleId}|${file}|${line}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.findings.push({ ruleId, severity, message, file, startLine: line, reachability: "unknown" });
  }
}

function checkEntryPoints(graph: CallGraph, out: Collector): void {
  for (const entry of graph.entryPoints) {
    if (entry.name === "__constructor") continue; // runs once at deployment, not callable afterwards
    const closure = closureOf(graph, entry);
    const authed = hasAuth(closure);

    if (!authed) {
      for (const f of closure) {
        for (const tok of anyCalls(f.body, UPGRADE_CALLS)) {
          out.add(
            "wn/unprotected-upgrade",
            "critical",
            f.file,
            tok.line,
            `A contract upgrade call is reachable from entry point ${entry.qualified} without any require_auth call`,
          );
        }
      }
    }

    const writes = closure.some(writesStorage);
    if (writes && !authed) {
      out.add(
        "wn/missing-auth",
        "high",
        entry.file,
        entry.nameLine,
        `Entry point ${entry.qualified} writes contract storage, but no require_auth call was found in it or in the functions it references`,
      );
    }

    if (INIT_NAMES.has(entry.name) && writes) {
      const guarded = closure.some((f) => methodCalls(f.body, ["has", "get"]).length > 0);
      if (!guarded) {
        out.add(
          "wn/reinitializable",
          "high",
          entry.file,
          entry.nameLine,
          `${entry.qualified} writes storage with no check that the contract was already initialized, so it may be callable again`,
        );
      }
    }
  }
}

function checkFunctions(graph: CallGraph, out: Collector): void {
  for (const f of graph.functions) {
    if (f.isTest) continue;

    for (const tok of methodCalls(f.body, ["unwrap", "expect"])) {
      out.add(
        "wn/panic-in-contract-code",
        "low",
        f.file,
        tok.line,
        `\`${tok.s}\` traps the contract on failure; prefer returning an error or panic_with_error!`,
      );
    }
    for (const tok of macroCalls(f.body, ["panic", "todo", "unimplemented"])) {
      out.add(
        "wn/panic-in-contract-code",
        "low",
        f.file,
        tok.line,
        `\`${tok.s}!\` traps the contract with no error code; prefer panic_with_error!`,
      );
    }

    if (hasIdent(f.body, ["persistent"])) {
      const sets = methodCalls(f.body, ["set"]);
      if (sets.length > 0 && !closureOf(graph, f).some((g) => hasIdent(g.body, ["extend_ttl"]))) {
        for (const tok of sets) {
          out.add(
            "wn/ttl-not-extended",
            "medium",
            f.file,
            tok.line,
            `Persistent storage is written in ${f.qualified} but extend_ttl is never called in it or what it references; the entry can expire`,
          );
        }
      }
    }
  }
}

function lineOfMatch(text: string, re: RegExp): number | undefined {
  const idx = text.split(/\r?\n/).findIndex((l) => re.test(l));
  return idx >= 0 ? idx + 1 : undefined;
}

function releaseProfileHasOverflowChecks(text: string): boolean {
  if (/^\s*profile\.release\.overflow-checks\s*=\s*true\b/m.test(text)) return true;
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => /^\s*\[profile\.release\]\s*(#.*)?$/.test(l));
  if (start < 0) return false;
  for (let i = start + 1; i < lines.length; i++) {
    if (/^\s*\[/.test(lines[i]!)) break;
    if (/^\s*overflow-checks\s*=\s*true\b/.test(lines[i]!)) return true;
  }
  return false;
}

/** Cargo.toml files: only the ones whose release profile applies (workspace roots / profile owners). */
function checkManifests(manifests: SourceFile[], out: Collector): void {
  const owns = (m: SourceFile) =>
    /^\s*\[workspace\b/m.test(m.text) || /^\s*\[profile\.release\]/m.test(m.text) || /^\s*profile\.release\./m.test(m.text);
  const candidates = manifests.filter(owns);

  if (candidates.length > 0) {
    for (const m of candidates) {
      if (releaseProfileHasOverflowChecks(m.text)) continue;
      const line = lineOfMatch(m.text, /^\s*\[profile\.release\]/) ?? lineOfMatch(m.text, /^\s*\[workspace\b/) ?? 1;
      out.add(
        "wn/overflow-checks-disabled",
        "medium",
        m.path,
        line,
        "The release profile does not set overflow-checks = true, so integer overflow wraps silently in the deployed contract",
      );
    }
    return;
  }

  const crates = manifests.filter((m) => /^\s*\[package\]/m.test(m.text)).sort((a, b) => a.path.length - b.path.length);
  const root = crates[0];
  if (root) {
    out.add(
      "wn/overflow-checks-disabled",
      "medium",
      root.path,
      1,
      "No [profile.release] with overflow-checks = true was found. If this crate is part of a workspace, set it in the workspace root manifest",
    );
  }
}

export interface BuiltinInput {
  sources: SourceFile[];
  manifests: SourceFile[];
}

export function runBuiltinRules(input: BuiltinInput): Finding[] {
  const graph = buildCallGraph(input.sources);
  const out = new Collector();
  checkEntryPoints(graph, out);
  checkFunctions(graph, out);
  checkManifests(input.manifests, out);
  return out.findings;
}

