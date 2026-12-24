/**
 * Ties a report to a wasm: build the scanned source ourselves and hash the result.
 *
 * A build is only meaningful if everything compiled from this project was also scanned,
 * so we refuse when local code comes from outside the source directory, or could be
 * generated or pulled in where the scanner does not look. Third-party crates are not scanned.
 *
 * WARNING: compiling runs build scripts and proc macros. Only build source you would run.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { sha256Hex } from "./report.js";
import { tokenize } from "./reachability.js";
import { loadRustSources } from "./sources.js";

export type Runner = (tool: "cargo" | "stellar" | "rustc", args: string[]) => string;

export interface BuildInfo {
  wasm_hash: string;
  /** Hash of the scanned .rs files, the crate manifest, and the workspace manifest and lockfile. */
  source_sha256: string;
  rustc: string;
  stellar_cli: string;
}

export const defaultRunner: Runner = (tool, args) => {
  const override = process.env[`${tool.toUpperCase()}_BIN`];
  const bin = override || tool;
  const [cmd, argv] = bin.endsWith(".mjs") ? [process.execPath, [bin, ...args]] : [bin, args];
  const r = spawnSync(cmd, argv, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (r.error) throw new Error(`Could not run ${tool}: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`${tool} ${args.join(" ")} failed:\n${r.stderr}`);
  return r.stdout;
};

interface Metadata {
  workspace_root: string;
  packages: Array<{ id: string; source: string | null; manifest_path: string; targets: Array<{ kind: string[]; src_path: string }> }>;
  resolve: { nodes: Array<{ id: string; deps: Array<{ pkg: string; dep_kinds: Array<{ kind: string | null }> }> }> };
}

function inside(dir: string, path: string): boolean {
  const rel = relative(dir, realpathSync(path));
  return rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel);
}

function checkLocalCode(meta: Metadata, dir: string): void {
  const root = meta.packages.find((p) => realpathSync(dirname(p.manifest_path)) === dir);
  if (!root) throw new Error("The source directory must be the contract crate itself (the folder with its Cargo.toml)");

  const seen = new Set([root.id]);
  const queue = [root.id];
  while (queue.length) {
    const id = queue.pop()!;
    for (const dep of meta.resolve.nodes.find((n) => n.id === id)?.deps ?? []) {
      if (dep.dep_kinds.every((k) => k.kind === "dev") || seen.has(dep.pkg)) continue;
      seen.add(dep.pkg);
      queue.push(dep.pkg);
    }
  }

  for (const pkg of meta.packages.filter((p) => seen.has(p.id) && p.source === null)) {
    if (!inside(dir, pkg.manifest_path)) {
      throw new Error(`Refusing: local dependency outside the scanned source: ${pkg.manifest_path}`);
    }
    for (const t of pkg.targets) {
      if (t.kind.includes("custom-build")) throw new Error("Refusing: a local build script can generate code that was never scanned");
      if (t.kind.some((k) => k.endsWith("lib")) && !inside(dir, t.src_path)) {
        throw new Error(`Refusing: library source is outside the scanned source: ${t.src_path}`);
      }
    }
  }
}

function checkPulledInCode(dir: string): void {
  for (const file of loadRustSources(dir)) {
    const toks = tokenize(file.text);
    for (let i = 0; i < toks.length - 2; i++) {
      const [a, b, c] = [toks[i]!.s, toks[i + 1]!.s, toks[i + 2]!.s];
      if (a === "include" && b === "!") throw new Error(`Refusing: include! in ${file.path} can compile code that was not scanned`);
      if (a === "#" && b === "[" && c === "path") throw new Error(`Refusing: #[path] in ${file.path} can compile code that was not scanned`);
    }
  }
  // Folders the scanner skips must not hide modules.
  const walk = (folder: string, skipped: boolean): void => {
    for (const e of readdirSync(folder, { withFileTypes: true })) {
      if (e.isDirectory()) {
        if (folder === dir && e.name === "target") continue;
        walk(join(folder, e.name), skipped || ["target", "node_modules", ".git", "dist"].includes(e.name));
      } else if ((skipped || e.isSymbolicLink()) && e.name.endsWith(".rs")) {
        throw new Error(`Refusing: ${join(folder, e.name)} would be compiled or linked but not scanned`);
      }
    }
  };
  walk(dir, false);
}

function sourceHash(dir: string, workspaceRoot: string): string {
  const files = loadRustSources(dir).map((f) => [f.path, f.text] as const);
  const extra = [
    ["Cargo.toml", join(dir, "Cargo.toml")],
    ["workspace:Cargo.toml", join(workspaceRoot, "Cargo.toml")],
    ["workspace:Cargo.lock", join(workspaceRoot, "Cargo.lock")],
  ] as const;
  for (const [name, path] of extra) files.push([name, readFileSync(path, "utf8")]);
  // Line endings are normalized so a Windows checkout hashes like a Linux one.
  const lines = files.map(([name, text]) => `${name} ${sha256Hex(text.replace(/\r\n/g, "\n"))}`).sort();
  return sha256Hex(lines.join("\n"));
}

export function buildFromSource(sourceDir: string, run: Runner = defaultRunner): BuildInfo {
  const dir = realpathSync(sourceDir);
  const manifest = join(dir, "Cargo.toml");
  const meta = JSON.parse(run("cargo", ["metadata", "--format-version", "1", "--manifest-path", manifest])) as Metadata;
  checkLocalCode(meta, dir);
  checkPulledInCode(dir);

  const out = mkdtempSync(join(tmpdir(), "wn-build-"));
  try {
    run("stellar", ["contract", "build", "--manifest-path", manifest, "--out-dir", out]);
    const wasms = readdirSync(out).filter((f) => f.endsWith(".wasm"));
    if (wasms.length !== 1) throw new Error(`Expected the build to produce one .wasm file, got ${wasms.length}`);
    return {
      wasm_hash: sha256Hex(readFileSync(join(out, wasms[0]!))),
      source_sha256: sourceHash(dir, meta.workspace_root),
      rustc: run("rustc", ["--version"]).split("\n")[0]!.trim(),
      stellar_cli: run("stellar", ["--version"]).split("\n")[0]!.trim(),
    };
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}
