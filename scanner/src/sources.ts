import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import type { SourceFile } from "./reachability.js";

const SKIP_DIRS = new Set(["target", "node_modules", ".git", "dist"]);
const MAX_FILES = 5000;
const MAX_BYTES = 2 * 1024 * 1024;

/** Reads every .rs file under `root` (skipping build output), with forward-slash paths relative to `root`. */
export function loadRustSources(root: string): SourceFile[] {
  const files: SourceFile[] = [];
  const walk = (dir: string, rel: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (files.length >= MAX_FILES) throw new Error(`Too many .rs files under ${root} (limit ${MAX_FILES})`);
      const abs = join(dir, entry.name);
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(abs, relPath);
      } else if (entry.isFile() && entry.name.endsWith(".rs") && statSync(abs).size <= MAX_BYTES) {
        files.push({ path: relPath, text: readFileSync(abs, "utf8") });
      }
    }
  };
  walk(root, "");
  return files;
}

function toPosix(p: string): string {
  return p.split("\\").join("/");
}

/**
 * Cargo.toml files under `root`, plus any workspace-root manifest found in the parent
 * directories (the release profile lives there, not in member crates).
 */
export function loadManifests(root: string): SourceFile[] {
  const found: SourceFile[] = [];
  const walk = (dir: string, rel: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, entry.name);
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(abs, relPath);
      } else if (entry.isFile() && entry.name === "Cargo.toml" && statSync(abs).size <= MAX_BYTES) {
        found.push({ path: relPath, text: readFileSync(abs, "utf8") });
      }
    }
  };
  walk(root, "");

  let dir = resolve(root);
  for (let i = 0; i < 6; i++) {
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
    try {
      const text = readFileSync(join(dir, "Cargo.toml"), "utf8");
      if (/^\s*\[workspace\b/m.test(text)) found.push({ path: toPosix(relative(resolve(root), join(dir, "Cargo.toml"))), text });
    } catch {
      // no manifest in this parent directory
    }
  }
  return found;
}
