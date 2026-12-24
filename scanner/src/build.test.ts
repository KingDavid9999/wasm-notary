import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildFromSource, type Runner } from "./build.js";
import { sha256Hex } from "./report.js";

const WASM_BYTES = Buffer.from("\0asm-test");

function project(lib = "pub fn f() {}\n") {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "wn-proj-")));
  const dir = join(root, "contracts", "c");
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(root, "Cargo.toml"), "[workspace]\n");
  writeFileSync(join(root, "Cargo.lock"), "version = 4\n");
  writeFileSync(join(dir, "Cargo.toml"), '[package]\nname = "c"\n');
  writeFileSync(join(dir, "src", "lib.rs"), lib);
  return { root, dir };
}

type Pkg = { id: string; source: string | null; manifest_path: string; targets: Array<{ kind: string[]; src_path: string }> };

function runner(root: string, dir: string, extra: { pkgs?: Pkg[]; kind?: string | null; targets?: Pkg["targets"] } = {}): Runner {
  const main: Pkg = {
    id: "c",
    source: null,
    manifest_path: join(dir, "Cargo.toml"),
    targets: extra.targets ?? [{ kind: ["cdylib"], src_path: join(dir, "src", "lib.rs") }],
  };
  const deps = (extra.pkgs ?? []).map((p) => ({ pkg: p.id, dep_kinds: [{ kind: extra.kind ?? null }] }));
  return (tool, args) => {
    if (tool === "cargo") {
      return JSON.stringify({ workspace_root: root, packages: [main, ...(extra.pkgs ?? [])], resolve: { nodes: [{ id: "c", deps }] } });
    }
    if (tool === "rustc") return "rustc 1.0.0\n";
    if (args[0] === "--version") return "stellar 30.0.0\n";
    writeFileSync(join(args[args.indexOf("--out-dir") + 1]!, "c.wasm"), WASM_BYTES);
    return "";
  };
}

function outsidePackage(root: string): Pkg {
  const other = join(root, "contracts", "other");
  mkdirSync(other, { recursive: true });
  writeFileSync(join(other, "Cargo.toml"), "");
  return { id: "o", source: null, manifest_path: join(other, "Cargo.toml"), targets: [] };
}

test("builds the source and reports the wasm hash, source hash and toolchain", () => {
  const { root, dir } = project();
  const info = buildFromSource(dir, runner(root, dir));
  assert.equal(info.wasm_hash, sha256Hex(WASM_BYTES));
  assert.match(info.source_sha256, /^[0-9a-f]{64}$/);
  assert.equal(info.rustc, "rustc 1.0.0");
  assert.equal(info.stellar_cli, "stellar 30.0.0");
});

test("source hash ignores line-ending style but not content", () => {
  const hash = (lib: string) => {
    const { root, dir } = project(lib);
    return buildFromSource(dir, runner(root, dir)).source_sha256;
  };
  assert.equal(hash("fn a() {}\nfn b() {}\n"), hash("fn a() {}\r\nfn b() {}\r\n"));
  assert.notEqual(hash("fn a() {}\n"), hash("fn z() {}\n"));
});

test("refuses local code from outside the scanned folder, but allows dev-dependencies", () => {
  const { root, dir } = project();
  const pkg = outsidePackage(root);
  assert.throws(() => buildFromSource(dir, runner(root, dir, { pkgs: [pkg] })), /outside the scanned source/);
  assert.ok(buildFromSource(dir, runner(root, dir, { pkgs: [pkg], kind: "dev" })));
});

test("refuses a build script and a library path that leaves the folder", () => {
  const { root, dir } = project();
  const script = [{ kind: ["custom-build"], src_path: join(dir, "build.rs") }];
  assert.throws(() => buildFromSource(dir, runner(root, dir, { targets: script })), /build script/);
  writeFileSync(join(root, "elsewhere.rs"), "");
  const outside = [{ kind: ["cdylib"], src_path: join(root, "elsewhere.rs") }];
  assert.throws(() => buildFromSource(dir, runner(root, dir, { targets: outside })), /library source is outside/);
});

test("refuses include!, #[path] and modules hidden in folders the scanner skips", () => {
  for (const [lib, pattern] of [
    ['include!("../../x.rs");\n', /include!/],
    ['#[path = "../../x.rs"]\nmod x;\n', /#\[path\]/],
  ] as const) {
    const { root, dir } = project(lib);
    assert.throws(() => buildFromSource(dir, runner(root, dir)), pattern);
  }
  const { root, dir } = project("mod dist;\n");
  mkdirSync(join(dir, "src", "dist"));
  writeFileSync(join(dir, "src", "dist", "mod.rs"), "pub fn hidden() {}\n");
  assert.throws(() => buildFromSource(dir, runner(root, dir)), /not scanned/);
});

test("the source folder must be the contract crate itself", () => {
  const { root, dir } = project();
  assert.throws(() => buildFromSource(root, runner(root, dir)), /contract crate itself|no such file/i);
});
