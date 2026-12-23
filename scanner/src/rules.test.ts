import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { analyzeReachability, type SourceFile } from "./reachability.js";
import { runBuiltinRules } from "./rules.js";
import { loadManifests, loadRustSources } from "./sources.js";

const GOOD_MANIFEST: SourceFile = {
  path: "Cargo.toml",
  text: "[workspace]\nmembers = []\n\n[profile.release]\noverflow-checks = true\n",
};

function scan(code: string, manifests: SourceFile[] = [GOOD_MANIFEST]) {
  return runBuiltinRules({ sources: [{ path: "src/lib.rs", text: code }], manifests });
}

function rules(code: string, manifests?: SourceFile[]): string[] {
  return scan(code, manifests)
    .map((f) => f.ruleId)
    .sort();
}

function lineOf(text: string, needle: string): number {
  const idx = text.split("\n").findIndex((l) => l.includes(needle));
  assert.ok(idx >= 0, `needle not found: ${needle}`);
  return idx + 1;
}

const wrap = (body: string) => `#[contractimpl]\nimpl C {\n${body}\n}\n`;

// ---- missing auth -------------------------------------------------------

test("missing-auth: an entry point that writes storage with no require_auth is flagged", () => {
  const code = wrap(`    pub fn set_value(env: Env, v: u32) {
        env.storage().instance().set(&KEY, &v);
    }`);
  const f = scan(code).filter((x) => x.ruleId === "wn/missing-auth");
  assert.equal(f.length, 1);
  assert.equal(f[0]!.severity, "high");
  assert.equal(f[0]!.startLine, lineOf(code, "pub fn set_value"));
  assert.match(f[0]!.message, /C::set_value/);
});

test("missing-auth: require_auth in the function, or in something it calls, clears it", () => {
  assert.deepEqual(
    rules(wrap(`    pub fn set_value(env: Env, who: Address, v: u32) {
        who.require_auth();
        env.storage().instance().set(&KEY, &v);
    }`)),
    [],
  );
  assert.deepEqual(
    rules(
      wrap(`    pub fn set_value(env: Env, who: Address, v: u32) {
        check(&who);
        env.storage().instance().set(&KEY, &v);
    }`) + `\nfn check(who: &Address) { who.require_auth(); }\n`,
    ),
    [],
  );
});

test("missing-auth: read-only entry points and non-contract code are not flagged", () => {
  assert.deepEqual(rules(wrap(`    pub fn get(env: Env) -> u32 { env.storage().instance().get(&KEY).unwrap_or(0) }`)), []);
  assert.deepEqual(rules(`fn helper(env: &Env) { env.storage().instance().set(&KEY, &1); }\n`), []);
});

test("missing-auth: __constructor is exempt because it only runs at deployment", () => {
  assert.deepEqual(
    rules(wrap(`    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&ADMIN, &admin);
    }`)),
    [],
  );
});

test("missing-auth: a write that happens in a helper is still attributed to the entry point", () => {
  const code = wrap(`    pub fn bump(env: Env) { do_write(&env); }`) + `\nfn do_write(env: &Env) { env.storage().instance().set(&K, &1); }\n`;
  const f = scan(code).filter((x) => x.ruleId === "wn/missing-auth");
  assert.equal(f.length, 1);
  assert.equal(f[0]!.startLine, lineOf(code, "pub fn bump"));
});

// ---- upgrade ------------------------------------------------------------

test("unprotected-upgrade: update_current_contract_wasm with no auth is critical, at the call line", () => {
  const code = wrap(`    pub fn upgrade(env: Env, hash: BytesN<32>) {
        env.deployer().update_current_contract_wasm(hash);
    }`);
  const f = scan(code).filter((x) => x.ruleId === "wn/unprotected-upgrade");
  assert.equal(f.length, 1);
  assert.equal(f[0]!.severity, "critical");
  assert.equal(f[0]!.startLine, lineOf(code, "update_current_contract_wasm"));
});

test("unprotected-upgrade: found through a helper, and cleared by require_auth anywhere on the path", () => {
  const viaHelper =
    wrap(`    pub fn upgrade(env: Env, hash: BytesN<32>) { do_upgrade(&env, hash); }`) +
    `\nfn do_upgrade(env: &Env, hash: BytesN<32>) {\n    env.deployer().update_current_contract_wasm(hash);\n}\n`;
  const f = scan(viaHelper).filter((x) => x.ruleId === "wn/unprotected-upgrade");
  assert.equal(f.length, 1);
  assert.equal(f[0]!.startLine, lineOf(viaHelper, "update_current_contract_wasm"));
  assert.match(f[0]!.message, /C::upgrade/);

  const guarded = wrap(`    pub fn upgrade(env: Env, admin: Address, hash: BytesN<32>) {
        admin.require_auth();
        env.deployer().update_current_contract_wasm(hash);
    }`);
  assert.deepEqual(rules(guarded), []);
});

test("unprotected-upgrade: also catches SDK 30's update_current_contract", () => {
  const code = wrap(`    pub fn upgrade(env: Env, hash: BytesN<32>) {
        env.deployer().update_current_contract(ContractExecutable::Wasm(hash));
    }`);
  assert.deepEqual(rules(code), ["wn/unprotected-upgrade"]);
});

// ---- re-initialization ----------------------------------------------------

test("reinitializable: initialize that writes storage with no existence check is flagged", () => {
  const code = wrap(`    pub fn initialize(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&ADMIN, &admin);
    }`);
  assert.deepEqual(rules(code), ["wn/reinitializable"]); // auth does not matter for this rule
});

test("reinitializable: a has() or get() check anywhere in the call path counts as a guard", () => {
  assert.deepEqual(
    rules(
      wrap(`    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&ADMIN) { panic_with_error!(&env, Error::Already); }
        admin.require_auth();
        env.storage().instance().set(&ADMIN, &admin);
    }`),
    ),
    [],
  );
});

// ---- panics ---------------------------------------------------------------

test("panic-in-contract-code: unwrap, expect, panic!, todo! and unimplemented! are low severity", () => {
  const code = `fn a(x: Option<u32>) -> u32 {
    let y = x.unwrap();
    let z = x.expect("boom");
    if y > z { panic!("no"); }
    todo!();
    unimplemented!();
}
`;
  const f = scan(code).filter((x) => x.ruleId === "wn/panic-in-contract-code");
  assert.equal(f.length, 5);
  assert.ok(f.every((x) => x.severity === "low"));
});

test("panic-in-contract-code: unwrap_or, panic_with_error! and test code are not flagged", () => {
  assert.deepEqual(rules(`fn a(x: Option<u32>) -> u32 { x.unwrap_or(0) }\nfn b(e: &Env) { panic_with_error!(e, Error::X); }\n`), []);
  assert.deepEqual(rules(`#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { Some(1).unwrap(); }\n}\n`), []);
});

test("findings are not duplicated when a line is covered by nested functions", () => {
  const code = `fn outer() {\n    fn inner() { None::<u32>.unwrap(); }\n    inner();\n}\n`;
  assert.equal(scan(code).filter((x) => x.ruleId === "wn/panic-in-contract-code").length, 1);
});

// ---- TTL ------------------------------------------------------------------

test("ttl-not-extended: persistent writes without extend_ttl are flagged at the write", () => {
  const code = `fn save(env: &Env, k: &Address, v: i128) {
    env.storage().persistent().set(k, &v);
}
`;
  const f = scan(code).filter((x) => x.ruleId === "wn/ttl-not-extended");
  assert.equal(f.length, 1);
  assert.equal(f[0]!.severity, "medium");
  assert.equal(f[0]!.startLine, 2);
});

test("ttl-not-extended: extend_ttl in the function, or in something it calls, clears it", () => {
  assert.deepEqual(
    rules(`fn save(env: &Env, k: &Address, v: i128) {
    env.storage().persistent().set(k, &v);
    env.storage().persistent().extend_ttl(k, 10, 20);
}
`),
    [],
  );
  assert.deepEqual(
    rules(`fn save(env: &Env, k: &Address, v: i128) {
    env.storage().persistent().set(k, &v);
    keep_alive(env, k);
}
fn keep_alive(env: &Env, k: &Address) { env.storage().persistent().extend_ttl(k, 10, 20); }
`),
    [],
  );
});

test("ttl-not-extended: instance and temporary writes are not checked", () => {
  assert.deepEqual(rules(`fn save(env: &Env) { env.storage().instance().set(&K, &1); }\n`), []);
});

// ---- Cargo manifests ------------------------------------------------------

const manifest = (text: string, path = "Cargo.toml"): SourceFile => ({ path, text });

test("overflow-checks: a workspace root without the setting is flagged at the profile header", () => {
  const m = manifest("[workspace]\nmembers = []\n\n[profile.release]\nopt-level = \"z\"\n");
  const f = scan("fn x() {}\n", [m]).filter((x) => x.ruleId === "wn/overflow-checks-disabled");
  assert.equal(f.length, 1);
  assert.equal(f[0]!.file, "Cargo.toml");
  assert.equal(f[0]!.startLine, 4);
});

test("overflow-checks: enabled (section or dotted key), or disabled with a comment-free false, behave correctly", () => {
  const ok1 = manifest("[workspace]\n[profile.release]\noverflow-checks = true\n");
  const ok2 = manifest("[workspace]\nprofile.release.overflow-checks = true\n");
  const bad = manifest("[workspace]\n[profile.release]\noverflow-checks = false\n");
  assert.deepEqual(rules("fn x() {}\n", [ok1]), []);
  assert.deepEqual(rules("fn x() {}\n", [ok2]), []);
  assert.deepEqual(rules("fn x() {}\n", [bad]), ["wn/overflow-checks-disabled"]);
});

test("overflow-checks: a member crate with no profile is fine when a workspace root sets it", () => {
  const member = manifest("[package]\nname = \"m\"\n", "contracts/m/Cargo.toml");
  assert.deepEqual(rules("fn x() {}\n", [member, GOOD_MANIFEST]), []);
});

test("overflow-checks: a lone crate with no profile gets a caveated finding; no manifests means no finding", () => {
  const lone = manifest("[package]\nname = \"m\"\n");
  const f = scan("fn x() {}\n", [lone]).filter((x) => x.ruleId === "wn/overflow-checks-disabled");
  assert.equal(f.length, 1);
  assert.match(f[0]!.message, /workspace/);
  assert.deepEqual(rules("fn x() {}\n", []), []);
});

// ---- integration ----------------------------------------------------------

test("the vulnerable fixture produces exactly the expected findings, and reachability sorts them", () => {
  const dir = fileURLToPath(new URL("../fixtures/vulnerable", import.meta.url));
  const sources = loadRustSources(dir);
  const raw = runBuiltinRules({ sources, manifests: loadManifests(dir) });
  const { findings } = analyzeReachability(raw, sources);

  const summary = findings
    .map((f) => `${f.ruleId}@${f.file}:${f.startLine}=${f.reachability}`)
    .sort();
  assert.deepEqual(summary, [
    "wn/missing-auth@src/lib.rs:11=reachable",
    "wn/missing-auth@src/lib.rs:15=reachable",
    "wn/overflow-checks-disabled@Cargo.toml:9=unknown",
    "wn/panic-in-contract-code@src/lib.rs:29=reachable",
    "wn/panic-in-contract-code@src/lib.rs:35=unreachable",
    "wn/reinitializable@src/lib.rs:11=reachable",
    "wn/ttl-not-extended@src/lib.rs:25=reachable",
    "wn/unprotected-upgrade@src/lib.rs:20=reachable",
  ]);
});

test("the real registry contract scans clean (it authenticates, extends TTL, and enables overflow checks)", () => {
  const dir = fileURLToPath(new URL("../../contracts/registry", import.meta.url));
  const raw = runBuiltinRules({ sources: loadRustSources(dir), manifests: loadManifests(dir) });
  assert.deepEqual(
    raw.map((f) => `${f.ruleId}@${f.file}:${f.startLine}`),
    [],
  );
});

test("rule output is deterministic for the same input", () => {
  const code = readFileSync(new URL("../fixtures/vulnerable/src/lib.rs", import.meta.url), "utf8");
  assert.deepEqual(scan(code), scan(code));
});
