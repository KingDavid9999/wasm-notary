import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { Finding } from "./sarif.js";
import { analyzeReachability, buildCallGraph, tokenize, type SourceFile } from "./reachability.js";

function lineOf(text: string, needle: string): number {
  const idx = text.split("\n").findIndex((l) => l.includes(needle));
  assert.ok(idx >= 0, `needle not found: ${needle}`);
  return idx + 1;
}

function finding(file: string | undefined, startLine: number | undefined, severity: Finding["severity"] = "high"): Finding {
  const f: Finding = { ruleId: "r", severity, message: "m", reachability: "unknown" };
  if (file !== undefined) f.file = file;
  if (startLine !== undefined) f.startLine = startLine;
  return f;
}

const CONTRACT = `#![no_std]
use soroban_sdk::{contract, contractimpl, Env};

#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_admin(env: Env) {
        helper(&env);
    }
    fn private_in_contractimpl(env: Env) {
        only_from_private(&env);
    }
    pub(crate) fn crate_visible(env: Env) {
        only_from_crate_visible(&env);
    }
    pub fn hello(env: Env) {
        Self::internal(&env);
    }
    pub fn mapped(env: Env) {
        let _ = Some(1).map(via_pointer);
        let _ = env;
    }
}

impl C {
    fn internal(env: &Env) {
        let _ = env;
    }
}

fn helper(env: &Env) {
    deeper(env);
}

fn deeper(env: &Env) {
    let _ = env;
}

fn only_from_private(env: &Env) {
    let _ = env;
}

fn only_from_crate_visible(env: &Env) {
    let _ = env;
}

fn via_pointer(x: i32) -> i32 {
    x
}

fn dead_code() {
    let _ = 1;
}

const LIMIT: u32 = 5;

#[cfg(test)]
mod tests {
    fn test_helper() {
        let _ = 2;
    }

    #[test]
    fn a_test() {
        test_helper();
    }
}
`;

const FILE = "src/lib.rs";
const src = (text = CONTRACT, path = FILE): SourceFile[] => [{ path, text }];

function verdict(needle: string, text = CONTRACT) {
  const { findings } = analyzeReachability([finding(FILE, lineOf(text, needle))], src(text));
  return findings[0]!;
}

test("entry points are pub fns in #[contractimpl] only", () => {
  const g = buildCallGraph(src());
  assert.deepEqual(g.entryPoints.map((e) => e.qualified).sort(), ["C::hello", "C::mapped", "C::set_admin"]);
});

test("a finding inside an entry point is reachable", () => {
  const f = verdict("pub fn set_admin");
  assert.equal(f.reachability, "reachable");
  assert.equal(f.reachabilityNote, "entry point C::set_admin");
});

test("a finding on a line inside an entry point's body is reachable", () => {
  const f = verdict("helper(&env);");
  assert.equal(f.reachability, "reachable");
  assert.equal(f.reachabilityNote, "entry point C::set_admin");
});

test("reachable through a call chain, with the path as evidence", () => {
  const g = verdict("deeper(env);");
  assert.equal(g.reachability, "reachable");
  assert.equal(g.reachabilityNote, "call path: set_admin -> helper");
  const h = analyzeReachability([finding(FILE, lineOf(CONTRACT, "fn deeper") + 1)], src()).findings[0]!;
  assert.equal(h.reachability, "reachable");
  assert.equal(h.reachabilityNote, "call path: set_admin -> helper -> deeper");
});

test("methods called through Self:: are reachable", () => {
  const f = analyzeReachability([finding(FILE, lineOf(CONTRACT, "fn internal") + 1)], src()).findings[0]!;
  assert.equal(f.reachability, "reachable");
  assert.equal(f.reachabilityNote, "call path: hello -> internal");
});

test("functions passed by name (function pointers) count as referenced", () => {
  const f = analyzeReachability([finding(FILE, lineOf(CONTRACT, "fn via_pointer") + 1)], src()).findings[0]!;
  assert.equal(f.reachability, "reachable");
  assert.equal(f.reachabilityNote, "call path: mapped -> via_pointer");
});

test("dead code is unreachable", () => {
  const f = analyzeReachability([finding(FILE, lineOf(CONTRACT, "fn dead_code") + 1)], src()).findings[0]!;
  assert.equal(f.reachability, "unreachable");
  assert.match(f.reachabilityNote!, /not referenced/);
});

test("private fns inside #[contractimpl] are not exported, so code only they call is unreachable", () => {
  const f = analyzeReachability([finding(FILE, lineOf(CONTRACT, "fn only_from_private") + 1)], src()).findings[0]!;
  assert.equal(f.reachability, "unreachable");
});

test("pub(crate) fns are not exported entry points", () => {
  const f = analyzeReachability([finding(FILE, lineOf(CONTRACT, "fn only_from_crate_visible") + 1)], src()).findings[0]!;
  assert.equal(f.reachability, "unreachable");
});

test("test code is unreachable and says so", () => {
  const f = analyzeReachability([finding(FILE, lineOf(CONTRACT, "fn a_test") + 1)], src()).findings[0]!;
  assert.equal(f.reachability, "unreachable");
  assert.match(f.reachabilityNote!, /test-only/);
  const h = analyzeReachability([finding(FILE, lineOf(CONTRACT, "fn test_helper") + 1)], src()).findings[0]!;
  assert.equal(h.reachability, "unreachable");
});

test("code outside any function is unknown, never unreachable", () => {
  const f = analyzeReachability([finding(FILE, lineOf(CONTRACT, "const LIMIT"))], src()).findings[0]!;
  assert.equal(f.reachability, "unknown");
  assert.match(f.reachabilityNote!, /not inside any function/);
});

test("the innermost function wins for nested functions", () => {
  const text = `#[contractimpl]
impl C {
    pub fn outer() {
        fn inner() {
            let _ = 1; // INNER
        }
        let _ = 2;
    }
}
fn unrelated() {}
`;
  const { findings } = analyzeReachability([finding(FILE, lineOf(text, "// INNER"))], src(text));
  // inner is mentioned inside outer's body, so it is reachable (conservative), with outer as its parent
  assert.equal(findings[0]!.reachability, "reachable");
  assert.equal(findings[0]!.reachabilityNote, "call path: outer -> inner");
});

test("trait impls under #[contractimpl] export every method, pub or not", () => {
  const text = `#[contractimpl]
impl Token for C {
    fn balance(env: Env) -> i128 {
        read_balance(&env)
    }
}
fn read_balance(env: &Env) -> i128 { 0 }
`;
  const g = buildCallGraph(src(text));
  assert.deepEqual(g.entryPoints.map((e) => e.qualified), ["C::balance"]);
  const f = analyzeReachability([finding(FILE, lineOf(text, "fn read_balance"))], src(text)).findings[0]!;
  assert.equal(f.reachability, "reachable");
});

test("modules declared with #[cfg(test)] mod x; mark that whole file as test code", () => {
  const lib = `#[contractimpl]
impl C { pub fn run() { } }
#[cfg(test)]
mod test;
`;
  const testFile = `fn helper_in_test_file() {
    let _ = 1;
}
`;
  const files: SourceFile[] = [
    { path: "src/lib.rs", text: lib },
    { path: "src/test.rs", text: testFile },
  ];
  const f = analyzeReachability([finding("src/test.rs", 2)], files).findings[0]!;
  assert.equal(f.reachability, "unreachable");
  assert.match(f.reachabilityNote!, /test-only/);
});

test("comments, strings, raw strings, chars and lifetimes do not confuse the parser", () => {
  const text = `// fn fake_in_comment() {
/* fn fake_in_block() { */
#[contractimpl]
impl C {
    pub fn tricky<'a>(s: &'a str) -> &'a str {
        let _a = "{ not a brace";
        let _b = r#"} also not a brace"#;
        let _c = '{';
        let _d = '\\'';
        let _e = b"}";
        mentioned_after_tricky_strings();
        s
    }
}
fn mentioned_after_tricky_strings() {
    let _ = 1; // BODY
}
fn fake_in_comment() {
    let _ = 2; // NOT CALLED
}
`;
  const g = buildCallGraph(src(text));
  assert.deepEqual(g.entryPoints.map((e) => e.qualified), ["C::tricky"]);
  const reachable = analyzeReachability([finding(FILE, lineOf(text, "// BODY"))], src(text)).findings[0]!;
  assert.equal(reachable.reachability, "reachable");
  const dead = analyzeReachability([finding(FILE, lineOf(text, "// NOT CALLED"))], src(text)).findings[0]!;
  assert.equal(dead.reachability, "unreachable");
});

test("tokenizer counts lines across multi-line strings and block comments", () => {
  const toks = tokenize('let a = "x\ny";\n/* c\n c */\nfoo');
  const foo = toks.find((t) => t.s === "foo");
  assert.equal(foo?.line, 5);
});

test("no entry points found means everything is unknown, not unreachable", () => {
  const text = `fn helper() { let _ = 1; }\n`;
  const f = analyzeReachability([finding(FILE, 1)], src(text)).findings[0]!;
  assert.equal(f.reachability, "unknown");
  assert.match(f.reachabilityNote!, /no #\[contractimpl\] entry points/);
});

test("missing file, missing line, unanalyzed file and ambiguous file are all unknown", () => {
  const files: SourceFile[] = [
    { path: "a/src/lib.rs", text: CONTRACT },
    { path: "b/src/lib.rs", text: CONTRACT },
  ];
  const res = analyzeReachability(
    [finding(undefined, 5), finding("src/lib.rs", undefined), finding("other/x.rs", 5), finding("src/lib.rs", 5), finding("a/src/lib.rs", lineOf(CONTRACT, "pub fn set_admin"))],
    files,
  ).findings;
  assert.deepEqual(
    res.map((r) => r.reachability),
    ["unknown", "unknown", "unknown", "unknown", "reachable"],
  );
  assert.match(res[2]!.reachabilityNote!, /not analyzed/);
  assert.match(res[3]!.reachabilityNote!, /ambiguous/);
});

test("finding paths can be a suffix of the analyzed path (and vice versa)", () => {
  const files: SourceFile[] = [{ path: "contracts/registry/src/lib.rs", text: CONTRACT }];
  const line = lineOf(CONTRACT, "pub fn set_admin");
  assert.equal(analyzeReachability([finding("src/lib.rs", line)], files).findings[0]!.reachability, "reachable");
  assert.equal(analyzeReachability([finding("./contracts/registry/src/lib.rs", line)], files).findings[0]!.reachability, "reachable");
});

test("analysis metadata lists entry points and file count", () => {
  const { analysis } = analyzeReachability([], src());
  assert.equal(analysis.method, "name-based call graph v0.1");
  assert.deepEqual(analysis.entry_points, ["C::hello", "C::mapped", "C::set_admin"]);
  assert.equal(analysis.files_analyzed, 1);
});

test("results are deterministic regardless of file order", () => {
  const a: SourceFile = { path: "src/a.rs", text: "fn x() {}\n" };
  const b: SourceFile = { path: "src/lib.rs", text: CONTRACT };
  const f = [finding("src/lib.rs", lineOf(CONTRACT, "deeper(env);"))];
  assert.deepEqual(analyzeReachability(f, [a, b]).findings, analyzeReachability(f, [b, a]).findings);
});

test("on the real registry contract: attest, get and bump are the entry points and validate is reachable via attest", () => {
  const real = readFileSync(new URL("../../contracts/registry/src/lib.rs", import.meta.url), "utf8");
  const files: SourceFile[] = [{ path: "contracts/registry/src/lib.rs", text: real }];
  const g = buildCallGraph(files);
  assert.deepEqual(
    g.entryPoints.map((e) => e.qualified).sort(),
    ["AttestationRegistry::attest", "AttestationRegistry::bump", "AttestationRegistry::get"],
  );
  const { findings } = analyzeReachability([finding("contracts/registry/src/lib.rs", lineOf(real, "if report.report_uri.len()"))], files);
  assert.equal(findings[0]!.reachability, "reachable");
  assert.equal(findings[0]!.reachabilityNote, "call path: attest -> validate");
});
