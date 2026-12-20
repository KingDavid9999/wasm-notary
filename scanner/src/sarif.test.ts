import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseSarif, normalizeUri } from "./sarif.js";

const sample = readFileSync(new URL("../fixtures/sample.sarif", import.meta.url), "utf8");

function sarifWith(results: unknown[], rules: unknown[] = []): unknown {
  return {
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "t", rules } }, results }],
  };
}

test("parses the sample file: tools, count, and skips level 'none'", () => {
  const { tools, findings } = parseSarif(sample);
  assert.deepEqual(tools, ["example-analyzer@0.0.1"]);
  assert.equal(findings.length, 5); // style-nit (level none) is skipped
  assert.ok(findings.every((f) => f.reachability === "unknown"));
});

test("maps security-severity scores to severities (rule-level and result-level)", () => {
  const { findings } = parseSarif(sample);
  const bySeverity = (s: string) => findings.filter((f) => f.severity === s).map((f) => f.ruleId);
  assert.deepEqual(bySeverity("critical"), ["unprotected-admin", "unprotected-admin"]); // 9.1 from the rule
  assert.deepEqual(bySeverity("medium"), ["storage-ttl"]); // 5.5 from the result
});

test("score thresholds sit exactly at 9, 7 and 4", () => {
  const mk = (score: number) => ({ ruleId: "r", message: { text: "m" }, properties: { "security-severity": score } });
  const sev = (score: number) => parseSarif(sarifWith([mk(score)])).findings[0]?.severity;
  assert.equal(sev(9), "critical");
  assert.equal(sev(8.9), "high");
  assert.equal(sev(7), "high");
  assert.equal(sev(6.9), "medium");
  assert.equal(sev(4), "medium");
  assert.equal(sev(3.9), "low");
});

test("falls back to level: rule default, then result level, then SARIF default 'warning'", () => {
  const rules = [{ id: "a", defaultConfiguration: { level: "error" } }];
  const { findings } = parseSarif(
    sarifWith(
      [
        { ruleId: "a", message: { text: "x" } }, // rule default error -> high
        { ruleId: "a", level: "note", message: { text: "y" } }, // result level wins -> low
        { ruleId: "b", message: { text: "z" } }, // no level anywhere -> warning -> medium
      ],
      rules,
    ),
  );
  assert.deepEqual(
    findings.map((f) => f.severity),
    ["high", "low", "medium"],
  );
});

test("ignores out-of-range or non-numeric security-severity and uses the level instead", () => {
  const r = (v: unknown) => ({ ruleId: "r", level: "error", message: { text: "m" }, properties: { "security-severity": v } });
  const { findings } = parseSarif(sarifWith([r("abc"), r(11), r(-1)]));
  assert.deepEqual(
    findings.map((f) => f.severity),
    ["high", "high", "high"],
  );
});

test("severity overrides beat scores and levels, and can rescue 'none'", () => {
  const { findings } = parseSarif(sample, {
    severityOverrides: { "unprotected-admin": "low", "style-nit": "medium" },
  });
  assert.equal(findings.filter((f) => f.severity === "critical").length, 0);
  assert.equal(findings.length, 6); // style-nit is now included
  assert.equal(findings.find((f) => f.ruleId === "style-nit")?.severity, "medium");
});

test("findings without locations have no file or line; with locations they do", () => {
  const { findings } = parseSarif(sample);
  const ttl = findings.find((f) => f.ruleId === "storage-ttl");
  assert.equal(ttl?.file, undefined);
  assert.equal(ttl?.startLine, undefined);
  const admin = findings.find((f) => f.message.startsWith("upgrade"));
  assert.equal(admin?.file, "src/lib.rs");
  assert.equal(admin?.startLine, 90);
});

test("combines multiple runs and records every tool", () => {
  const doc = {
    version: "2.1.0",
    runs: [
      { tool: { driver: { name: "one", version: "1" } }, results: [{ ruleId: "a", level: "error", message: { text: "m" } }] },
      { tool: { driver: { name: "two" } }, results: [{ ruleId: "b", level: "note", message: { text: "m" } }] },
    ],
  };
  const { tools, findings } = parseSarif(doc);
  assert.deepEqual(tools, ["one@1", "two"]);
  assert.equal(findings.length, 2);
});

test("normalizes paths so reports are reproducible across machines", () => {
  assert.equal(normalizeUri("src\\lib.rs"), "src/lib.rs");
  assert.equal(normalizeUri("file:///C:/work/proj/src/x.rs", "C:/work/proj/"), "src/x.rs");
  assert.equal(normalizeUri("C:\\work\\proj\\src\\x.rs", "C:\\work\\proj\\"), "src/x.rs");
  assert.equal(normalizeUri("file:///home/me/proj/a.rs", "/home/me/proj/"), "a.rs");
  assert.equal(normalizeUri("file:///home/me/proj/a.rs"), "/home/me/proj/a.rs");
});

test("rejects invalid input with clear errors", () => {
  assert.throws(() => parseSarif("{not json"), /not valid JSON/);
  assert.throws(() => parseSarif(JSON.stringify({ hello: "world" })), /Unsupported SARIF version/);
  assert.throws(() => parseSarif({ version: "2.0.0", runs: [] }), /Unsupported SARIF version/);
  assert.throws(() => parseSarif({ version: "2.1.0" }), /missing runs/);
  assert.throws(() => parseSarif([1, 2, 3]), /expected a JSON object/);
});
