#!/usr/bin/env node
// Live testnet demo: an agent's vault pays a service only while its current code is cleared.
// Needs: Stellar CLI, `stellar contract build`, and `npm install && npm run build` in scanner/.
// Every run creates fresh testnet identities, so it can be repeated.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const STELLAR = process.env.STELLAR_BIN || "stellar";
const REGISTRY = process.env.WASM_NOTARY_REGISTRY || "CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7";
const NET = ["--network", "testnet"];
const PAYMENT = "100000000"; // 10 XLM in stroops
const wasm = (name) => join("target", "wasm32v1-none", "release", `${name}.wasm`);
const out = join("demo", "out");
const txs = {};

function exec(cmd, args, { allowFail = false } = {}) {
  const r = spawnSync(cmd, args, { cwd: root, encoding: "utf8" });
  if (r.error) throw new Error(`Could not run ${cmd}: ${r.error.message}`);
  const all = `${r.stderr}\n${r.stdout}`;
  if (r.status !== 0 && !allowFail) throw new Error(`${cmd} ${args.join(" ")}\n${all}`);
  const links = all.match(/https:\/\/stellar\.expert\/explorer\/testnet\/tx\/[0-9a-f]{64}/g) ?? [];
  return { status: r.status, out: r.stdout.trim(), all, tx: links.at(-1) };
}
const stellar = (args, opts) =>
  STELLAR.endsWith(".mjs") ? exec(process.execPath, [STELLAR, ...args], opts) : exec(STELLAR, args, opts);
const deploy = (file, source, ctor) =>
  stellar(["contract", "deploy", "--wasm", wasm(file), "--source", source, ...NET, "--", ...ctor]).out.split(/\s+/).at(-1);
const invoke = (id, source, call, opts) => stellar(["contract", "invoke", "--id", id, "--source", source, ...NET, "--", ...call], opts);
const step = (text) => console.log(`\n▶ ${text}`);
const ok = (text) => console.log(`  ✓ ${text}`);

function identity(name) {
  stellar(["keys", "generate", name, ...NET, "--fund"]);
  return stellar(["keys", "address", name]).out;
}

for (const file of [wasm("notary_gate"), wasm("demo_payee"), wasm("demo_payee_v2"), join("scanner", "dist", "cli.js")]) {
  if (!existsSync(join(root, file))) {
    console.error(`Missing ${file}. Run "stellar contract build", then "npm install && npm run build" in scanner/.`);
    process.exit(1);
  }
}
mkdirSync(join(root, out), { recursive: true });

const stamp = Date.now().toString(36);
const [owner, attester, second, agent] = ["owner", "attester", "second", "agent"].map((r) => `wn-${r}-${stamp}`);

step("Creating and funding an owner, two attesters and an agent");
const ownerAddr = identity(owner);
const attesterAddr = identity(attester);
const secondAddr = identity(second);
const agentAddr = identity(agent);
const token = stellar(["contract", "id", "asset", "--asset", "native", ...NET]).out;

step("Deploying the service (version 1) and the agent's vault");
const payee = deploy("demo_payee", owner, ["--admin", ownerAddr]);
const policyFile = join(out, "policy.json");
writeFileSync(
  join(root, policyFile),
  JSON.stringify({
    owner: ownerAddr,
    agent: agentAddr,
    registry: REGISTRY,
    token,
    attesters: [attesterAddr, secondAddr],
    min_attestations: 2,
    per_payment: PAYMENT,
    per_day: "500000000",
    max_age: 2592000,
  }),
);
const gate = deploy("notary_gate", owner, ["--policy-file-path", policyFile]);
txs.fund = invoke(token, owner, ["transfer", "--from", ownerAddr, "--to", gate, "--amount", "1000000000"]).tx;
ok(`service ${payee}`);
ok(`vault   ${gate} (funded with 100 XLM)`);

const balance = () => invoke(token, owner, ["balance", "--id", payee]).out.replace(/"/g, "");
const pay = (opts) => invoke(gate, agent, ["pay", "--payee", payee, "--amount", PAYMENT], opts);

function expectRefusal(code, name) {
  const r = pay({ allowFail: true });
  const matched = new RegExp(`Error\\(Contract, #${code}\\)|${name}`).test(r.all);
  if (r.status === 0 || !matched) throw new Error(`Expected refusal ${name} (#${code}), got:\n${r.all}`);
  ok(`refused: ${name} (contract error #${code})`);
}

// --build compiles the source and refuses unless it produces exactly the wasm being attested.
function scanSource(dir, wasmHash, opts) {
  return exec(
    process.execPath,
    [join("scanner", "dist", "cli.js"), "scan", "--source", join("contracts", dir), "--build", "--wasm-hash", wasmHash, "--out-dir", join(out, dir)],
    opts,
  );
}

function scanAndAttest(dir, wasmHash, who = [attester, attesterAddr]) {
  const outDir = join(out, dir);
  scanSource(dir, wasmHash);
  const full = JSON.parse(readFileSync(join(root, outDir, "report.full.json"), "utf8"));
  const report = JSON.parse(readFileSync(join(root, outDir, "report.contract.json"), "utf8"));
  const r = invoke(REGISTRY, who[0], [
    "attest", "--attester", who[1], "--wasm_hash", full.wasm_hash,
    "--report-file-path", join(outDir, "report.contract.json"),
  ]);
  ok(`source builds to ${full.wasm_hash.slice(0, 8)}…, scanned and attested: ${report.reachable_high_plus} reachable high/critical`);
  return { hash: full.wasm_hash, tx: r.tx, findings: report.reachable_high_plus };
}

step("1. The agent tries to pay the service before anyone has checked it");
expectRefusal(2, "NotAttested");

step("2. The first attester scans version 1; the vault requires two");
const v1Hash = createHash("sha256").update(readFileSync(join(root, wasm("demo_payee")))).digest("hex");
const v1 = scanAndAttest("demo-payee", v1Hash);
txs.attestV1 = v1.tx;
expectRefusal(8, "QuorumNotMet");

step("The second attester builds and scans version 1 too");
txs.attestV1Second = scanAndAttest("demo-payee", v1Hash, [second, secondAddr]).tx;
txs.paid = pay().tx;
if (balance() !== PAYMENT) throw new Error(`Payment did not arrive, balance is ${balance()}`);
ok("payment of 10 XLM went through");

step("3. The service upgrades to version 2");
const newHash = stellar(["contract", "upload", "--wasm", wasm("demo_payee_v2"), "--source", owner, ...NET]).out.split(/\s+/).at(-1);
txs.upgrade = invoke(payee, owner, ["upgrade", "--new_wasm_hash", newHash]).tx;
ok(`now running ${newHash.slice(0, 8)}…`);
expectRefusal(2, "NotAttested");

step("A shortcut is tried: pass off the clean version 1 source as the new code");
const shortcut = scanSource("demo-payee", newHash, { allowFail: true });
if (shortcut.status === 0 || !shortcut.all.includes("Refusing")) throw new Error(`The mismatched source was not refused:\n${shortcut.all}`);
ok("refused by the scanner: that source does not build to the deployed wasm");

step("4. One attester scans version 2, which has a planted bug: one finding is enough to veto");
const v2 = scanAndAttest("demo-payee-v2", newHash);
txs.attestV2 = v2.tx;
expectRefusal(3, "FindingsReported");
if (balance() !== PAYMENT) throw new Error("A refused payment changed the balance");

const result = { ran_at: new Date().toISOString(), registry: REGISTRY, vault: gate, service: payee, attesters: [attesterAddr, secondAddr], v1_wasm: v1.hash, v2_wasm: v2.hash, transactions: txs };
writeFileSync(join(root, "demo", "last-run.json"), JSON.stringify(result, null, 2) + "\n");
console.log("\nThe agent paid once, for code that had been checked, and never for code that had not.");
console.log("Saved demo/last-run.json");
for (const [name, link] of Object.entries(txs)) if (link) console.log(`  ${name}: ${link}`);
