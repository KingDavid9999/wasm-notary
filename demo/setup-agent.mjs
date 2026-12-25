#!/usr/bin/env node
// Prepares a testnet vault for an AI agent to use over MCP: one clean service and one with a
// planted bug, both checked by two attesters. Writes demo/out/agent.json.
// Run after `stellar contract build` and `npm run build` in scanner/.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const STELLAR = process.env.STELLAR_BIN || "stellar";
const REGISTRY = process.env.WASM_NOTARY_REGISTRY || "CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7";
const NET = ["--network", "testnet"];
const wasm = (name) => join("target", "wasm32v1-none", "release", `${name}.wasm`);
const out = join("demo", "out");

function exec(cmd, args) {
  const r = spawnSync(cmd, args, { cwd: root, encoding: "utf8" });
  if (r.error || r.status !== 0) throw new Error(`${cmd} ${args.join(" ")}\n${r.error?.message ?? r.stderr}`);
  return r.stdout.trim();
}
const stellar = (args) => (STELLAR.endsWith(".mjs") ? exec(process.execPath, [STELLAR, ...args]) : exec(STELLAR, args));
const last = (text) => text.split(/\s+/).at(-1);
const deploy = (file, source, ctor) =>
  last(stellar(["contract", "deploy", "--wasm", wasm(file), "--source", source, ...NET, "--", ...ctor]));
const invoke = (id, source, call) => stellar(["contract", "invoke", "--id", id, "--source", source, ...NET, "--", ...call]);
function identity(name) {
  stellar(["keys", "generate", name, ...NET, "--fund"]);
  return stellar(["keys", "address", name]);
}

mkdirSync(join(root, out), { recursive: true });
const stamp = Date.now().toString(36);
const [owner, first, second, agent] = ["owner", "attester", "second", "agent"].map((r) => `wn-${r}-${stamp}`);

console.log("Creating identities...");
const ownerAddr = identity(owner);
const attesters = [first, second].map((name) => ({ name, address: identity(name) }));
const agentAddr = identity(agent);
const token = stellar(["contract", "id", "asset", "--asset", "native", ...NET]);

console.log("Deploying two services and the vault...");
const clean = deploy("demo_payee", owner, ["--admin", ownerAddr]);
const buggy = deploy("demo_payee_v2", owner, ["--admin", ownerAddr]);
const policyFile = join(out, "agent-policy.json");
writeFileSync(
  join(root, policyFile),
  JSON.stringify({
    owner: ownerAddr, agent: agentAddr, registry: REGISTRY, token,
    attesters: attesters.map((a) => a.address), min_attestations: 2,
    per_payment: "100000000", per_day: "500000000", max_age: 2592000,
  }),
);
const gate = deploy("notary_gate", owner, ["--policy-file-path", policyFile]);
invoke(token, owner, ["transfer", "--from", ownerAddr, "--to", gate, "--amount", "1000000000"]);

for (const [dir, file] of [["demo-payee", "demo_payee"], ["demo-payee-v2", "demo_payee_v2"]]) {
  console.log(`Building, scanning and attesting ${dir}...`);
  const hash = createHash("sha256").update(readFileSync(join(root, wasm(file)))).digest("hex");
  const outDir = join(out, `agent-${dir}`);
  exec(process.execPath, [join("scanner", "dist", "cli.js"), "scan", "--source", join("contracts", dir), "--build", "--wasm-hash", hash, "--out-dir", outDir]);
  for (const a of attesters) {
    invoke(REGISTRY, a.name, ["attest", "--attester", a.address, "--wasm_hash", hash, "--report-file-path", join(outDir, "report.contract.json")]);
  }
}

writeFileSync(
  join(root, out, "agent.json"),
  JSON.stringify({ gate, identity: agent, services: { "weather-api": clean, "price-feed": buggy } }, null, 2) + "\n",
);
console.log(`\nReady. Vault ${gate} holds 100 XLM.`);
console.log("Restart the wasm-notary MCP server, then ask your agent to pay weather-api or price-feed.");
