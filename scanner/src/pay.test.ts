import { test } from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer } from "./mcp.js";
import { toStroops, type CliResult } from "./pay.js";
import { DEFAULT_REGISTRY as ADDRESS } from "./verify-cli.js";

async function connect(result: Partial<CliResult> = {}, calls: string[][] = []) {
  const [a, b] = InMemoryTransport.createLinkedPair();
  await createServer({
    root: ".",
    registryId: ADDRESS,
    trustedAttesters: [],
    chain: { wasmHash: async () => "", attestation: async () => null },
    payments: {
      gate: ADDRESS,
      identity: "agent-id",
      services: { weather: ADDRESS },
      run: async (args) => {
        calls.push(args);
        return { code: 0, output: "", timedOut: false, ...result };
      },
    },
  }).connect(a);
  const client = new Client({ name: "t", version: "1" });
  await client.connect(b);
  return client;
}

async function call(client: Client, name: string, args: Record<string, unknown>) {
  const res = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: Array<{ text: string }> };
  return { isError: res.isError === true, text: res.content[0]!.text };
}

test("amounts convert to stroops exactly and reject nonsense", () => {
  assert.equal(toStroops("5"), 50_000_000n);
  assert.equal(toStroops("0.0000001"), 1n);
  assert.equal(toStroops("2.5"), 25_000_000n);
  for (const bad of ["0", "-1", "1e3", "1.00000001", "five", ""]) assert.throws(() => toStroops(bad));
});

test("pay_service runs only the configured vault call and returns the transaction", async () => {
  const calls: string[][] = [];
  const link = `https://stellar.expert/explorer/testnet/tx/${"a".repeat(64)}`;
  const client = await connect({ output: link }, calls);
  const out = JSON.parse((await call(client, "pay_service", { payee: "weather", amount_xlm: "5" })).text);
  assert.equal(out.paid, true);
  assert.equal(out.transaction, link);
  assert.deepEqual(calls[0], [
    "contract", "invoke", "--id", ADDRESS, "--source", "agent-id", "--network", "testnet",
    "--", "pay", "--payee", ADDRESS, "--amount", "50000000",
  ]);
});

test("a vault refusal is reported with its reason, for both tools", async () => {
  const client = await connect({ code: 1, output: "HostError: Error(Contract, #3)" });
  const pay = JSON.parse((await call(client, "pay_service", { payee: "weather", amount_xlm: "5" })).text);
  assert.equal(pay.paid, false);
  assert.match(pay.reason, /FindingsReported/);
  const check = JSON.parse((await call(client, "check_payee", { payee: "weather" })).text);
  assert.equal(check.cleared, false);
});

test("a timeout is 'unknown', not 'refused', so the agent does not pay twice", async () => {
  const client = await connect({ code: 1, timedOut: true });
  const out = JSON.parse((await call(client, "pay_service", { payee: "weather", amount_xlm: "1" })).text);
  assert.equal(out.paid, "unknown");
});

test("unknown payees and other failures are errors; nothing runs for a bad payee", async () => {
  const calls: string[][] = [];
  const client = await connect({ code: 1, output: "network down" }, calls);
  assert.equal((await call(client, "pay_service", { payee: "--source=owner", amount_xlm: "1" })).isError, true);
  assert.equal((await call(client, "pay_service", { payee: "toString", amount_xlm: "1" })).isError, true);
  assert.equal(calls.length, 0);
  assert.equal((await call(client, "pay_service", { payee: "weather", amount_xlm: "1" })).isError, true);
});
