import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Keypair, nativeToScVal, StrKey } from "@stellar/stellar-sdk";
import { createChainReader, type RpcLike } from "./chain.js";
import { sha256Hex } from "./report.js";
import { EXIT_CODES, verifyContract, type AttestationRecord, type ChainReader } from "./verify.js";
import { DEFAULT_REGISTRY } from "./verify-cli.js";

const WASM = "c".repeat(64);
const CONTRACT = DEFAULT_REGISTRY;
const ALICE = Keypair.random().publicKey();
const BOB = Keypair.random().publicKey();
const report = Buffer.from(JSON.stringify({ wasm_hash: WASM }));

function record(overrides: Partial<AttestationRecord> = {}): AttestationRecord {
  return {
    report_hash: sha256Hex(report),
    ruleset: "r",
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    reachable_high_plus: 0,
    report_uri: "",
    timestamp: 1,
    ledger: 2,
    ...overrides,
  };
}

function reader(records: Record<string, AttestationRecord>): ChainReader {
  return {
    wasmHash: async () => WASM,
    attestation: async (_registry, hash, attester) => (hash === WASM ? (records[attester] ?? null) : null),
  };
}

const input = { contractId: CONTRACT, registryId: CONTRACT, attesters: [ALICE] };

test("no record from a trusted attester is no_attestation, even if others attested", async () => {
  const r = await verifyContract(reader({ [BOB]: record() }), input);
  assert.equal(r.verdict, "no_attestation");
  assert.equal(EXIT_CODES[r.verdict], 2);
});

test("a clean record is reported as such; reachable high findings from any trusted attester win", async () => {
  const clean = await verifyContract(reader({ [ALICE]: record() }), input);
  assert.equal(clean.verdict, "no_high_findings_reported");

  const mixed = await verifyContract(reader({ [ALICE]: record(), [BOB]: record({ high: 1, reachable_high_plus: 1 }) }), {
    ...input,
    attesters: [ALICE, BOB, ALICE],
  });
  assert.equal(mixed.verdict, "findings_reported");
  assert.equal(mixed.attestations.length, 2); // duplicates collapsed
});

test("a report file must hash to report_hash and be about this wasm", async () => {
  const ok = await verifyContract(reader({ [ALICE]: record() }), { ...input, report });
  assert.equal(ok.attestations[0]!.report_matches, true);

  const tampered = await verifyContract(reader({ [ALICE]: record() }), { ...input, report: Buffer.from("{}") });
  assert.equal(tampered.verdict, "report_mismatch");

  const otherWasm = Buffer.from(JSON.stringify({ wasm_hash: "d".repeat(64) }));
  const wrong = await verifyContract(reader({ [ALICE]: record({ report_hash: sha256Hex(otherWasm) }) }), {
    ...input,
    report: otherWasm,
  });
  assert.equal(wrong.verdict, "report_mismatch");
});

test("at least one trusted attester is required", async () => {
  await assert.rejects(verifyContract(reader({}), { ...input, attesters: [] }), /trusted attester/);
});

function fakeServer(retval: ReturnType<typeof nativeToScVal>): RpcLike {
  return {
    getContractWasmByContractId: async () => Buffer.from("wasm bytes"),
    simulateTransaction: (async () => ({ result: { retval } })) as unknown as RpcLike["simulateTransaction"],
  };
}

test("chain reader hashes the wasm and decodes the registry's record", async () => {
  const retval = nativeToScVal({
    report: {
      critical: 1,
      high: 2,
      low: 4,
      medium: 3,
      reachable_high_plus: 3,
      report_hash: Buffer.alloc(32, 0xab),
      report_uri: "",
      ruleset: "wn-builtin-0.1+reach-0.1",
    },
    timestamp: 1797768021n,
    ledger: 6348873,
  });
  const chain = createChainReader(fakeServer(retval), "Test SDF Network ; September 2015");
  assert.equal(await chain.wasmHash(CONTRACT), sha256Hex("wasm bytes"));
  const got = await chain.attestation(CONTRACT, WASM, ALICE);
  assert.equal(got?.report_hash, "ab".repeat(32));
  assert.equal(got?.reachable_high_plus, 3);
  assert.equal(got?.timestamp, 1797768021);
});

test("chain reader returns null when the registry has no record, and surfaces simulation errors", async () => {
  const none = createChainReader(fakeServer(nativeToScVal(null)), "Test SDF Network ; September 2015");
  assert.equal(await none.attestation(CONTRACT, WASM, ALICE), null);

  const failing = createChainReader(
    {
      getContractWasmByContractId: async () => Buffer.from(""),
      simulateTransaction: (async () => ({ error: "boom" })) as unknown as RpcLike["simulateTransaction"],
    },
    "Test SDF Network ; September 2015",
  );
  await assert.rejects(failing.attestation(CONTRACT, WASM, ALICE), /boom/);
});

test("the default registry id is a valid contract address", () => {
  assert.ok(StrKey.isValidContract(DEFAULT_REGISTRY));
});

test("verify command rejects bad arguments before touching the network", () => {
  const cli = fileURLToPath(new URL("./cli.js", import.meta.url));
  const cases: Array<[string[], RegExp]> = [
    [["verify"], /--contract/],
    [["verify", "--contract", "nope", "--attester", ALICE], /not a valid contract/],
    [["verify", "--contract", CONTRACT], /--attester/],
    [["verify", "--contract", CONTRACT, "--attester", "dev"], /Invalid attester/],
    [["verify", "--bogus"], /bogus/],
  ];
  for (const [args, pattern] of cases) {
    const r = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
    assert.equal(r.status, 1, args.join(" "));
    assert.match(r.stderr, pattern);
  }
});
