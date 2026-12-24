import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { Networks, rpc, StrKey } from "@stellar/stellar-sdk";
import { buildFromSource } from "./build.js";
import { createChainReader } from "./chain.js";
import { EXIT_CODES, verifyContract, type VerifyResult } from "./verify.js";

export const DEFAULT_REGISTRY = "CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7";
export const DEFAULT_RPC = "https://soroban-testnet.stellar.org";

const USAGE = `Usage:
  node dist/cli.js verify --contract <C...> --attester <G... or C...> [options]

Reads the wasm hash the contract is running and shows what your trusted attesters recorded for it.

Options:
  --attester <address>          an attester you trust; repeatable, at least one
  --registry <C...>             attestation registry (default: the testnet deployment)
  --report <report.full.json>   check a report file against the on-chain report_hash
  --source <contract crate dir> rebuild it and check the deployed wasm really comes from it
  --rpc-url <url>               default: ${DEFAULT_RPC}
  --network-passphrase <text>   default: testnet
  --json                        machine-readable output

Exit codes: 0 attested, no reachable high/critical findings reported; 2 no attestation;
3 reachable high/critical findings reported; 4 report file does not match;
5 --source does not build to the deployed wasm; 1 error.
`;

const MESSAGES = {
  no_attestation: "NOT ATTESTED: none of your trusted attesters has a record for this wasm.",
  report_mismatch: "MISMATCH: the report file does not match any attestation for this wasm.",
  findings_reported: "FINDINGS: a trusted attester reported reachable high/critical findings.",
  no_high_findings_reported: "ATTESTED: no reachable high/critical findings were reported.",
} as const;

function print(r: VerifyResult): void {
  console.log(`contract:  ${r.contract_id}`);
  console.log(`wasm_hash: ${r.wasm_hash}`);
  console.log(`registry:  ${r.registry_id}\n`);
  for (const a of r.attestations) {
    console.log(`attester ${a.attester}`);
    if (!a.record) {
      console.log("  no record");
      continue;
    }
    const c = a.record;
    console.log(`  ruleset:     ${c.ruleset}`);
    console.log(`  findings:    critical=${c.critical} high=${c.high} medium=${c.medium} low=${c.low}`);
    console.log(`  reachable high/critical: ${c.reachable_high_plus}`);
    console.log(`  report_hash: ${c.report_hash}`);
    console.log(`  recorded:    ${new Date(c.timestamp * 1000).toISOString()} (ledger ${c.ledger})`);
    if (c.report_uri) console.log(`  report_uri:  ${c.report_uri}`);
    if (a.report_matches !== undefined) console.log(`  report file: ${a.report_matches ? "matches" : "DOES NOT MATCH"}`);
  }
  console.log(`\n${MESSAGES[r.verdict]}`);
  console.log("An attestation shows what an attester recorded. It is not proof that a contract is safe.");
}

export async function runVerify(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    options: {
      contract: { type: "string" },
      registry: { type: "string", default: DEFAULT_REGISTRY },
      attester: { type: "string", multiple: true },
      report: { type: "string" },
      source: { type: "string" },
      "rpc-url": { type: "string", default: DEFAULT_RPC },
      "network-passphrase": { type: "string", default: Networks.TESTNET },
      json: { type: "boolean", default: false },
      help: { type: "boolean", default: false },
    },
  });
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  const contractId = values.contract;
  if (!contractId) throw new Error("Missing required option --contract");
  if (!StrKey.isValidContract(contractId)) throw new Error("--contract is not a valid contract address (C...)");
  if (!StrKey.isValidContract(values.registry!)) throw new Error("--registry is not a valid contract address (C...)");
  const attesters = values.attester ?? [];
  if (attesters.length === 0) throw new Error("Missing required option --attester (who do you trust?)");
  for (const a of attesters) {
    if (!StrKey.isValidEd25519PublicKey(a) && !StrKey.isValidContract(a)) throw new Error(`Invalid attester address: ${a}`);
  }

  const reader = createChainReader(new rpc.Server(values["rpc-url"]!), values["network-passphrase"]!);
  const result = await verifyContract(reader, {
    contractId,
    registryId: values.registry!,
    attesters,
    report: values.report ? readFileSync(values.report) : undefined,
  });

  const built = values.source ? buildFromSource(values.source) : undefined;
  const sourceMatches = built ? built.wasm_hash === result.wasm_hash : undefined;

  if (values.json) console.log(JSON.stringify({ ...result, source_matches: sourceMatches }, null, 2));
  else {
    print(result);
    if (built) {
      console.log(
        sourceMatches
          ? "SOURCE MATCHES: rebuilding the source produced the wasm this contract is running."
          : `SOURCE MISMATCH: the source builds to ${built.wasm_hash} (check your rustc and Stellar CLI versions).`,
      );
    }
  }
  return sourceMatches === false ? 5 : EXIT_CODES[result.verdict];
}
