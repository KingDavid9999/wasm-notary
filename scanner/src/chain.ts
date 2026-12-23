/** Soroban RPC implementation of ChainReader. Read-only: nothing is signed or submitted. */
import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  nativeToScVal,
  rpc,
  scValToNative,
  TransactionBuilder,
} from "@stellar/stellar-sdk";
import { sha256Hex } from "./report.js";
import type { AttestationRecord, ChainReader } from "./verify.js";

export type RpcLike = Pick<rpc.Server, "getContractWasmByContractId" | "simulateTransaction">;

interface RawRecord {
  report: {
    report_hash: Uint8Array;
    ruleset: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
    reachable_high_plus: number;
    report_uri: string;
  };
  timestamp: bigint | number;
  ledger: number;
}

export function decodeRecord(raw: unknown): AttestationRecord | null {
  if (raw === null || raw === undefined) return null;
  const r = raw as RawRecord;
  if (!r.report || !r.report.report_hash) throw new Error("Unexpected response from the registry: not an attestation record");
  return {
    report_hash: Buffer.from(r.report.report_hash).toString("hex"),
    ruleset: String(r.report.ruleset),
    critical: Number(r.report.critical),
    high: Number(r.report.high),
    medium: Number(r.report.medium),
    low: Number(r.report.low),
    reachable_high_plus: Number(r.report.reachable_high_plus),
    report_uri: String(r.report.report_uri),
    timestamp: Number(r.timestamp),
    ledger: Number(r.ledger),
  };
}

export function createChainReader(server: RpcLike, networkPassphrase: string): ChainReader {
  return {
    async wasmHash(contractId) {
      return sha256Hex(await server.getContractWasmByContractId(contractId));
    },

    async attestation(registryId, wasmHash, attester) {
      // Simulation needs a source account but never checks it exists or signs anything.
      const source = new Account(Keypair.random().publicKey(), "0");
      const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase })
        .addOperation(
          new Contract(registryId).call(
            "get",
            nativeToScVal(Buffer.from(wasmHash, "hex"), { type: "bytes" }),
            new Address(attester).toScVal(),
          ),
        )
        .setTimeout(30)
        .build();

      const sim = await server.simulateTransaction(tx);
      if (rpc.Api.isSimulationError(sim)) throw new Error(`Registry lookup failed: ${sim.error}`);
      if (!sim.result) throw new Error("Registry lookup returned no result");
      return decodeRecord(scValToNative(sim.result.retval));
    },
  };
}
