/**
 * "What did the attesters I trust record about the code this contract is running?"
 * Pure logic: chain access is injected so it can be tested offline.
 */
import { sha256Hex } from "./report.js";

export interface AttestationRecord {
  report_hash: string;
  ruleset: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  reachable_high_plus: number;
  report_uri: string;
  timestamp: number;
  ledger: number;
}

export interface ChainReader {
  /** Hex SHA-256 of the wasm the contract is running right now. */
  wasmHash(contractId: string): Promise<string>;
  attestation(registryId: string, wasmHash: string, attester: string): Promise<AttestationRecord | null>;
}

export type Verdict = "no_attestation" | "report_mismatch" | "findings_reported" | "no_high_findings_reported";

export const EXIT_CODES: Record<Verdict, number> = {
  no_high_findings_reported: 0,
  no_attestation: 2,
  findings_reported: 3,
  report_mismatch: 4,
};

export interface AttesterResult {
  attester: string;
  record: AttestationRecord | null;
  /** Only set when a report file was supplied and this attester has a record. */
  report_matches?: boolean;
}

export interface VerifyResult {
  contract_id: string;
  registry_id: string;
  wasm_hash: string;
  attestations: AttesterResult[];
  verdict: Verdict;
}

export interface VerifyInput {
  contractId: string;
  registryId: string;
  attesters: string[];
  /** Bytes of a report.full.json to check against the on-chain report_hash. */
  report?: Uint8Array;
}

/** A report matches only if its bytes hash to report_hash AND it is about this wasm. */
function reportMatches(report: Uint8Array, record: AttestationRecord, wasmHash: string): boolean {
  if (sha256Hex(report) !== record.report_hash) return false;
  try {
    const parsed = JSON.parse(Buffer.from(report).toString("utf8")) as { wasm_hash?: unknown };
    return parsed.wasm_hash === wasmHash;
  } catch {
    return false;
  }
}

export async function verifyContract(reader: ChainReader, input: VerifyInput): Promise<VerifyResult> {
  if (input.attesters.length === 0) throw new Error("At least one trusted attester is required");
  const wasm_hash = await reader.wasmHash(input.contractId);

  const attestations: AttesterResult[] = [];
  for (const attester of new Set(input.attesters)) {
    const record = await reader.attestation(input.registryId, wasm_hash, attester);
    const result: AttesterResult = { attester, record };
    if (record && input.report) result.report_matches = reportMatches(input.report, record, wasm_hash);
    attestations.push(result);
  }

  const found = attestations.filter((a) => a.record !== null);
  let verdict: Verdict;
  if (found.length === 0) verdict = "no_attestation";
  else if (input.report && !found.some((a) => a.report_matches)) verdict = "report_mismatch";
  else if (found.some((a) => a.record!.reachable_high_plus > 0)) verdict = "findings_reported";
  else verdict = "no_high_findings_reported";

  return { contract_id: input.contractId, registry_id: input.registryId, wasm_hash, attestations, verdict };
}
