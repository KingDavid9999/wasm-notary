/**
 * MCP server (stdio) exposing wasm-notary to AI agents.
 *
 * Safety choices, because the caller is a model that can be prompt-injected:
 *  - the server holds no keys; by default nothing is signed or submitted
 *  - payments are possible only if the owner configures a vault and a CLI identity
 *  - files are only read or written inside WASM_NOTARY_ROOT (default: the working directory)
 *  - the registry and RPC URL come from the environment, never from tool arguments
 *  - if WASM_NOTARY_TRUSTED_ATTESTERS is set, the agent cannot trust anyone else
 */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StrKey } from "@stellar/stellar-sdk";
import { z } from "zod";
import { registerPaymentTools, type PaymentConfig } from "./pay.js";
import { sha256Hex, normalizeWasmHash } from "./report.js";
import { buildScan, writeReport } from "./scan.js";
import { verifyContract, type ChainReader } from "./verify.js";

export interface ServerConfig {
  root: string;
  registryId: string;
  trustedAttesters: string[];
  chain: ChainReader;
  /** Payment tools exist only when the owner configured a vault and identity. */
  payments?: PaymentConfig;
}

const MAX_FINDINGS = 50;

/** Resolve a path and refuse anything (including via symlinks) that lands outside root. */
export function resolveInside(root: string, path: string): string {
  const realRoot = realpathSync(root);
  const target = resolve(realRoot, path);
  let existing = target;
  while (!existsSync(existing) && dirname(existing) !== existing) existing = dirname(existing);
  const real = join(realpathSync(existing), relative(existing, target));
  const rel = relative(realRoot, real);
  if (rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) {
    throw new Error(`Path is outside the allowed root: ${path}`);
  }
  return real;
}

function pickAttesters(config: ServerConfig, requested: string[] | undefined): string[] {
  const chosen = requested?.length ? requested : config.trustedAttesters;
  if (chosen.length === 0) throw new Error("No attesters: pass `attesters` or set WASM_NOTARY_TRUSTED_ATTESTERS");
  for (const a of chosen) {
    if (!StrKey.isValidEd25519PublicKey(a) && !StrKey.isValidContract(a)) throw new Error(`Invalid attester address: ${a}`);
    if (config.trustedAttesters.length > 0 && !config.trustedAttesters.includes(a)) {
      throw new Error(`Attester is not in the configured trusted list: ${a}`);
    }
  }
  return chosen;
}

const text = (value: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] });

export function createServer(config: ServerConfig): McpServer {
  const server = new McpServer({ name: "wasm-notary", version: "0.1.0" });

  server.registerTool(
    "scan_contract",
    {
      title: "Scan a Soroban contract",
      description:
        "Run built-in security heuristics and reachability analysis on Soroban Rust source. Returns findings and a report hash. " +
        "Does not submit anything on-chain. Findings are heuristics, not proof of safety or of a bug.",
      inputSchema: {
        source_dir: z.string().describe("Contract source directory, inside the allowed root"),
        wasm_path: z.string().optional().describe("Compiled .wasm; its SHA-256 is the wasm hash"),
        wasm_hash: z.string().optional().describe("64 hex characters, if there is no wasm file"),
        out_dir: z.string().optional().describe("If set, write report.full.json and report.contract.json here"),
      },
    },
    async ({ source_dir, wasm_path, wasm_hash, out_dir }) => {
      if (Boolean(wasm_path) === Boolean(wasm_hash)) throw new Error("Give exactly one of wasm_path or wasm_hash");
      const hash = wasm_path ? sha256Hex(readFileSync(resolveInside(config.root, wasm_path))) : normalizeWasmHash(wasm_hash!);
      const built = buildScan({ sourceDir: resolveInside(config.root, source_dir), builtin: true, wasmHash: hash });
      const written = out_dir ? writeReport(built, resolveInside(config.root, out_dir)) : undefined;
      return text({
        wasm_hash: hash,
        report: built.contract,
        entry_points: built.full.reachability_analysis?.entry_points ?? [],
        findings: built.full.findings.slice(0, MAX_FINDINGS),
        findings_omitted: Math.max(0, built.full.findings.length - MAX_FINDINGS),
        written,
      });
    },
  );

  server.registerTool(
    "get_attestation",
    {
      title: "Get attestations for a wasm hash",
      description: "Read what trusted attesters recorded in the registry for a wasm hash. Read-only.",
      inputSchema: {
        wasm_hash: z.string().describe("64 hex characters"),
        attesters: z.array(z.string()).max(10).optional().describe("Attester addresses (G... or C...)"),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ wasm_hash, attesters }) => {
      const hash = normalizeWasmHash(wasm_hash);
      const results = [];
      for (const attester of pickAttesters(config, attesters)) {
        results.push({ attester, record: await config.chain.attestation(config.registryId, hash, attester) });
      }
      return text({ wasm_hash: hash, registry_id: config.registryId, attestations: results });
    },
  );

  server.registerTool(
    "verify_contract",
    {
      title: "Verify a deployed contract",
      description:
        "Read the wasm hash a deployed contract is running and check what trusted attesters recorded for it. Read-only. " +
        "A clean verdict means no reachable high or critical findings were reported, not that the contract is safe.",
      inputSchema: {
        contract_id: z.string().describe("Deployed contract address (C...)"),
        attesters: z.array(z.string()).max(10).optional().describe("Attester addresses (G... or C...)"),
        report_path: z.string().optional().describe("report.full.json to check against the on-chain hash"),
      },
      annotations: { readOnlyHint: true },
    },
    async ({ contract_id, attesters, report_path }) => {
      if (!StrKey.isValidContract(contract_id)) throw new Error("contract_id is not a valid contract address (C...)");
      return text(
        await verifyContract(config.chain, {
          contractId: contract_id,
          registryId: config.registryId,
          attesters: pickAttesters(config, attesters),
          report: report_path ? readFileSync(resolveInside(config.root, report_path)) : undefined,
        }),
      );
    },
  );

  if (config.payments) registerPaymentTools(server, config.payments);
  return server;
}
