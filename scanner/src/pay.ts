/**
 * Lets an agent ask the vault to pay. The server holds no keys: it runs the Stellar CLI with
 * the identity named in the configuration. The vault contract decides; this only relays.
 * The agent can choose the payee and amount, never the vault, identity or network.
 */
import { execFile } from "node:child_process";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StrKey } from "@stellar/stellar-sdk";
import { z } from "zod";

export interface CliResult {
  code: number;
  output: string;
  timedOut: boolean;
}

export interface PaymentConfig {
  gate: string;
  /** A Stellar CLI identity name: the vault's agent. */
  identity: string;
  /** Friendly names for payees, set by the owner. */
  services: Record<string, string>;
  run(args: string[]): Promise<CliResult>;
}

const REFUSALS: Record<number, string> = {
  1: "NotAContract: the payee is not a Wasm contract",
  2: "NotAttested: no trusted attester has checked the code this payee is running",
  3: "FindingsReported: a trusted attester reported a reachable high or critical finding",
  4: "Stale: the attestations are too old",
  5: "OverPaymentCap: the amount is above the per-payment limit",
  6: "OverDailyCap: today's spending limit would be exceeded",
  7: "BadAmount: the amount must be positive",
  8: "QuorumNotMet: not enough different attesters have cleared this code",
};

export const cliRunner = (args: string[]): Promise<CliResult> =>
  new Promise((done) => {
    const bin = process.env["STELLAR_BIN"] || "stellar";
    const [cmd, argv] = bin.endsWith(".mjs") ? [process.execPath, [bin, ...args]] : [bin, args];
    execFile(cmd, argv, { timeout: 120_000, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      const code = err ? (typeof err.code === "number" ? err.code : 1) : 0;
      done({ code, output: `${stderr}\n${stdout}`, timedOut: Boolean(err?.killed) });
    });
  });

/** "2.5" XLM -> 25000000 stroops, without floating point. */
export function toStroops(xlm: string): bigint {
  const m = /^(\d{1,12})(?:\.(\d{1,7}))?$/.exec(xlm.trim());
  if (!m) throw new Error("amount_xlm must be a positive number with at most 7 decimals");
  const stroops = BigInt(m[1]!) * 10_000_000n + BigInt((m[2] ?? "").padEnd(7, "0"));
  if (stroops <= 0n) throw new Error("amount_xlm must be greater than zero");
  return stroops;
}

function resolvePayee(config: PaymentConfig, payee: string): string {
  const address = Object.hasOwn(config.services, payee) ? config.services[payee]! : payee;
  if (!StrKey.isValidContract(address)) {
    throw new Error(`Unknown payee "${payee}". Use a contract address or one of: ${Object.keys(config.services).join(", ") || "(none)"}`);
  }
  return address;
}

function refusal(output: string): string | undefined {
  const code = /Error\(Contract, #(\d+)\)/.exec(output)?.[1];
  return code ? REFUSALS[Number(code)] : undefined;
}

const reply = (value: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] });

export function registerPaymentTools(server: McpServer, config: PaymentConfig): void {
  const invoke = (call: string[]) =>
    config.run(["contract", "invoke", "--id", config.gate, "--source", config.identity, "--network", "testnet", "--", ...call]);

  server.registerTool(
    "check_payee",
    {
      title: "Would the vault pay this service?",
      description: "Ask the vault whether the code a service is running right now is cleared for payment. Moves no money.",
      inputSchema: { payee: z.string().describe("Service name or contract address") },
      annotations: { readOnlyHint: true },
    },
    async ({ payee }) => {
      const address = resolvePayee(config, payee);
      const r = await invoke(["check", "--payee", address]);
      if (r.code === 0) return reply({ payee: address, cleared: true });
      const reason = refusal(r.output);
      if (!reason) throw new Error(`Could not check the payee:\n${r.output.trim()}`);
      return reply({ payee: address, cleared: false, reason });
    },
  );

  server.registerTool(
    "pay_service",
    {
      title: "Pay a service through the vault",
      description:
        `Ask the vault to pay a service in testnet XLM. The vault contract refuses code that has not been cleared; that cannot be overridden. ` +
        `Known services: ${Object.keys(config.services).join(", ") || "none"}.`,
      inputSchema: {
        payee: z.string().describe("Service name or contract address"),
        amount_xlm: z.string().describe('Amount in XLM, for example "5"'),
      },
      annotations: { destructiveHint: true, idempotentHint: false },
    },
    async ({ payee, amount_xlm }) => {
      const address = resolvePayee(config, payee);
      const stroops = toStroops(amount_xlm);
      const r = await invoke(["pay", "--payee", address, "--amount", stroops.toString()]);
      if (r.code === 0) {
        const transaction = r.output.match(/https:\/\/stellar\.expert\/explorer\/testnet\/tx\/[0-9a-f]{64}/g)?.at(-1);
        return reply({ paid: true, payee: address, amount_xlm, transaction });
      }
      if (r.timedOut) {
        return reply({ paid: "unknown", payee: address, note: "Timed out. The payment may still have gone through: check before retrying." });
      }
      const reason = refusal(r.output);
      if (!reason) throw new Error(`Payment failed:\n${r.output.trim()}`);
      return reply({ paid: false, payee: address, reason });
    },
  );
}
