#!/usr/bin/env node
/** Starts the MCP server over stdio. Configuration comes from environment variables. */
import { existsSync, readFileSync } from "node:fs";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Networks, rpc } from "@stellar/stellar-sdk";
import { createChainReader } from "./chain.js";
import { createServer } from "./mcp.js";
import { cliRunner } from "./pay.js";
import { DEFAULT_REGISTRY, DEFAULT_RPC } from "./verify-cli.js";

const env = process.env;
// Written by the vault owner (demo/setup-agent.mjs), read once at startup.
const agentFile = env["WASM_NOTARY_AGENT_CONFIG"];
const agent =
  agentFile && existsSync(agentFile)
    ? (JSON.parse(readFileSync(agentFile, "utf8")) as { gate: string; identity: string; services?: Record<string, string> })
    : undefined;
const server = createServer({
  root: env["WASM_NOTARY_ROOT"] || process.cwd(),
  registryId: env["WASM_NOTARY_REGISTRY"] || DEFAULT_REGISTRY,
  trustedAttesters: (env["WASM_NOTARY_TRUSTED_ATTESTERS"] ?? "").split(",").map((s) => s.trim()).filter(Boolean),
  payments: agent && { gate: agent.gate, identity: agent.identity, services: agent.services ?? {}, run: cliRunner },
  chain: createChainReader(new rpc.Server(env["WASM_NOTARY_RPC_URL"] || DEFAULT_RPC), env["WASM_NOTARY_NETWORK_PASSPHRASE"] || Networks.TESTNET),
});

await server.connect(new StdioServerTransport());
