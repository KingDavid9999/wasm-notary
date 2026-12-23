# wasm-notary

**Verifiable, on-chain records of automated security checks for Soroban contracts, bound to the contract's wasm hash.** Built for Stellar Hacks: Full Orbit.

Scan a contract's source, hash the report, record the result on Stellar, and let anyone (including an AI agent) check what was recorded for the exact code a deployed contract is running.

> An attestation says "attester X ran ruleset R on wasm hash H and got this result". It is **not** proof that a contract is safe, and it complements audits rather than replacing them.

## The problem

In a December 2026 snapshot of the [Stellar Ecosystem Database](https://github.com/lumenloop/stellar-ecosystem-db), 58 of 998 listed projects had a recorded audit (audit data from [Soroban Security](https://sorobansecurity.com)), while 441 had pushed code to GitHub in the past year. Not every listed project ships contracts and the audit data may be incomplete, but most builders have nothing a user or agent can check. Audit reports are documents; this adds a small machine-readable record for automated checks.

## Who it is for

- **Contract developers** who want to show which checks ran against their deployed code.
- **AI agents and apps** that want a signal before calling a contract.
- **Reviewers and auditors** who want to publish results under their own address.

## Try it (no keys, no wallet)

Needs Node 22.12+.

    git clone https://github.com/KingDavid9999/wasm-notary
    cd wasm-notary/scanner
    npm install
    npm run build

**1. Verify the deployed registry** (live testnet read):

    node dist/cli.js verify --contract CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7 --attester GBBE25THTDSKVCB4MOH37VMEI2YI5O7MJVH7GS3LHJDW5ITQWPAYSBEZ --report ../reports/registry/report.full.json

Expect `report file: matches` and `ATTESTED`.

**2. Reproduce the report hash** from source:

    node dist/cli.js scan --source ../contracts/registry --wasm-hash c36c0c4e0d9eb9710377f9e2a895d8a1932422665c41a82bddda3bc923a2065e --out-dir out

Expect `report_hash: fcf15af89c3663ae9f413698e013e562912ebf2c7b7953b8843eb17f8082aa91`, the value recorded on-chain.

**3. See it find problems** in a deliberately vulnerable fixture (the all-zero hash is a placeholder):

    node dist/cli.js scan --source fixtures/vulnerable --wasm-hash 0000000000000000000000000000000000000000000000000000000000000000 --out-dir out

## On testnet

| What | Value |
|---|---|
| Registry contract | [`CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7`](https://lab.stellar.org/r/testnet/contract/CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7) |
| Registry wasm hash | `c36c0c4e0d9eb9710377f9e2a895d8a1932422665c41a82bddda3bc923a2065e` |
| Deploy transaction | [`2ae508e6…1948`](https://stellar.expert/explorer/testnet/tx/2ae508e6bb6947c52b2bd963420d1c0e5e88349f5dcd7c9064f64369d4961948) |
| Scan attestation | [`0d3d7924…ea24`](https://stellar.expert/explorer/testnet/tx/0d3d79249b72fd13ff157ee150e0e34931325941bbcd9bab0105a9123134ea24) |

The attested contract is the registry itself and the attester is the project's own key, so this demonstrates the mechanism, not an independent review.

## How it works

1. **Scan** (`scanner/`): six built-in heuristics, plus reachability analysis that marks each finding `reachable`, `unreachable` or `unknown`, with the call path as evidence. SARIF 2.1.0 from other tools can be merged in.
2. **Hash**: the report is serialized canonically; `sha256(report.full.json)` is the on-chain `report_hash`.
3. **Attest** (`contracts/registry`): a Soroban contract stores one record per (wasm hash, attester) and emits an event. The attester must authorize.
4. **Verify**: read the wasm hash a contract is running now, then look up what attesters *you* choose recorded for it.

Rules, severities and the reachability method are documented in [scanner/README.md](scanner/README.md).

## For AI agents (MCP)

`scan_contract`, `get_attestation` and `verify_contract` are exposed over MCP. `.vscode/mcp.json` configures it for VS Code: run `npm install && npm run build` in `scanner/`, start the server, and ask in agent mode:

> Use the wasm-notary verify_contract tool to verify contract CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7

![An agent verifying the contract through MCP](docs/agent-verify.png)

The server holds no keys, only touches files inside its root, takes the registry and RPC URL from the environment, and will not trust attesters outside a configured list.

## Attest your own contract

Needs [Stellar CLI](https://developers.stellar.org/docs/tools/cli) and a funded testnet identity (here `dev`). From `scanner/`:

    node dist/cli.js scan --source <contract dir> --wasm <contract.wasm> --out-dir out
    stellar contract invoke --id CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7 --source dev --network testnet -- attest --attester dev --wasm_hash <printed hash> --report-file-path out/report.contract.json

## Tests

    cd scanner && npm test                      # 91 tests
    cargo test -p attestation-registry          # 11 tests, Rust 1.91+ (from the repo root)

## Limits and unfinished work

- The checks are heuristics over source text, with false positives and false negatives. Reachability is name-based and deliberately over-approximate; it does not see macro-generated code or crates whose source is not supplied.
- Nothing proves a given wasm was built from the scanned source. The attester asserts that link.
- SARIF import is tested with hand-written samples only, not real analyzer output.
- Not built: x402 pay-per-scan and smart-account spending limits for agents.
- Attestations are persistent entries extended for about 60 days (assuming 5 s ledgers); anyone can call `bump` to extend them. Testnet can be reset, which would remove them.

## Related work

The author also maintains [AuditGate](https://github.com/KingDavid9999/auditgate), a pre-audit readiness CLI. No code from it is used here.

## License

MIT