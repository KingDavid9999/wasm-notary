# wasm-notary

**AI agents that can only pay code that has been checked.** Built on Soroban for Stellar Hacks: Full Orbit.

An agent's funds sit in a vault contract. It pays another contract only if the code that contract is running **right now** has a clean attestation from someone the owner trusts. If the payee upgrades, the clearance is gone until the new code is checked.

> An attestation says "attester X ran ruleset R on wasm hash H and got this result". It is **not** proof that a contract is safe, and it complements audits rather than replacing them.

## The problem

Agents on Stellar can now hold wallets and pay for services. Spending caps and allowlists limit how much and whom, but an allowlisted contract can be upgraded to different code at the same address. In a December 2026 snapshot of the [Stellar Ecosystem Database](https://github.com/lumenloop/stellar-ecosystem-db), 58 of 998 listed projects had a recorded audit (audit data from [Soroban Security](https://sorobansecurity.com)); not every listed project ships contracts and the data may be incomplete.

## Live on testnet

One run of `demo/run.mjs`:

| Step | Result | Evidence |
|---|---|---|
| Agent pays the unchecked service | refused `NotAttested` | rejected in simulation, no transaction |
| Version 1 scanned and attested | 0 reachable high/critical | [attest](https://stellar.expert/explorer/testnet/tx/55ee04b89efa7de7d863c215a2fbf516f3b4c4811f494589b44ef822d51fa87f) |
| Agent pays 10 XLM | **paid** | [payment](https://stellar.expert/explorer/testnet/tx/4775b079b466ea988bf129f66ff21ac720b667f4685a2491f63f73d94d8cf2a2) |
| Service upgrades to version 2 | next payment refused `NotAttested` | [upgrade](https://stellar.expert/explorer/testnet/tx/17d4757a28ef1e01495349cc7dbb0b1ec3d64842cfd0ba536b41a41bd8b94d63) |
| Version 2 (planted missing-auth bug) scanned and attested | refused `FindingsReported` | [attest](https://stellar.expert/explorer/testnet/tx/55ddb2a271d286cd27d5a630ce689c48f218b2fe785850015b54e584c3bbca28) |

![Terminal output of the demo run](docs/demo-run.png)

| Contract | ID |
|---|---|
| Attestation registry | [`CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7`](https://lab.stellar.org/r/testnet/contract/CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7) |
| Agent vault (gate) from that run | [`CDDH7CN6UAYKBBLIKNHE7RT3RZQSSWPTGZ4BQREEWKIVISQDFD7NK4YR`](https://lab.stellar.org/r/testnet/contract/CDDH7CN6UAYKBBLIKNHE7RT3RZQSSWPTGZ4BQREEWKIVISQDFD7NK4YR) |
| Demo service from that run | [`CDTAPXZNANIFKIT2XG5RFLVQXE3NTNE6B76XVL7QKFNWUUJ6DEJJOCYG`](https://lab.stellar.org/r/testnet/contract/CDTAPXZNANIFKIT2XG5RFLVQXE3NTNE6B76XVL7QKFNWUUJ6DEJJOCYG) |

## How to run

**Setup:** Node 22.12+, Rust 1.91+ with the `wasm32v1-none` target, and [Stellar CLI](https://developers.stellar.org/docs/tools/cli). No keys or funds of your own: the demo creates and funds fresh testnet identities (they are saved in your Stellar CLI config).

    git clone https://github.com/KingDavid9999/wasm-notary
    cd wasm-notary
    rustup target add wasm32v1-none
    stellar contract build
    cd scanner && npm install && npm run build && cd ..

**Start the demo:**

    node demo/run.mjs

Optional environment variables: `STELLAR_BIN` (path to the CLI), `WASM_NOTARY_REGISTRY` (another registry contract).

### Check without the CLI or Rust

Only Node is needed. From `scanner/`, after `npm install && npm run build`:

    node dist/cli.js verify --contract CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7 --attester GBBE25THTDSKVCB4MOH37VMEI2YI5O7MJVH7GS3LHJDW5ITQWPAYSBEZ --report ../reports/registry/report.full.json

    node dist/cli.js scan --source fixtures/vulnerable --wasm-hash 0000000000000000000000000000000000000000000000000000000000000000 --out-dir out

The first reads testnet and should print `ATTESTED` with `report file: matches`. The second finds the problems planted in a deliberately vulnerable contract.

## How it works

1. **Scan** (`scanner/`): six built-in Soroban checks plus reachability analysis that marks each finding `reachable`, `unreachable` or `unknown`, with the call path. SARIF 2.1.0 from other tools can be merged in.
2. **Attest** (`contracts/registry`): the report's SHA-256 and finding counts are stored per (wasm hash, attester). The attester must authorize.
3. **Gate** (`contracts/gate`): at payment time the vault reads the payee's wasm hash and asks the registry. It refuses if no trusted attester has a record, if it is too old, if any trusted attester reports a reachable high/critical finding, if the payee is not a Wasm contract, or if a per-payment or daily cap would be exceeded. The owner sets attesters and limits and can withdraw at any time.

Rules and the reachability method: [scanner/README.md](scanner/README.md).

## For AI agents (MCP)

`scan_contract`, `get_attestation` and `verify_contract` are exposed over MCP. `.vscode/mcp.json` configures VS Code: build the scanner, start the server, and ask in agent mode:

> Use the wasm-notary verify_contract tool to verify contract CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7

![An agent verifying a contract through MCP](docs/agent-verify.png)

The MCP server holds no keys, reads and writes only inside its root, and will not trust attesters outside a configured list. It does not make payments; the vault is called directly.

## Tests

    cargo test                       # 11 registry + 7 gate
    cd scanner && npm test           # 92 scanner and MCP tests

## Limits and unfinished work

- The vault enforces whom the owner chooses to believe. In the demo the attester is the demo's own key.
- Nothing proves a wasm was built from the scanned source; the attester asserts that.
- Only the payee's own code is checked, not the contracts it calls.
- The checks are heuristics with false positives and negatives. Reachability is name-based and conservative.
- SARIF import is tested with hand-written samples only.
- The contracts are unaudited. Testnet only.
- Not built: x402 payments.
- Attestations are persistent entries extended for about 60 days (assuming 5 s ledgers); anyone can call `bump`.

## Related work

Other Stellar projects scan Soroban contracts and record results on-chain, or cap what agent wallets can spend. This project connects the two: the payment itself depends on the record for the payee's current code. The author also maintains [AuditGate](https://github.com/KingDavid9999/auditgate); no code from it is used here.

## License

MIT