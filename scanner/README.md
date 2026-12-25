# scanner

Scans a Soroban contract's source (built-in checks plus reachability analysis), optionally merges another analyzer's SARIF output, and produces a deterministic report whose SHA-256 can be attested on-chain in the wasm-notary registry.

## Use

    npm install
    npm test

Scan a contract's source (nothing else to install):

    node dist/cli.js scan --source ../contracts/registry --wasm ../target/wasm32v1-none/release/attestation_registry.wasm --out-dir out

`--wasm` hashes the compiled contract for you; use `--wasm-hash <64-hex>` instead if you only have the hash. Add `--sarif results.sarif` to merge in findings from another analyzer, or use the `report` command to turn a SARIF file alone into a report.

Outputs:

- `report.full.json`: the full report, written byte-for-byte as hashed. `sha256(file)` equals the on-chain `report_hash`, so anyone can verify it.
- `report.contract.json`: the `Report` struct for the registry's `attest` function.

## Verify a deployed contract

    node dist/cli.js verify --contract <C...> --attester <G...> [--report report.full.json]

Reads the wasm hash the contract is running right now, then looks up what each attester **you** name recorded for that exact hash in the registry. It is read-only: nothing is signed or submitted. There is no default trusted attester.

With `--report`, it also checks that the file hashes to the on-chain `report_hash` and is about that wasm.

Exit codes, for agents and CI: `0` attested with no reachable high/critical findings, `2` not attested by your attesters, `3` reachable high/critical findings reported, `4` report file does not match, `1` error. An attestation is what an attester recorded, not proof that the contract is safe.

## MCP server (for AI agents)

    npm run build
    node dist/mcp-main.js

Tools: `scan_contract`, `get_attestation`, `verify_contract`. Example client entry (adjust the paths):

    {
      "command": "node",
      "args": ["/path/to/wasm-notary/scanner/dist/mcp-main.js"],
      "env": {
        "WASM_NOTARY_ROOT": "/path/to/wasm-notary",
        "WASM_NOTARY_TRUSTED_ATTESTERS": "G..."
      }
    }

The server holds no keys, and submits nothing unless you configure payments (below). It only reads and writes inside `WASM_NOTARY_ROOT`. The registry (`WASM_NOTARY_REGISTRY`) and RPC URL (`WASM_NOTARY_RPC_URL`) come from the environment, not from the agent, and when a trusted list is set the agent cannot add attesters.

## Tie the report to the wasm

    node dist/cli.js scan --source ../contracts/demo-payee --build --wasm-hash <deployed hash> --out-dir out

`--build` compiles the source and refuses unless it produces that hash. It also refuses local code from outside the source folder, build scripts, `include!` and `#[path]`, so nothing from your project is compiled without being scanned. Third-party crates are not scanned. The report records the source hash and the rustc and Stellar CLI versions.

Anyone can repeat the check: `verify ... --source <contract crate dir>`. A matching hash needs the same compiler and CLI versions. Compiling runs build scripts and macros, so only build source you would run; the MCP server does not build.

## Letting an agent pay

    node ../demo/setup-agent.mjs

This creates a testnet vault and writes `demo/out/agent.json`. When `WASM_NOTARY_AGENT_CONFIG` points to it, the server adds `check_payee` and `pay_service`. The server still holds no keys: it runs the Stellar CLI with the identity the owner named, and only the vault's `check` and `pay`. The vault contract enforces clearance and limits, so instructions to the model cannot override them.

## Built-in checks

Heuristics over a token-level view of the source and the call graph. They catch common mechanical mistakes; they do not prove anything. Expect false positives and false negatives (for example, storage handles passed around in variables, or auth done in a way the checks do not know about).

| Rule | Severity | Flags |
|---|---|---|
| `wn/unprotected-upgrade` | critical | `update_current_contract` / `update_current_contract_wasm` reachable from an entry point with no `require_auth` on the path |
| `wn/missing-auth` | high | an entry point that writes storage with no `require_auth` in it or anything it references |
| `wn/reinitializable` | high | an `initialize`-style entry point that writes storage with no `has`/`get` existence check |
| `wn/ttl-not-extended` | medium | persistent storage written with no `extend_ttl` in the function or what it references |
| `wn/overflow-checks-disabled` | medium | the release profile does not set `overflow-checks = true` |
| `wn/panic-in-contract-code` | low | `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!` in non-test code |

`__constructor` is exempt from the auth and re-initialization checks because it only runs at deployment.

## Reachability analysis

`scan` always runs this. With `report`, pass `--source <dir>` (the contract's Rust source root) to get it. Every finding is marked:

- `reachable`: the code it sits in can run when someone calls the deployed contract. The report records the evidence, e.g. `entry point Vault::withdraw` or `call path: set_admin -> store_admin`.
- `unreachable`: the code is test-only, or nothing in the analyzed source mentions the function it sits in.
- `unknown`: the analysis cannot place the finding (constants/types, a file it was not given, an ambiguous path, or no `#[contractimpl]` entry points found). `unknown` is never treated as safe.

How it works: entry points are the `pub fn`s in `#[contractimpl]` blocks (all methods, for trait impls). The call graph is name-based and deliberately over-approximate: a function counts as referenced if its name appears anywhere in another function's body (calls, method calls, function pointers, macro arguments). Name collisions can make code look reachable, never the reverse.

Not modelled: code generated by macros we cannot see, and calls into other crates whose source was not provided.

Example:

    node dist/cli.js report --sarif scout.sarif --wasm-hash <hex> --ruleset "scout@x" --source ../contracts/registry --out-dir out

`reachable_high_plus` on-chain counts critical/high findings that are reachable **or unknown**; only findings proven unreachable are excluded. The full report lists the exact breakdown.

## Status and assumptions

- `scan` and `report` use no runtime libraries. `verify` and the MCP server use pinned libraries (Stellar SDK, MCP SDK, zod); `axios` is overridden to a patched release. Requires Node 22.12+.
- SARIF ingestion is tested on hand-written samples in `fixtures/`, not on real analyzer output yet.
- `fixtures/vulnerable` is a deliberately vulnerable contract used to test the built-in checks.
- Severity mapping (security-severity score, then SARIF level) is an assumption; override per rule with `--override rule=severity`.
- Without `--source`, no reachability analysis runs and every critical/high finding is counted in `reachable_high_plus`.
- Use `--strip-prefix` so file paths, and therefore the hash, are the same on every machine.
