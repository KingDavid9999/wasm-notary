# wasm-notary

On-chain attestation registry for automated Soroban contract checks, built for Stellar Hacks: Full Orbit.

An attestation says "attester X ran ruleset R against the contract with wasm hash H and got this result."
It is **not** proof that a contract is safe, and it complements audits rather than replacing them.
Consumers decide which attesters to trust.

## Status (update as you go)

- [x] `contracts/registry`: attestation registry contract + 11 unit tests (passing locally)
- [ ] Testnet deployment (contract ID: TBD)
- [ ] Scanner orchestrator: ingest Scout SARIF, add reachability, produce report + hash
- [ ] MCP server / CLI (`scan_contract`, `get_attestation`, `verify_contract`)
- [ ] x402 pay-per-scan
- [ ] Smart-account spending-limit guardrails for the paying agent

## How to run the tests

Requires Rust 1.91+ (soroban-sdk 30.0.0).

    cargo test -p attestation-registry

## Build for deploy

    stellar contract build
