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

## Testnet deployment

- Network: Stellar testnet
- Registry contract: `CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7`
  ([view](https://lab.stellar.org/r/testnet/contract/CAG2SEREBRTRZB4RSUARBCTHBNDSDPKK66HURM7NMPEEHMOFKHIQ6KJ7))
- Deploy tx: `2ae508e6bb6947c52b2bd963420d1c0e5e88349f5dcd7c9064f64369d4961948`
- Smoke-test attestation tx: `0546746ab40d624d91215b2c9dfb01f57fc935c3dcf0f48bc148255c474224b1`
  (placeholder report data, run by hand to test the contract; not a real scan)