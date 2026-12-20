# scanner

Turns SARIF output from a scanner (for example Scout) into a deterministic report whose SHA-256 can be attested on-chain in the wasm-notary registry.

## Use

    npm install
    npm test
    node dist/cli.js report --sarif <scanner.sarif> --wasm-hash <64-hex> --ruleset "<tool>@<version>" --out-dir out

Outputs:

- `report.full.json`: the full report, written byte-for-byte as hashed. `sha256(file)` equals the on-chain `report_hash`, so anyone can verify it.
- `report.contract.json`: the `Report` struct for the registry's `attest` function.

## Status and assumptions

- Zero runtime dependencies. Requires Node 22.12+.
- Tested on hand-written SARIF samples in `fixtures/`, not yet on real Scout output.
- Severity mapping (security-severity score, then SARIF level) is an assumption; override per rule with `--override rule=severity`.
- Reachability analysis is not implemented yet. Until it is, every critical/high finding is counted in `reachable_high_plus` (it only drops out if proven unreachable).
- Use `--strip-prefix` so file paths, and therefore the hash, are the same on every machine.
