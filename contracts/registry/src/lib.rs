#![no_std]
//! Attestation registry.
//!
//! Records "attester X ran ruleset R against the contract whose wasm hash is H and
//! got this result". It does NOT prove a contract is safe: an attestation is only
//! as trustworthy as the attester, so consumers choose which attesters to trust.
//!
//! Storage is one persistent entry per (wasm_hash, attester), latest-wins. Older
//! results are not kept in storage (unbounded growth); they live in emitted events.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, BytesN, Env,
    String,
};

/// TTL values assume ~5s ledgers (17,280 per day). Faster ledgers cover less wall-clock time.
const LEDGERS_PER_DAY: u32 = 17_280;
const TTL_THRESHOLD: u32 = 30 * LEDGERS_PER_DAY;
const TTL_EXTEND_TO: u32 = 60 * LEDGERS_PER_DAY;

const MAX_RULESET_LEN: u32 = 64;
const MAX_URI_LEN: u32 = 256;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// Report failed validation (empty/oversized fields, or inconsistent counts).
    InvalidReport = 1,
    /// No attestation exists for this (wasm_hash, attester).
    NotFound = 2,
}

/// What the attester submits.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    /// SHA-256 of the canonical report JSON (the full report lives off-chain).
    pub report_hash: BytesN<32>,
    /// Tools and versions used, e.g. "scout-0.3.x+reach-0.1".
    pub ruleset: String,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    /// Critical/high findings reachable from a public contract entry point.
    pub reachable_high_plus: u32,
    /// Where to fetch the full report (may be empty).
    pub report_uri: String,
}

/// What gets stored: the report plus values the contract sets itself.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub report: Report,
    /// `env.ledger().timestamp()`. Check the unit on the target protocol version (P30 added ms timestamps).
    pub timestamp: u64,
    pub ledger: u32,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Record(BytesN<32>, Address),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attested {
    #[topic]
    pub wasm_hash: BytesN<32>,
    #[topic]
    pub attester: Address,
    pub report_hash: BytesN<32>,
    pub critical: u32,
    pub high: u32,
    pub reachable_high_plus: u32,
}

#[contract]
pub struct AttestationRegistry;

fn validate(report: &Report) -> Result<(), Error> {
    let ruleset_len = report.ruleset.len();
    if ruleset_len == 0 || ruleset_len > MAX_RULESET_LEN {
        return Err(Error::InvalidReport);
    }
    if report.report_uri.len() > MAX_URI_LEN {
        return Err(Error::InvalidReport);
    }
    if report.reachable_high_plus > report.critical.saturating_add(report.high) {
        return Err(Error::InvalidReport);
    }
    Ok(())
}

#[contractimpl]
impl AttestationRegistry {
    /// Store (or replace) `attester`'s result for `wasm_hash`. Anyone can attest to any
    /// hash; trust comes from who the attester is, not from this contract.
    pub fn attest(
        env: Env,
        attester: Address,
        wasm_hash: BytesN<32>,
        report: Report,
    ) -> Result<(), Error> {
        attester.require_auth();
        validate(&report)?;

        let record = Record {
            report: report.clone(),
            timestamp: env.ledger().timestamp(),
            ledger: env.ledger().sequence(),
        };
        let key = DataKey::Record(wasm_hash.clone(), attester.clone());
        env.storage().persistent().set(&key, &record);
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);

        Attested {
            wasm_hash,
            attester,
            report_hash: report.report_hash,
            critical: report.critical,
            high: report.high,
            reachable_high_plus: report.reachable_high_plus,
        }
        .publish(&env);
        Ok(())
    }

    /// Latest record for this (wasm_hash, attester), if any.
    pub fn get(env: Env, wasm_hash: BytesN<32>, attester: Address) -> Option<Record> {
        env.storage()
            .persistent()
            .get(&DataKey::Record(wasm_hash, attester))
    }

    /// Anyone can extend an existing attestation's TTL so it doesn't expire.
    pub fn bump(env: Env, wasm_hash: BytesN<32>, attester: Address) -> Result<(), Error> {
        let key = DataKey::Record(wasm_hash, attester);
        if !env.storage().persistent().has(&key) {
            return Err(Error::NotFound);
        }
        env.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(())
    }
}

#[cfg(test)]
mod test;
