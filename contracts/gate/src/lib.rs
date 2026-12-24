#![no_std]
//! Payment vault for AI agents that only pays contracts whose CURRENT code has a clean
//! attestation from an attester the owner trusts.
//!
//! The check reads the target's wasm hash at payment time, so upgrading a payee's code
//! removes its clearance until the new code is attested. It does not prove a payee is
//! safe: it enforces the owner's choice of whom to believe.

use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype, panic_with_error, token,
    Address, BytesN, Env, Executable, String, Vec,
};

/// Field names mirror contracts/registry.
#[contracttype]
#[derive(Clone)]
pub struct Report {
    pub report_hash: BytesN<32>,
    pub ruleset: String,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub reachable_high_plus: u32,
    pub report_uri: String,
}

#[contracttype]
#[derive(Clone)]
pub struct Record {
    pub report: Report,
    pub timestamp: u64,
    pub ledger: u32,
}

#[contractclient(name = "RegistryClient")]
pub trait Registry {
    fn get(env: Env, wasm_hash: BytesN<32>, attester: Address) -> Option<Record>;
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    NotAContract = 1,
    NotAttested = 2,
    FindingsReported = 3,
    Stale = 4,
    OverPaymentCap = 5,
    OverDailyCap = 6,
    BadAmount = 7,
    /// Some clean attestations, but fewer than the owner requires.
    QuorumNotMet = 8,
    InvalidPolicy = 9,
}

#[contracttype]
#[derive(Clone)]
pub struct Policy {
    pub owner: Address,
    pub agent: Address,
    pub registry: Address,
    pub token: Address,
    pub attesters: Vec<Address>,
    /// How many different attesters must each have a fresh, clean record.
    pub min_attestations: u32,
    pub per_payment: i128,
    pub per_day: i128,
    /// Oldest attestation accepted, in seconds.
    pub max_age: u64,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Policy,
    Spent,
}

#[contractevent]
pub struct Paid {
    #[topic]
    pub payee: Address,
    pub wasm_hash: BytesN<32>,
    pub amount: i128,
}

const DAY: u64 = 86_400;
const TTL_THRESHOLD: u32 = 30 * 17_280;
const TTL_EXTEND_TO: u32 = 60 * 17_280;

#[contract]
pub struct NotaryGate;

fn policy(env: &Env) -> Policy {
    env.storage()
        .instance()
        .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    env.storage().instance().get(&DataKey::Policy).unwrap()
}

/// A duplicated attester would count twice toward the quorum, so it is rejected.
fn check_policy(env: &Env, p: &Policy) {
    let n = p.attesters.len();
    let duplicated = (0..n).any(|i| (i + 1..n).any(|j| p.attesters.get(i) == p.attesters.get(j)));
    if duplicated || p.min_attestations == 0 || p.min_attestations > n {
        panic_with_error!(env, Error::InvalidPolicy);
    }
}

/// The clearance rule. `min_attestations` trusted attesters need a fresh clean record, and
/// any trusted attester reporting a reachable high/critical finding vetoes.
fn clearance(env: &Env, p: &Policy, payee: &Address) -> Result<BytesN<32>, Error> {
    let hash = match payee.executable() {
        Some(Executable::Wasm(h)) => h,
        _ => return Err(Error::NotAContract),
    };
    let registry = RegistryClient::new(env, &p.registry);
    let now = env.ledger().timestamp();
    let mut fresh = 0u32;
    let mut stale = false;
    for attester in p.attesters.iter() {
        if let Some(rec) = registry.get(&hash, &attester) {
            if rec.report.reachable_high_plus > 0 {
                return Err(Error::FindingsReported);
            }
            if now.saturating_sub(rec.timestamp) <= p.max_age {
                fresh += 1;
            } else {
                stale = true;
            }
        }
    }
    if fresh >= p.min_attestations {
        Ok(hash)
    } else if stale {
        Err(Error::Stale)
    } else if fresh > 0 {
        Err(Error::QuorumNotMet)
    } else {
        Err(Error::NotAttested)
    }
}

#[contractimpl]
impl NotaryGate {
    pub fn __constructor(env: Env, policy: Policy) {
        check_policy(&env, &policy);
        env.storage().instance().set(&DataKey::Policy, &policy);
    }

    /// Read-only: would a payment to `payee` pass the code check right now?
    pub fn check(env: Env, payee: Address) -> Result<BytesN<32>, Error> {
        clearance(&env, &policy(&env), &payee)
    }

    /// The agent asks the vault to pay. The vault holds the funds, the agent never does.
    pub fn pay(env: Env, payee: Address, amount: i128) -> Result<(), Error> {
        let p = policy(&env);
        p.agent.require_auth();
        if amount <= 0 {
            return Err(Error::BadAmount);
        }
        if amount > p.per_payment {
            return Err(Error::OverPaymentCap);
        }
        let wasm_hash = clearance(&env, &p, &payee)?;

        let today = env.ledger().timestamp() / DAY;
        let (day, spent): (u64, i128) = env
            .storage()
            .instance()
            .get(&DataKey::Spent)
            .unwrap_or((today, 0));
        let total = if day == today { spent } else { 0 }
            .checked_add(amount)
            .ok_or(Error::OverDailyCap)?;
        if total > p.per_day {
            return Err(Error::OverDailyCap);
        }
        env.storage()
            .instance()
            .set(&DataKey::Spent, &(today, total));

        token::TokenClient::new(&env, &p.token).transfer(
            &env.current_contract_address(),
            &payee,
            &amount,
        );
        Paid {
            payee,
            wasm_hash,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Owner can always take funds back.
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        let p = policy(&env);
        p.owner.require_auth();
        token::TokenClient::new(&env, &p.token).transfer(
            &env.current_contract_address(),
            &to,
            &amount,
        );
    }

    /// Owner replaces the policy (rotate the agent, change trust or limits).
    pub fn set_policy(env: Env, new_policy: Policy) {
        policy(&env).owner.require_auth();
        check_policy(&env, &new_policy);
        env.storage().instance().set(&DataKey::Policy, &new_policy);
    }
}

#[cfg(test)]
mod test;
