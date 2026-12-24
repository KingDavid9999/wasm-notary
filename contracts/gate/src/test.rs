extern crate std;

use super::*;
use attestation_registry::{AttestationRegistry, AttestationRegistryClient, Report as RegReport};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger as _},
};

#[contract]
struct Payee;
#[contractimpl]
impl Payee {
    pub fn ping() {}
}

struct World {
    env: Env,
    gate: NotaryGateClient<'static>,
    registry: AttestationRegistryClient<'static>,
    token: Address,
    attester: Address,
    second: Address,
    payee: Address,
}

fn world() -> World {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = 10 * DAY);
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let attester = Address::generate(&env);
    let second = Address::generate(&env);
    let registry_id = env.register(AttestationRegistry, ());
    let token = env.register_stellar_asset_contract_v2(owner.clone()).address();
    let policy = Policy {
        owner,
        agent,
        registry: registry_id.clone(),
        token: token.clone(),
        attesters: Vec::from_array(&env, [attester.clone(), second.clone()]),
        min_attestations: 1,
        per_payment: 100,
        per_day: 150,
        max_age: 30 * DAY,
    };
    let gate_id = env.register(NotaryGate, (policy,));
    token::StellarAssetClient::new(&env, &token).mint(&gate_id, &1_000);
    let payee = env.register(Payee, ());
    World {
        gate: NotaryGateClient::new(&env, &gate_id),
        registry: AttestationRegistryClient::new(&env, &registry_id),
        env,
        token,
        attester,
        second,
        payee,
    }
}

fn hash_of(payee: &Address) -> BytesN<32> {
    match payee.executable() {
        Some(Executable::Wasm(h)) => h,
        other => panic!("expected wasm, got {:?}", other),
    }
}

fn attest(w: &World, who: &Address, reachable: u32) {
    let r = RegReport {
        report_hash: BytesN::from_array(&w.env, &[1; 32]),
        ruleset: String::from_str(&w.env, "t"),
        critical: reachable,
        high: 0,
        medium: 0,
        low: 0,
        reachable_high_plus: reachable,
        report_uri: String::from_str(&w.env, ""),
    };
    w.registry.attest(who, &hash_of(&w.payee), &r);
}

fn balance(w: &World, a: &Address) -> i128 {
    token::TokenClient::new(&w.env, &w.token).balance(a)
}

#[test]
fn refuses_unattested_code_and_pays_once_attested() {
    let w = world();
    assert_eq!(w.gate.try_pay(&w.payee, &10), Err(Ok(Error::NotAttested)));
    attest(&w, &w.attester, 0);
    w.gate.pay(&w.payee, &10);
    assert_eq!(balance(&w, &w.payee), 10);
}

#[test]
fn a_finding_from_any_trusted_attester_vetoes() {
    let w = world();
    attest(&w, &w.attester, 0);
    attest(&w, &w.second, 1);
    assert_eq!(w.gate.try_pay(&w.payee, &10), Err(Ok(Error::FindingsReported)));
}

#[test]
fn an_untrusted_attester_clears_nothing() {
    let w = world();
    let stranger = Address::generate(&w.env);
    attest(&w, &stranger, 0);
    assert_eq!(w.gate.try_pay(&w.payee, &10), Err(Ok(Error::NotAttested)));
}

#[test]
fn old_attestations_expire() {
    let w = world();
    attest(&w, &w.attester, 0);
    w.env.ledger().with_mut(|l| l.timestamp += 31 * DAY);
    assert_eq!(w.gate.try_pay(&w.payee, &10), Err(Ok(Error::Stale)));
}

#[test]
fn accounts_are_refused() {
    let w = world();
    let person = Address::generate(&w.env);
    assert_eq!(w.gate.try_pay(&person, &10), Err(Ok(Error::NotAContract)));
}

#[test]
fn caps_hold_and_the_daily_cap_resets() {
    let w = world();
    attest(&w, &w.attester, 0);
    assert_eq!(w.gate.try_pay(&w.payee, &101), Err(Ok(Error::OverPaymentCap)));
    assert_eq!(w.gate.try_pay(&w.payee, &0), Err(Ok(Error::BadAmount)));
    w.gate.pay(&w.payee, &100);
    assert_eq!(w.gate.try_pay(&w.payee, &51), Err(Ok(Error::OverDailyCap)));
    w.env.ledger().with_mut(|l| l.timestamp += DAY);
    w.gate.pay(&w.payee, &51);
    assert_eq!(balance(&w, &w.payee), 151);
}

#[test]
fn only_the_agent_can_pay() {
    let w = world();
    attest(&w, &w.attester, 0);
    w.env.set_auths(&[]);
    assert!(w.gate.try_pay(&w.payee, &10).is_err());
    assert_eq!(balance(&w, &w.payee), 0);
}

fn current_policy(w: &World) -> Policy {
    w.env
        .as_contract(&w.gate.address, || policy(&w.env))
}

fn require(w: &World, min: u32) {
    let mut p = current_policy(w);
    p.min_attestations = min;
    w.gate.set_policy(&p);
}

#[test]
fn quorum_needs_that_many_different_attesters() {
    let w = world();
    require(&w, 2);
    attest(&w, &w.attester, 0);
    attest(&w, &w.attester, 0); // the same attester again does not count twice
    assert_eq!(w.gate.try_pay(&w.payee, &10), Err(Ok(Error::QuorumNotMet)));
    attest(&w, &w.second, 0);
    w.gate.pay(&w.payee, &10);
    assert_eq!(balance(&w, &w.payee), 10);
}

#[test]
fn invalid_policies_are_rejected() {
    let w = world();
    let good = current_policy(&w);
    let mut zero = good.clone();
    zero.min_attestations = 0;
    let mut too_many = good.clone();
    too_many.min_attestations = 3;
    let mut duplicated = good.clone();
    duplicated.attesters = Vec::from_array(&w.env, [w.attester.clone(), w.attester.clone()]);
    duplicated.min_attestations = 2;
    for bad in [zero, too_many, duplicated] {
        assert!(w.gate.try_set_policy(&bad).is_err());
    }
    assert_eq!(current_policy(&w).min_attestations, 1);
}
