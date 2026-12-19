extern crate std;

use super::*;
use soroban_sdk::{
    testutils::{storage::Persistent as _, Address as _, Events as _, Ledger as _},
    Address, BytesN, Env, String,
};

fn setup() -> (Env, Address, AttestationRegistryClient<'static>) {
    let env = Env::default();
    let id = env.register(AttestationRegistry, ());
    let client = AttestationRegistryClient::new(&env, &id);
    (env, id, client)
}

fn hash(env: &Env, b: u8) -> BytesN<32> {
    BytesN::from_array(env, &[b; 32])
}

fn report(env: &Env, report_byte: u8) -> Report {
    Report {
        report_hash: hash(env, report_byte),
        ruleset: String::from_str(env, "scout+reach-0.1"),
        critical: 1,
        high: 2,
        medium: 3,
        low: 4,
        reachable_high_plus: 2,
        report_uri: String::from_str(env, "ipfs://example"),
    }
}

#[test]
fn attest_then_get_roundtrip() {
    let (env, _id, client) = setup();
    env.mock_all_auths();
    let attester = Address::generate(&env);
    let wasm = hash(&env, 7);

    client.attest(&attester, &wasm, &report(&env, 1));

    let rec = client.get(&wasm, &attester).unwrap();
    assert_eq!(rec.report, report(&env, 1));
    assert_eq!(rec.ledger, env.ledger().sequence());
}

#[test]
fn attest_requires_attester_auth() {
    let (env, _id, client) = setup(); // no mock_all_auths
    let attester = Address::generate(&env);
    let res = client.try_attest(&attester, &hash(&env, 7), &report(&env, 1));
    assert!(res.is_err());
    assert!(client.get(&hash(&env, 7), &attester).is_none());
}

#[test]
fn second_attester_does_not_overwrite_first() {
    let (env, _id, client) = setup();
    env.mock_all_auths();
    let a = Address::generate(&env);
    let b = Address::generate(&env);
    let wasm = hash(&env, 7);

    client.attest(&a, &wasm, &report(&env, 1));
    client.attest(&b, &wasm, &report(&env, 2));

    assert_eq!(client.get(&wasm, &a).unwrap().report.report_hash, hash(&env, 1));
    assert_eq!(client.get(&wasm, &b).unwrap().report.report_hash, hash(&env, 2));
}

#[test]
fn reattest_replaces_own_record() {
    let (env, _id, client) = setup();
    env.mock_all_auths();
    let a = Address::generate(&env);
    let wasm = hash(&env, 7);

    client.attest(&a, &wasm, &report(&env, 1));
    client.attest(&a, &wasm, &report(&env, 2));

    assert_eq!(client.get(&wasm, &a).unwrap().report.report_hash, hash(&env, 2));
}

#[test]
fn get_missing_returns_none() {
    let (env, _id, client) = setup();
    let a = Address::generate(&env);
    assert!(client.get(&hash(&env, 9), &a).is_none());
}

#[test]
fn attest_emits_event() {
    let (env, id, client) = setup();
    env.mock_all_auths();
    let a = Address::generate(&env);
    client.attest(&a, &hash(&env, 7), &report(&env, 1));
    let from_registry = env.events().all().filter_by_contract(&id);
    assert_eq!(from_registry.events().len(), 1);
}

#[test]
fn rejects_reachable_count_above_critical_plus_high() {
    let (env, _id, client) = setup();
    env.mock_all_auths();
    let a = Address::generate(&env);
    let mut r = report(&env, 1);
    r.reachable_high_plus = r.critical + r.high + 1;
    let res = client.try_attest(&a, &hash(&env, 7), &r);
    assert_eq!(res, Err(Ok(Error::InvalidReport)));
}

#[test]
fn rejects_empty_ruleset() {
    let (env, _id, client) = setup();
    env.mock_all_auths();
    let a = Address::generate(&env);
    let mut r = report(&env, 1);
    r.ruleset = String::from_str(&env, "");
    let res = client.try_attest(&a, &hash(&env, 7), &r);
    assert_eq!(res, Err(Ok(Error::InvalidReport)));
}

#[test]
fn rejects_oversized_uri() {
    let (env, _id, client) = setup();
    env.mock_all_auths();
    let a = Address::generate(&env);
    let mut r = report(&env, 1);
    let long = "x".repeat((MAX_URI_LEN + 1) as usize);
    r.report_uri = String::from_str(&env, &long);
    let res = client.try_attest(&a, &hash(&env, 7), &r);
    assert_eq!(res, Err(Ok(Error::InvalidReport)));
}

#[test]
fn bump_missing_returns_not_found() {
    let (env, _id, client) = setup();
    let a = Address::generate(&env);
    let res = client.try_bump(&hash(&env, 7), &a);
    assert_eq!(res, Err(Ok(Error::NotFound)));
}

#[test]
fn ttl_is_extended_on_attest_and_by_bump() {
    let (env, id, client) = setup();
    env.mock_all_auths();
    let a = Address::generate(&env);
    let wasm = hash(&env, 7);
    let key = DataKey::Record(wasm.clone(), a.clone());

    client.attest(&a, &wasm, &report(&env, 1));
    let ttl = |env: &Env| env.as_contract(&id, || env.storage().persistent().get_ttl(&key));
    assert_eq!(ttl(&env), TTL_EXTEND_TO);

    // Move forward 40 days: remaining TTL (~20 days) is below the 30-day threshold.
    env.ledger()
        .with_mut(|li| li.sequence_number += 40 * LEDGERS_PER_DAY);
    assert!(ttl(&env) < TTL_THRESHOLD);

    // Anyone can bump it back up.
    client.bump(&wasm, &a);
    assert_eq!(ttl(&env), TTL_EXTEND_TO);
}
