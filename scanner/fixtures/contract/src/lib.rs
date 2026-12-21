// Hand-written fixture contract for the reachability CLI test (not a real project).
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn set_admin(env: Env, new_admin: Address) {
        store_admin(&env, &new_admin);
    }

    pub fn withdraw(env: Env, amount: i128) {
        let _ = (env, amount);
    }
}

fn store_admin(env: &Env, admin: &Address) {
    let _ = (env, admin);
}

fn legacy_migrate(env: &Env) {
    let _ = env;
}
