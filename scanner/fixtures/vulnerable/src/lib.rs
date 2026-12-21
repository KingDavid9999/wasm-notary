// Deliberately vulnerable fixture for scanner tests. Not a real contract.
use soroban_sdk::{contract, contractimpl, Address, BytesN, Env, Symbol};

const ADMIN: Symbol = Symbol::short("ADMIN");

#[contract]
pub struct Vulnerable;

#[contractimpl]
impl Vulnerable {
    pub fn initialize(env: Env, admin: Address) {
        env.storage().instance().set(&ADMIN, &admin);
    }

    pub fn set_admin(env: Env, new_admin: Address) {
        env.storage().instance().set(&ADMIN, &new_admin);
    }

    pub fn upgrade(env: Env, hash: BytesN<32>) {
        env.deployer().update_current_contract_wasm(hash);
    }

    pub fn record(env: Env, user: Address, amount: i128) {
        user.require_auth();
        env.storage().persistent().set(&user, &amount);
    }

    pub fn read_admin(env: Env) -> Address {
        env.storage().instance().get(&ADMIN).unwrap()
    }
}

fn never_called(env: &Env) {
    let x: Option<u32> = None;
    x.unwrap();
    let _ = env;
}

#[cfg(test)]
mod test {
    #[test]
    fn uses_unwrap_in_a_test() {
        Some(1).unwrap();
    }
}
