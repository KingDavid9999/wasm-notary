#![no_std]
//! Demo only: an upgradeable service that gets paid. Version 1 scans clean.

use soroban_sdk::{
    contract, contracterror, contractimpl, panic_with_error, symbol_short, Address, BytesN,
    ContractExecutable, Env, Symbol,
};

const ADMIN: Symbol = symbol_short!("ADMIN");

#[contracterror]
#[derive(Copy, Clone)]
#[repr(u32)]
pub enum Error {
    NoAdmin = 1,
}

#[contract]
pub struct DemoPayee;

#[contractimpl]
impl DemoPayee {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&ADMIN, &admin);
    }

    pub fn version() -> u32 {
        1
    }

    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        let admin: Address = match env.storage().instance().get(&ADMIN) {
            Some(a) => a,
            None => panic_with_error!(&env, Error::NoAdmin),
        };
        admin.require_auth();
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(new_wasm_hash));
    }
}
