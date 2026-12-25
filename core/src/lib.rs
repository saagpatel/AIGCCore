pub mod adapters;
pub mod audit;
pub mod determinism;
pub mod eval;
pub mod evidence_bundle;
pub mod evidenceos;
pub mod policy;
pub mod run;
pub mod storage;
pub mod validator;

pub mod error;

pub fn planted_lint(x: u8) -> u8 {
    return x;
}
