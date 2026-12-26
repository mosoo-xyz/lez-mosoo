//! mosoo-core — shared types for the Mosoo Ethereum attestation module.
//!
//! This crate is compiled for both the **RISC0 guest** (zkVM) and the **host**
//! (daemon, CLI, tests). Keep it `no_std`-compatible where possible so the
//! guest image stays small.

pub mod crypto;
pub mod error;
pub mod inclusion;
pub mod outbound_zk;
pub mod predicate;
pub mod recovery;
pub mod spel;
pub mod tenant;
pub mod types;
pub mod verifier;

pub use error::MosooError;
pub use outbound_zk::*;
pub use recovery::*;
pub use tenant::*;
pub use types::*;
pub use verifier::*;
