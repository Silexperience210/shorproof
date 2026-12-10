//! # shorproof — the opcodes, in the bag
//!
//! A Rust Bitcoin script engine that ports Bitcoin Core's interpreter and adds
//! the two soft forks requested by the ctv-csfs.com letter, each behind its own
//! switch:
//!
//! * **BIP-119** `OP_CHECKTEMPLATEVERIFY` — [`flags::CHECKTEMPLATEVERIFY`]
//! * **BIP-348** `OP_CHECKSIGFROMSTACK` — [`flags::CHECKSIGFROMSTACK`]
//! * **BIP-360** P2MR outputs (tapscript trees, no key path, secp256k1 leaves
//!   allowed) — [`flags::P2MR`]
//!
//! Nodes pick them up through a `[forks]` config ([`forks::Config`]), the same
//! way libbitcoin's `bs` toggles soft forks. With both off, the engine is meant
//! to be indistinguishable from Bitcoin Core; the test suite runs Core's own
//! script/transaction vectors to check exactly that.
//!
//! **Status: experimental.** Consensus code that has not had years of review
//! must not guard real money. Use regtest/signet.

// The interpreter is kept in the same shape as Core's C++ so the two can be
// reviewed side by side; these lints would reshape it.
#![allow(
    clippy::collapsible_if,
    clippy::manual_range_contains,
    clippy::implicit_saturating_sub
)]

pub mod ctv;
pub mod error;
pub mod flags;
pub mod forks;
pub mod interpreter;
pub mod opcodes;
pub mod p2mr;
pub mod script;
pub mod sighash;
pub mod tx;

pub use error::ScriptError;
pub use interpreter::{Checker, verify_script};
pub use sighash::TxData;
#[cfg(feature = "parallel")]
pub use tx::verify_transactions_parallel;
pub use tx::{VerifyError, check_transaction, verify_transaction};
