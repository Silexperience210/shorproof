//! BIP-119 OP_CHECKTEMPLATEVERIFY: the default template hash.
//!
//! ```text
//! sha256( nVersion || nLockTime || [scriptSigs hash] || #inputs || sequences hash
//!         || #outputs || outputs hash || input index )
//! ```
//! A single SHA256 (not double), with the scriptSigs hash omitted when every
//! scriptSig is empty. The variable-length parts come from [`TxData`], computed
//! once per transaction, so validation stays linear (BIP-119 requires this).

use bitcoin::Transaction;
use bitcoin::hashes::{Hash, sha256};

use crate::sighash::TxData;

/// Template hash of `tx` spent at `input_index`, using precomputed data.
pub fn template_hash_with(tx: &Transaction, txdata: &TxData, input_index: u32) -> [u8; 32] {
    let mut r = Vec::with_capacity(4 + 4 + 32 + 4 + 32 + 4 + 32 + 4);
    r.extend_from_slice(&tx.version.0.to_le_bytes());
    r.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    if let Some(h) = &txdata.scriptsigs_single {
        r.extend_from_slice(h);
    }
    r.extend_from_slice(&(tx.input.len() as u32).to_le_bytes());
    r.extend_from_slice(&txdata.sequences_single);
    r.extend_from_slice(&(tx.output.len() as u32).to_le_bytes());
    r.extend_from_slice(&txdata.outputs_single);
    r.extend_from_slice(&input_index.to_le_bytes());
    sha256::Hash::hash(&r).to_byte_array()
}

/// Convenience: template hash without caller-provided precomputation.
/// (Spent outputs are not part of the template, so placeholders are fine.)
pub fn template_hash(tx: &Transaction, input_index: u32) -> [u8; 32] {
    let placeholders = vec![bitcoin::TxOut::NULL; tx.input.len()];
    template_hash_with(tx, &TxData::new(tx, placeholders), input_index)
}

/// `<32-byte hash> OP_CHECKTEMPLATEVERIFY`: the bare CTV output BIP-119 recommends
/// making standard.
pub fn bare_ctv_script(hash: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(34);
    s.push(0x20);
    s.extend_from_slice(hash);
    s.push(crate::opcodes::OP_CHECKTEMPLATEVERIFY);
    s
}

/// BIP-119 "PayToBareDefaultCheckTemplateVerifyHash" pattern.
pub fn is_bare_ctv(script: &[u8]) -> bool {
    script.len() == 34 && script[0] == 0x20 && script[33] == crate::opcodes::OP_CHECKTEMPLATEVERIFY
}
