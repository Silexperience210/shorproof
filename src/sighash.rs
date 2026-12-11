//! Signature hashes (legacy, BIP-143, BIP-341/342) and the per-transaction
//! precomputed data, including the BIP-119 template hash ingredients.
//!
//! Ported from Bitcoin Core's `interpreter.cpp`. The legacy algorithm is kept
//! bug-compatible (SIGHASH_SINGLE "one" hash, OP_CODESEPARATOR stripping).

use bitcoin::hashes::{Hash, HashEngine, sha256, sha256d};
use bitcoin::{Transaction, TxOut};

use crate::opcodes::OP_CODESEPARATOR;
use crate::script::get_op;

pub const SIGHASH_DEFAULT: u8 = 0x00;
pub const SIGHASH_ALL: u32 = 1;
pub const SIGHASH_NONE: u32 = 2;
pub const SIGHASH_SINGLE: u32 = 3;
pub const SIGHASH_ANYONECANPAY: u32 = 0x80;

pub(crate) fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 253 {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(253);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(254);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(255);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

pub(crate) fn ser_string(out: &mut Vec<u8>, s: &[u8]) {
    write_compact_size(out, s.len() as u64);
    out.extend_from_slice(s);
}

pub(crate) fn ser_txout(out: &mut Vec<u8>, o: &TxOut) {
    out.extend_from_slice(&o.value.to_sat().to_le_bytes());
    ser_string(out, o.script_pubkey.as_bytes());
}

fn ser_outpoint(out: &mut Vec<u8>, tx: &Transaction, i: usize) {
    let op = &tx.input[i].previous_output;
    out.extend_from_slice(op.txid.as_byte_array());
    out.extend_from_slice(&op.vout.to_le_bytes());
}

fn sha(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

/// Core's `TaggedHash` (BIP-340).
pub fn tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    let t = sha(tag.as_bytes());
    let mut e = sha256::Hash::engine();
    e.input(&t);
    e.input(&t);
    e.input(data);
    sha256::Hash::from_engine(e).to_byte_array()
}

/// Precomputed, per-transaction hashes. Building this once per transaction is
/// what keeps CTV and the segwit sighashes linear-time (BIP-119 "Denial of
/// Service and Validation Costs" makes this mandatory, not an optimisation).
#[derive(Debug, Clone)]
pub struct TxData {
    pub prevouts_single: [u8; 32],
    pub sequences_single: [u8; 32],
    pub outputs_single: [u8; 32],
    /// `None` when every scriptSig is empty (BIP-119 then omits the field).
    pub scriptsigs_single: Option<[u8; 32]>,
    pub spent_amounts_single: [u8; 32],
    pub spent_scripts_single: [u8; 32],
    pub spent_outputs: Vec<TxOut>,
}

impl TxData {
    /// `spent_outputs` must be in input order (one per input).
    pub fn new(tx: &Transaction, spent_outputs: Vec<TxOut>) -> Self {
        assert_eq!(
            spent_outputs.len(),
            tx.input.len(),
            "one spent output per input"
        );
        let mut buf = Vec::new();
        for i in 0..tx.input.len() {
            ser_outpoint(&mut buf, tx, i);
        }
        let prevouts_single = sha(&buf);

        buf.clear();
        for txin in &tx.input {
            buf.extend_from_slice(&txin.sequence.0.to_le_bytes());
        }
        let sequences_single = sha(&buf);

        buf.clear();
        for o in &tx.output {
            ser_txout(&mut buf, o);
        }
        let outputs_single = sha(&buf);

        let scriptsigs_single = if tx.input.iter().all(|i| i.script_sig.is_empty()) {
            None
        } else {
            buf.clear();
            for txin in &tx.input {
                ser_string(&mut buf, txin.script_sig.as_bytes());
            }
            Some(sha(&buf))
        };

        buf.clear();
        for o in &spent_outputs {
            buf.extend_from_slice(&o.value.to_sat().to_le_bytes());
        }
        let spent_amounts_single = sha(&buf);

        buf.clear();
        for o in &spent_outputs {
            ser_string(&mut buf, o.script_pubkey.as_bytes());
        }
        let spent_scripts_single = sha(&buf);

        TxData {
            prevouts_single,
            sequences_single,
            outputs_single,
            scriptsigs_single,
            spent_amounts_single,
            spent_scripts_single,
            spent_outputs,
        }
    }
}

/// Serialize a script code the way Core's `CTransactionSignatureSerializer`
/// does: every OP_CODESEPARATOR is dropped (bug-compatible on malformed scripts).
fn ser_script_code_legacy(out: &mut Vec<u8>, script: &[u8]) {
    let mut it = 0usize;
    let mut separators = 0usize;
    while let Some(ins) = get_op(script, &mut it) {
        if ins.opcode == OP_CODESEPARATOR {
            separators += 1;
        }
    }
    write_compact_size(out, (script.len() - separators) as u64);
    let mut it = 0usize;
    let mut begin = 0usize;
    while let Some(ins) = get_op(script, &mut it) {
        if ins.opcode == OP_CODESEPARATOR {
            out.extend_from_slice(&script[begin..it - 1]);
            begin = it;
        }
    }
    if begin != script.len() {
        // `it` is where the failed GetOp left the iterator (== len on clean scripts).
        out.extend_from_slice(&script[begin..it.min(script.len())]);
    }
}

/// Pre-segwit signature hash (Core's `SignatureHash` with `SigVersion::BASE`).
pub fn legacy_sighash(
    script_code: &[u8],
    tx: &Transaction,
    n_in: usize,
    hash_type: i32,
) -> [u8; 32] {
    let ht = hash_type as u32;
    let anyone_can_pay = ht & SIGHASH_ANYONECANPAY != 0;
    let single = ht & 0x1f == SIGHASH_SINGLE;
    let none = ht & 0x1f == SIGHASH_NONE;

    if single && n_in >= tx.output.len() {
        let mut one = [0u8; 32];
        one[0] = 1;
        return one;
    }

    let mut s = Vec::with_capacity(256);
    s.extend_from_slice(&tx.version.0.to_le_bytes());

    let n_inputs = if anyone_can_pay { 1 } else { tx.input.len() };
    write_compact_size(&mut s, n_inputs as u64);
    for k in 0..n_inputs {
        let input_idx = if anyone_can_pay { n_in } else { k };
        ser_outpoint(&mut s, tx, input_idx);
        if input_idx != n_in {
            write_compact_size(&mut s, 0);
        } else {
            ser_script_code_legacy(&mut s, script_code);
        }
        let seq = if input_idx != n_in && (single || none) {
            0
        } else {
            tx.input[input_idx].sequence.0
        };
        s.extend_from_slice(&seq.to_le_bytes());
    }

    let n_outputs = if none {
        0
    } else if single {
        n_in + 1
    } else {
        tx.output.len()
    };
    write_compact_size(&mut s, n_outputs as u64);
    // SIGHASH_SINGLE with n_in >= outputs returned the "one" hash above.
    debug_assert!(n_outputs <= tx.output.len());
    for (k, out) in tx.output.iter().take(n_outputs).enumerate() {
        if single && k != n_in {
            // CTxOut() : nValue = -1, empty script.
            s.extend_from_slice(&(-1i64).to_le_bytes());
            write_compact_size(&mut s, 0);
        } else {
            ser_txout(&mut s, out);
        }
    }
    s.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    s.extend_from_slice(&hash_type.to_le_bytes());
    sha256d::Hash::hash(&s).to_byte_array()
}

/// BIP-143 signature hash (Core's `SignatureHash` with `SigVersion::WITNESS_V0`).
pub fn segwit_v0_sighash(
    script_code: &[u8],
    tx: &Transaction,
    n_in: usize,
    hash_type: i32,
    amount: i64,
    txdata: &TxData,
) -> [u8; 32] {
    let ht = hash_type as u32;
    let acp = ht & SIGHASH_ANYONECANPAY != 0;
    let base = ht & 0x1f;
    let zero = [0u8; 32];

    let hash_prevouts = if !acp {
        sha(&txdata.prevouts_single)
    } else {
        zero
    };
    let hash_sequence = if !acp && base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        sha(&txdata.sequences_single)
    } else {
        zero
    };
    let hash_outputs = if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        sha(&txdata.outputs_single)
    } else if base == SIGHASH_SINGLE && n_in < tx.output.len() {
        let mut b = Vec::new();
        ser_txout(&mut b, &tx.output[n_in]);
        sha256d::Hash::hash(&b).to_byte_array()
    } else {
        zero
    };

    let mut s = Vec::with_capacity(200 + script_code.len());
    s.extend_from_slice(&tx.version.0.to_le_bytes());
    s.extend_from_slice(&hash_prevouts);
    s.extend_from_slice(&hash_sequence);
    ser_outpoint(&mut s, tx, n_in);
    ser_string(&mut s, script_code);
    s.extend_from_slice(&amount.to_le_bytes());
    s.extend_from_slice(&tx.input[n_in].sequence.0.to_le_bytes());
    s.extend_from_slice(&hash_outputs);
    s.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    s.extend_from_slice(&hash_type.to_le_bytes());
    sha256d::Hash::hash(&s).to_byte_array()
}

/// Spend context needed by the BIP-341/342 signature hash.
#[derive(Debug, Clone, Default)]
pub struct TaprootSpend {
    /// SHA256 of the (compact-size prefixed) annex, if present.
    pub annex_hash: Option<[u8; 32]>,
    /// Script-path data: (tapleaf hash, codeseparator position). `None` for key path.
    pub script_path: Option<([u8; 32], u32)>,
}

/// BIP-341 signature hash. Returns `None` for an invalid hash type or a
/// SIGHASH_SINGLE without matching output (Core returns `false`).
pub fn taproot_sighash(
    tx: &Transaction,
    in_pos: usize,
    hash_type: u8,
    spend: &TaprootSpend,
    txdata: &TxData,
) -> Option<[u8; 32]> {
    taproot_sighash_with_key_version(tx, in_pos, hash_type, spend, 0x00, txdata)
}

/// Same as [`taproot_sighash`] with an explicit BIP-342 `key_version`. Leaf
/// version 0xc0 always uses 0x00; CHECKSIGMUX (leaf 0xc2) sets it to the
/// public key's scheme flag byte. Ignored on the key path.
pub fn taproot_sighash_with_key_version(
    tx: &Transaction,
    in_pos: usize,
    hash_type: u8,
    spend: &TaprootSpend,
    key_version: u8,
    txdata: &TxData,
) -> Option<[u8; 32]> {
    if !(hash_type <= 0x03 || (0x81..=0x83).contains(&hash_type)) {
        return None;
    }
    let output_type = if hash_type == SIGHASH_DEFAULT {
        SIGHASH_ALL as u8
    } else {
        hash_type & 0x03
    };
    let input_type = hash_type & 0x80;

    let mut s = Vec::with_capacity(256);
    s.push(0u8); // epoch
    s.push(hash_type);
    s.extend_from_slice(&tx.version.0.to_le_bytes());
    s.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    if input_type != SIGHASH_ANYONECANPAY as u8 {
        s.extend_from_slice(&txdata.prevouts_single);
        s.extend_from_slice(&txdata.spent_amounts_single);
        s.extend_from_slice(&txdata.spent_scripts_single);
        s.extend_from_slice(&txdata.sequences_single);
    }
    if output_type == SIGHASH_ALL as u8 {
        s.extend_from_slice(&txdata.outputs_single);
    }
    let ext_flag: u8 = if spend.script_path.is_some() { 1 } else { 0 };
    s.push((ext_flag << 1) + spend.annex_hash.is_some() as u8);
    if input_type == SIGHASH_ANYONECANPAY as u8 {
        ser_outpoint(&mut s, tx, in_pos);
        ser_txout(&mut s, &txdata.spent_outputs[in_pos]);
        s.extend_from_slice(&tx.input[in_pos].sequence.0.to_le_bytes());
    } else {
        s.extend_from_slice(&(in_pos as u32).to_le_bytes());
    }
    if let Some(annex) = &spend.annex_hash {
        s.extend_from_slice(annex);
    }
    if output_type == SIGHASH_SINGLE as u8 {
        if in_pos >= tx.output.len() {
            return None;
        }
        let mut b = Vec::new();
        ser_txout(&mut b, &tx.output[in_pos]);
        s.extend_from_slice(&sha(&b));
    }
    if let Some((leaf_hash, codesep_pos)) = &spend.script_path {
        s.extend_from_slice(leaf_hash);
        s.push(key_version);
        s.extend_from_slice(&codesep_pos.to_le_bytes());
    }
    Some(tagged_hash("TapSighash", &s))
}
