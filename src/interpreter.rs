//! Script interpreter: a line-by-line port of Bitcoin Core's `interpreter.cpp`
//! (legacy, P2SH, segwit v0, taproot key path and tapscript), with the two
//! soft forks from the ctv-csfs.com letter merged in:
//!
//! * BIP-119 `OP_CHECKTEMPLATEVERIFY` (OP_NOP4), behind [`flags::CHECKTEMPLATEVERIFY`]
//! * BIP-348 `OP_CHECKSIGFROMSTACK` (OP_SUCCESS204, tapscript only), behind
//!   [`flags::CHECKSIGFROMSTACK`]
//!
//! and the quantum-protection stack:
//!
//! * BIP-360 P2MR outputs (witness v2, no key path), behind [`flags::P2MR`]
//! * CHECKSIGMUX leaf version 0xc2 inside P2MR, behind [`flags::CHECKSIGMUX`]:
//!   scheme 0x02 = BIP-340 Schnorr ([`flags::MUX_SCHNORR`]) and an
//!   **experimental** SHRINCS scheme ([`flags::MUX_SHRINCS`], flag
//!   [`MUX_FLAG_SHRINCS`])
//!
//! With all flags off, behaviour is that of today's Bitcoin Core.

use bitcoin::Transaction;
use bitcoin::hashes::{Hash, hash160, ripemd160, sha1, sha256, sha256d};
use secp256k1::{Message, Parity, PublicKey, Scalar, XOnlyPublicKey, ecdsa, schnorr};

use crate::error::ScriptError;
use crate::flags::{self, Flags};
use crate::opcodes::*;
use crate::script::*;
use crate::sighash::{self, TaprootSpend, TxData, tagged_hash};

type Valtype = Vec<u8>;
type Stack = Vec<Valtype>;
type Res = Result<(), ScriptError>;

pub const VALIDATION_WEIGHT_PER_SIGOP_PASSED: i64 = 50;
pub const VALIDATION_WEIGHT_OFFSET: i64 = 50;
pub const ANNEX_TAG: u8 = 0x50;
pub const TAPROOT_LEAF_MASK: u8 = 0xfe;
pub const TAPROOT_LEAF_TAPSCRIPT: u8 = 0xc0;
/// CHECKSIGMUX leaf version (pqc-workgroup draft "CHECKSIG Multiplexer").
pub const TAPROOT_LEAF_CHECKSIGMUX: u8 = 0xc2;
/// Stack element limit in leaf 0xc2 (520 in every other script version).
pub const MAX_CHECKSIGMUX_ELEMENT_SIZE: usize = 6000;
/// CHECKSIGMUX scheme flag for BIP-340 Schnorr (draft "Multi-Scheme Flag 0x02").
pub const MUX_FLAG_SCHNORR: u8 = 0x02;
/// CHECKSIGMUX scheme flag used here for SHRINCS: 0x01, the value that
/// implementations of the CHECKSIGMUX draft use (per SHRINCSnet's notes) and
/// the SHRINCS bit of SHRINCSnet's key types. No BIP assigns it yet.
pub const MUX_FLAG_SHRINCS: u8 = 0x01;
/// Sigops cost of a Schnorr check under CHECKSIGMUX (same as leaf 0xc0).
pub const MUX_COST_SCHNORR: i64 = 50;
/// **Experimental** sigops cost of a stateless SHRINCS signature.
pub const MUX_COST_SHRINCS_STATELESS: i64 = 1500;
/// **Experimental** base sigops cost of a stateful SHRINCS signature; one unit
/// is added per authentication-path level.
pub const MUX_COST_SHRINCS_STATEFUL: i64 = 150;
pub const TAPROOT_CONTROL_BASE_SIZE: usize = 33;
pub const TAPROOT_CONTROL_NODE_SIZE: usize = 32;
pub const TAPROOT_CONTROL_MAX_NODE_COUNT: usize = 128;
pub const TAPROOT_CONTROL_MAX_SIZE: usize =
    TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT;

const SEQUENCE_FINAL: u32 = 0xffff_ffff;
const SEQUENCE_LOCKTIME_DISABLE_FLAG: i64 = 1 << 31;
const SEQUENCE_LOCKTIME_TYPE_FLAG: i64 = 1 << 22;
const SEQUENCE_LOCKTIME_MASK: i64 = 0x0000_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigVersion {
    Base,
    WitnessV0,
    Taproot,
    Tapscript,
    /// Leaf version 0xc2 (CHECKSIGMUX): BIP-342 rules with multiplexed sigops.
    Checksigmux,
    /// SHRINCSnet leaf 0xc2: post-quantum keys (SHRINCS and hybrids).
    P2mrPqc,
    /// SHRINCSnet leaf 0xc4: P-521 keys (and P-521+secp256k1 hybrids).
    P2mrEcc,
}

impl SigVersion {
    /// BIP-342 execution rules (no script size or opcode limit, MINIMALIF,
    /// CHECKSIGADD, no CHECKMULTISIG, sigops budget).
    fn is_tapscript_like(self) -> bool {
        matches!(
            self,
            SigVersion::Tapscript
                | SigVersion::Checksigmux
                | SigVersion::P2mrPqc
                | SigVersion::P2mrEcc
        )
    }

    fn max_element_size(self) -> usize {
        if matches!(self, SigVersion::Checksigmux | SigVersion::P2mrPqc) {
            MAX_CHECKSIGMUX_ELEMENT_SIZE
        } else {
            MAX_SCRIPT_ELEMENT_SIZE
        }
    }
}

/// Core's `ScriptExecutionData`.
#[derive(Debug, Clone)]
pub struct ExecData {
    pub codeseparator_pos: u32,
    pub tapleaf_hash: Option<[u8; 32]>,
    pub annex_hash: Option<[u8; 32]>,
    pub validation_weight_left: Option<i64>,
    /// Largest stack element and largest push allowed in this script: 520 by
    /// default, 6 000 in a tapscript that contains `OP_CHECKSHRINCS*`.
    pub max_element_size: usize,
}

impl Default for ExecData {
    fn default() -> Self {
        ExecData {
            codeseparator_pos: 0xffff_ffff,
            tapleaf_hash: None,
            annex_hash: None,
            validation_weight_left: None,
            max_element_size: MAX_SCRIPT_ELEMENT_SIZE,
        }
    }
}

/// Everything signature, locktime and template checks need about the spend.
pub struct Checker<'a> {
    pub tx: &'a Transaction,
    pub n_in: usize,
    pub amount: i64,
    pub txdata: &'a TxData,
}

fn pubkey_len_from_header(h: u8) -> usize {
    match h {
        2 | 3 => 33,
        4 | 6 | 7 => 65,
        _ => 0,
    }
}

impl Checker<'_> {
    fn verify_ecdsa(sig_der: &[u8], pubkey: &[u8], sighash: [u8; 32]) -> bool {
        let Ok(pk) = PublicKey::from_slice(pubkey) else {
            return false;
        };
        let Ok(mut sig) = ecdsa::Signature::from_der_lax(sig_der) else {
            return false;
        };
        sig.normalize_s();
        sig.verify(Message::from_digest(sighash), &pk).is_ok()
    }

    /// Core's `CheckECDSASignature`.
    pub fn check_ecdsa_signature(
        &self,
        sig_in: &[u8],
        pubkey: &[u8],
        script_code: &[u8],
        sigversion: SigVersion,
    ) -> bool {
        // CPubKey validity: length must match the header byte.
        if pubkey.is_empty() || pubkey_len_from_header(pubkey[0]) != pubkey.len() {
            return false;
        }
        let Some((&hash_type, sig)) = sig_in.split_last() else {
            return false;
        };
        let hash_type = hash_type as i32;
        let sighash = match sigversion {
            SigVersion::WitnessV0 => sighash::segwit_v0_sighash(
                script_code,
                self.tx,
                self.n_in,
                hash_type,
                self.amount,
                self.txdata,
            ),
            _ => sighash::legacy_sighash(script_code, self.tx, self.n_in, hash_type),
        };
        Self::verify_ecdsa(sig, pubkey, sighash)
    }

    /// Core's `CheckSchnorrSignature` (BIP-341 key path and BIP-342 tapscript).
    pub fn check_schnorr_signature(
        &self,
        sig: &[u8],
        pubkey: &[u8],
        sigversion: SigVersion,
        execdata: &ExecData,
    ) -> Res {
        debug_assert_eq!(pubkey.len(), 32);
        if sig.len() != 64 && sig.len() != 65 {
            return Err(ScriptError::SchnorrSigSize);
        }
        let mut hash_type = sighash::SIGHASH_DEFAULT;
        let mut sig64 = sig;
        if sig.len() == 65 {
            hash_type = sig[64];
            sig64 = &sig[..64];
            if hash_type == sighash::SIGHASH_DEFAULT {
                return Err(ScriptError::SchnorrSigHashtype);
            }
        }
        let spend = TaprootSpend {
            annex_hash: execdata.annex_hash,
            script_path: match sigversion {
                SigVersion::Tapscript => Some((
                    execdata
                        .tapleaf_hash
                        .expect("tapleaf hash set before tapscript execution"),
                    execdata.codeseparator_pos,
                )),
                _ => None,
            },
        };
        let Some(sighash) =
            sighash::taproot_sighash(self.tx, self.n_in, hash_type, &spend, self.txdata)
        else {
            return Err(ScriptError::SchnorrSigHashtype);
        };
        if !verify_schnorr(sig64, pubkey, &sighash) {
            return Err(ScriptError::SchnorrSig);
        }
        Ok(())
    }

    /// Core's `CheckLockTime`.
    pub fn check_lock_time(&self, lock_time: i64) -> bool {
        let tx_lock = self.tx.lock_time.to_consensus_u32() as i64;
        if !((tx_lock < LOCKTIME_THRESHOLD && lock_time < LOCKTIME_THRESHOLD)
            || (tx_lock >= LOCKTIME_THRESHOLD && lock_time >= LOCKTIME_THRESHOLD))
        {
            return false;
        }
        if lock_time > tx_lock {
            return false;
        }
        if self.tx.input[self.n_in].sequence.0 == SEQUENCE_FINAL {
            return false;
        }
        true
    }

    /// Core's `CheckSequence`.
    pub fn check_sequence(&self, sequence: i64) -> bool {
        let tx_sequence = self.tx.input[self.n_in].sequence.0 as i64;
        // Core compares the version as unsigned: 0xffffffff passes.
        if (self.tx.version.0 as u32) < 2 {
            return false;
        }
        if tx_sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
            return false;
        }
        let mask = SEQUENCE_LOCKTIME_TYPE_FLAG | SEQUENCE_LOCKTIME_MASK;
        let tx_masked = tx_sequence & mask;
        let seq_masked = sequence & mask;
        if !((tx_masked < SEQUENCE_LOCKTIME_TYPE_FLAG && seq_masked < SEQUENCE_LOCKTIME_TYPE_FLAG)
            || (tx_masked >= SEQUENCE_LOCKTIME_TYPE_FLAG
                && seq_masked >= SEQUENCE_LOCKTIME_TYPE_FLAG))
        {
            return false;
        }
        seq_masked <= tx_masked
    }

    /// BIP-119: does `hash` equal the default template hash of this spend?
    pub fn check_default_template_hash(&self, hash: &[u8]) -> bool {
        crate::ctv::template_hash_with(self.tx, self.txdata, self.n_in as u32) == hash
    }
}

/// BIP-340 verification over an arbitrary-length message (Core's `XOnlyPubKey::VerifySchnorr`).
impl Checker<'_> {
    /// Signature message for a CHECKSIGMUX sigop: BIP-341 `SigMsg(hash_type, 1)`
    /// with the BIP-342 extension, `key_version` = the key's scheme flag.
    /// `None` when it cannot be computed (SIGHASH_SINGLE without output).
    pub fn mux_sighash(
        &self,
        hash_type: u8,
        key_version: u8,
        execdata: &ExecData,
    ) -> Option<[u8; 32]> {
        let spend = TaprootSpend {
            annex_hash: execdata.annex_hash,
            script_path: Some((
                execdata
                    .tapleaf_hash
                    .expect("tapleaf hash set before leaf execution"),
                execdata.codeseparator_pos,
            )),
        };
        sighash::taproot_sighash_with_key_version(
            self.tx,
            self.n_in,
            hash_type,
            &spend,
            key_version,
            self.txdata,
        )
    }
}

pub fn verify_schnorr(sig: &[u8], pubkey: &[u8], msg: &[u8]) -> bool {
    let (Ok(sig), Ok(pk)) = (<[u8; 64]>::try_from(sig), <[u8; 32]>::try_from(pubkey)) else {
        return false;
    };
    let Ok(pk) = XOnlyPublicKey::from_byte_array(pk) else {
        return false;
    };
    schnorr::verify(&schnorr::Signature::from_byte_array(sig), msg, &pk).is_ok()
}

// ---------------------------------------------------------------------------
// Signature encoding rules (consensus since BIP-66 / policy)
// ---------------------------------------------------------------------------

fn is_compressed_or_uncompressed_pubkey(pk: &[u8]) -> bool {
    if pk.len() < 33 {
        return false;
    }
    match pk[0] {
        0x04 => pk.len() == 65,
        0x02 | 0x03 => pk.len() == 33,
        _ => false,
    }
}

fn is_compressed_pubkey(pk: &[u8]) -> bool {
    pk.len() == 33 && (pk[0] == 0x02 || pk[0] == 0x03)
}

/// Core's `IsValidSignatureEncoding` (strict DER + hashtype byte).
pub fn is_valid_signature_encoding(sig: &[u8]) -> bool {
    let n = sig.len();
    if !(9..=73).contains(&n) {
        return false;
    }
    if sig[0] != 0x30 {
        return false;
    }
    if sig[1] as usize != n - 3 {
        return false;
    }
    let len_r = sig[3] as usize;
    if 5 + len_r >= n {
        return false;
    }
    let len_s = sig[5 + len_r] as usize;
    if len_r + len_s + 7 != n {
        return false;
    }
    if sig[2] != 0x02 {
        return false;
    }
    if len_r == 0 {
        return false;
    }
    if sig[4] & 0x80 != 0 {
        return false;
    }
    if len_r > 1 && sig[4] == 0x00 && sig[5] & 0x80 == 0 {
        return false;
    }
    if sig[len_r + 4] != 0x02 {
        return false;
    }
    if len_s == 0 {
        return false;
    }
    if sig[len_r + 6] & 0x80 != 0 {
        return false;
    }
    if len_s > 1 && sig[len_r + 6] == 0x00 && sig[len_r + 7] & 0x80 == 0 {
        return false;
    }
    true
}

fn is_low_der_signature(sig: &[u8]) -> Res {
    if !is_valid_signature_encoding(sig) {
        return Err(ScriptError::SigDer);
    }
    let der = &sig[..sig.len() - 1];
    let Ok(parsed) = ecdsa::Signature::from_der_lax(der) else {
        return Err(ScriptError::SigHighS);
    };
    let mut normalized = parsed;
    normalized.normalize_s();
    if normalized != parsed {
        return Err(ScriptError::SigHighS);
    }
    Ok(())
}

fn is_defined_hashtype_signature(sig: &[u8]) -> bool {
    let Some(last) = sig.last() else { return false };
    let ht = last & !(sighash::SIGHASH_ANYONECANPAY as u8);
    (sighash::SIGHASH_ALL as u8..=sighash::SIGHASH_SINGLE as u8).contains(&ht)
}

/// Core's `CheckSignatureEncoding`.
pub fn check_signature_encoding(sig: &[u8], flags: Flags) -> Res {
    if sig.is_empty() {
        return Ok(());
    }
    if flags & (flags::DERSIG | flags::LOW_S | flags::STRICTENC) != 0
        && !is_valid_signature_encoding(sig)
    {
        return Err(ScriptError::SigDer);
    }
    if flags & flags::LOW_S != 0 {
        is_low_der_signature(sig)?;
    }
    if flags & flags::STRICTENC != 0 && !is_defined_hashtype_signature(sig) {
        return Err(ScriptError::SigHashtype);
    }
    Ok(())
}

fn check_pubkey_encoding(pk: &[u8], flags: Flags, sigversion: SigVersion) -> Res {
    if flags & flags::STRICTENC != 0 && !is_compressed_or_uncompressed_pubkey(pk) {
        return Err(ScriptError::PubkeyType);
    }
    if flags & flags::WITNESS_PUBKEYTYPE != 0
        && sigversion == SigVersion::WitnessV0
        && !is_compressed_pubkey(pk)
    {
        return Err(ScriptError::WitnessPubkeyType);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Condition stack (Core's optimised ConditionStack)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ConditionStack {
    size: u32,
    first_false_pos: Option<u32>,
}

impl ConditionStack {
    fn is_empty(&self) -> bool {
        self.size == 0
    }
    fn all_true(&self) -> bool {
        self.first_false_pos.is_none()
    }
    fn push(&mut self, f: bool) {
        if self.first_false_pos.is_none() && !f {
            self.first_false_pos = Some(self.size);
        }
        self.size += 1;
    }
    fn pop(&mut self) {
        self.size -= 1;
        if self.first_false_pos == Some(self.size) {
            self.first_false_pos = None;
        }
    }
    fn toggle_top(&mut self) {
        match self.first_false_pos {
            None => self.first_false_pos = Some(self.size - 1),
            Some(p) if p == self.size - 1 => self.first_false_pos = None,
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Signature opcode helpers
// ---------------------------------------------------------------------------

fn eval_checksig_pre_tapscript(
    sig: &[u8],
    pubkey: &[u8],
    script_code_slice: &[u8],
    flags: Flags,
    checker: &Checker,
    sigversion: SigVersion,
) -> Result<bool, ScriptError> {
    let mut script_code = script_code_slice.to_vec();
    if sigversion == SigVersion::Base {
        let mut needle = Vec::new();
        push_data(&mut needle, sig);
        let found = find_and_delete(&mut script_code, &needle);
        if found > 0 && flags & flags::CONST_SCRIPTCODE != 0 {
            return Err(ScriptError::SigFindAndDelete);
        }
    }
    check_signature_encoding(sig, flags)?;
    check_pubkey_encoding(pubkey, flags, sigversion)?;
    let success = checker.check_ecdsa_signature(sig, pubkey, &script_code, sigversion);
    if !success && flags & flags::NULLFAIL != 0 && !sig.is_empty() {
        return Err(ScriptError::SigNullFail);
    }
    Ok(success)
}

/// `bip-checkshrincs` charges by the kind of signature, not a flat 500: this is
/// what `bitcoin-hashcover/bitcoin` @ `p2mr-checkshrincs` actually uses
/// (`VALIDATION_WEIGHT_SHRINCS_STATEFUL` / `_STATELESS`), which its own BIP text
/// still calls "500 (provisional)".
pub const SHRINCS_WEIGHT_STATEFUL: i64 = 75;
pub const SHRINCS_WEIGHT_STATELESS: i64 = 750;
/// Largest stack element, and largest push, in a tapscript that contains
/// `OP_CHECKSHRINCS*`.
pub const MAX_SHRINCS_ELEMENT_SIZE: usize = 6_000;
/// Indicator byte of a stateless SHRINCS signature.
pub const SHRINCS_STATELESS_INDICATOR: u8 = 255;
/// `key_version` a tapscript SHRINCS key signs with (`bip-checkshrincs`).
pub const CHECKSHRINCS_KEY_VERSION: u8 = 0x03;
/// Context string the SHRINCS signature commits to in tapscript.
pub const CHECKSHRINCS_CONTEXT: &[u8] = b"bitcoin/tapscript";

fn consume_weight(execdata: &mut ExecData, units: i64) -> Res {
    let w = execdata
        .validation_weight_left
        .as_mut()
        .expect("validation weight initialised for tapscript");
    *w -= units;
    if *w < 0 {
        return Err(ScriptError::TapscriptValidationWeight);
    }
    Ok(())
}

/// Length implied by a SHRINCS indicator byte, as `bip-checkshrincs` restates
/// `shrincs_verify`'s rule: `None` when the byte cannot start a signature.
fn shrincs_signature_len(sig: &[u8]) -> Option<usize> {
    let &b = sig.first()?;
    if b == 255 {
        return Some(5_777); // stateless
    }
    let d = 255usize - b as usize;
    Some(1 + 16 + d.min(64).div_ceil(8) + 2 + 512 + 16 * d)
}

/// `OP_CHECKSHRINCS` core, steps 1 to 8 of the proposal. `Ok(None)` means "push
/// the empty vector" (an empty signature), `Ok(Some(true))` "push 0x01".
fn eval_checkshrincs(
    sig: &[u8],
    pubkey: &[u8],
    execdata: &mut ExecData,
    flags: Flags,
    checker: &Checker,
) -> Result<Option<bool>, ScriptError> {
    // Their order: an upgradable key size first, then the empty key, then the
    // charge — only a 48-byte SHRINCS key is charged, and the indicator byte
    // decides how much.
    let success = !sig.is_empty();
    if pubkey.is_empty() {
        return Err(ScriptError::TapscriptEmptyPubkey);
    }
    if pubkey.len() != 48 {
        if flags & flags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE != 0 {
            return Err(ScriptError::DiscourageUpgradablePubkeyType);
        }
        // Unknown key type, no charge: an upgrade hook that still reports the
        // empty signature as false, as their EvalCheckShrincs does.
        return Ok(if success { Some(true) } else { None });
    }
    if !success {
        return Ok(None); // empty signature: soft false, nothing charged
    }
    let units = if sig[0] == SHRINCS_STATELESS_INDICATOR {
        SHRINCS_WEIGHT_STATELESS
    } else {
        SHRINCS_WEIGHT_STATEFUL
    };
    consume_weight(execdata, units)?;
    let Some(s) = shrincs_signature_len(sig) else {
        return Err(ScriptError::ShrincsSigSize);
    };
    let (hash_type, sig) = if sig.len() == s {
        (0u8, sig)
    } else if sig.len() == s + 1 {
        let ht = sig[s];
        if ht == 0 {
            return Err(ScriptError::ShrincsSigHashtype);
        }
        (ht, &sig[..s])
    } else {
        return Err(ScriptError::ShrincsSigSize);
    };
    let msg = checker
        .mux_sighash(hash_type, CHECKSHRINCS_KEY_VERSION, execdata)
        .ok_or(ScriptError::ShrincsSigHashtype)?;
    if !crate::shrincs::verify(&msg, sig, CHECKSHRINCS_CONTEXT, pubkey) {
        return Err(ScriptError::ShrincsSig);
    }
    Ok(Some(true))
}

fn consume_validation_weight(execdata: &mut ExecData) -> Res {
    let w = execdata
        .validation_weight_left
        .as_mut()
        .expect("validation weight initialised for tapscript");
    *w -= VALIDATION_WEIGHT_PER_SIGOP_PASSED;
    if *w < 0 {
        return Err(ScriptError::TapscriptValidationWeight);
    }
    Ok(())
}

fn eval_checksig_tapscript(
    sig: &[u8],
    pubkey: &[u8],
    execdata: &mut ExecData,
    flags: Flags,
    checker: &Checker,
) -> Result<bool, ScriptError> {
    let success = !sig.is_empty();
    if success {
        consume_validation_weight(execdata)?;
    }
    if pubkey.is_empty() {
        return Err(ScriptError::TapscriptEmptyPubkey);
    } else if pubkey.len() == 32 {
        if success {
            checker.check_schnorr_signature(sig, pubkey, SigVersion::Tapscript, execdata)?;
        }
    } else if flags & flags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE != 0 {
        return Err(ScriptError::DiscourageUpgradablePubkeyType);
    }
    Ok(success)
}

// ---------------------------------------------------------------------------
// SHRINCSnet dialect (shrincsnet/bitcoin-dev @ d8b7845, doc/p2mr-pqc.md)
// ---------------------------------------------------------------------------

/// SHRINCSnet ECC leaf version (P-521 keys).
pub const P2MR_LEAF_ECC: u8 = 0xc4;
/// SHRINCSnet PQC key types: a bitmask of 0x01 SHRINCS, 0x02 P-521, 0x04 secp256k1.
pub const P2MR_PQC_KEY_SHRINCS: u8 = 0x01;
pub const P2MR_PQC_KEY_HYBRID: u8 = 0x03;
pub const P2MR_PQC_KEY_HYBRID_SECP256K1: u8 = 0x07;
/// `key_version` of a 98-byte (P-521 + secp256k1) key in the ECC leaf.
pub const P2MR_ECC_KEY_VERSION_HYBRID_SECP256K1: u8 = 0x06;

enum KeyType {
    Known,
    Malformed,
    Unknown,
}

fn p2mr_key_type(sigversion: SigVersion, pubkey: &[u8]) -> KeyType {
    if sigversion == SigVersion::P2mrEcc {
        // As in BIP 342, the size of a key is its type.
        return if pubkey.len() == 66 || pubkey.len() == 98 {
            KeyType::Known
        } else {
            KeyType::Unknown
        };
    }
    let expected = match pubkey[0] {
        P2MR_PQC_KEY_SHRINCS => 1 + 48,
        P2MR_PQC_KEY_HYBRID => 1 + 48 + 66,
        P2MR_PQC_KEY_HYBRID_SECP256K1 => 1 + 48 + 66 + 32,
        _ => return KeyType::Unknown,
    };
    if pubkey.len() == expected {
        KeyType::Known
    } else {
        KeyType::Malformed
    }
}

fn is_shrincs_signature_size(n: usize) -> bool {
    n == crate::shrincs::SHRINCS_SL_SIGNATURE_SIZE
        || (crate::shrincs::SHRINCS_SF_SIGNATURE_SIZE_MIN
            ..=crate::shrincs::SHRINCS_SF_SIGNATURE_SIZE_MAX)
            .contains(&n)
}

/// The scheme keys inside a SHRINCSnet key of a known type.
struct P2mrKey<'a> {
    shrincs: &'a [u8],
    p521: &'a [u8],
    secp: &'a [u8],
    key_version: u8,
}

impl P2mrKey<'_> {
    /// Total size of the ECC signature parts (secp256k1 64, P-521 132).
    fn ecc_sig_size(&self) -> usize {
        (if self.secp.is_empty() { 0 } else { 64 })
            + if self.p521.is_empty() {
                0
            } else {
                crate::p521::SIGNATURE_SIZE
            }
    }
}

/// Splits a key whose type [`p2mr_key_type`] found known.
fn split_p2mr_key(pubkey: &[u8], sigversion: SigVersion) -> P2mrKey<'_> {
    if sigversion == SigVersion::P2mrEcc {
        let hybrid = pubkey.len() == 98;
        P2mrKey {
            shrincs: &[],
            p521: &pubkey[..66],
            secp: if hybrid { &pubkey[66..] } else { &[] },
            key_version: if hybrid {
                P2MR_ECC_KEY_VERSION_HYBRID_SECP256K1
            } else {
                0
            },
        }
    } else {
        let t = pubkey[0];
        P2mrKey {
            shrincs: &pubkey[1..49],
            p521: if t & 0x02 != 0 { &pubkey[49..115] } else { &[] },
            secp: if t & 0x04 != 0 {
                &pubkey[115..147]
            } else {
                &[]
            },
            key_version: t,
        }
    }
}

/// Size rule for a signature without hash type: the ECC parts, then (PQC
/// keys) a SHRINCS signature of a possible size.
fn p2mr_sig_size_ok(k: &P2mrKey, len: usize) -> bool {
    let ecc = k.ecc_sig_size();
    if k.shrincs.is_empty() {
        len == ecc
    } else {
        len >= ecc && is_shrincs_signature_size(len - ecc)
    }
}

/// The sequential combiner: parts weakest first (secp256k1, P-521,
/// SHRINCS), each signing `base` followed by every signature byte before it.
fn verify_p2mr_parts(k: &P2mrKey, sig: &[u8], base: &[u8]) -> Result<(), ScriptError> {
    let secp_sig = &sig[..if k.secp.is_empty() { 0 } else { 64 }];
    let p521_sig = &sig[secp_sig.len()..secp_sig.len() + if k.p521.is_empty() { 0 } else { 132 }];
    let shrincs_sig = &sig[secp_sig.len() + p521_sig.len()..];
    if !k.secp.is_empty() && !verify_schnorr(secp_sig, k.secp, base) {
        return Err(ScriptError::P2mrSecp256k1Sig);
    }
    let mut m = base.to_vec();
    if !k.p521.is_empty() {
        m.extend_from_slice(secp_sig);
        if !crate::p521::verify(p521_sig, k.p521, &m) {
            return Err(ScriptError::P521Sig);
        }
    }
    if !k.shrincs.is_empty() {
        m.extend_from_slice(p521_sig);
        if !crate::shrincs::verify(&m, shrincs_sig, b"", k.shrincs) {
            return Err(ScriptError::ShrincsSig);
        }
    }
    Ok(())
}

/// SHRINCSnet `CheckP2MRSignature`.
fn check_p2mr_signature(
    sig: &[u8],
    pubkey: &[u8],
    sigversion: SigVersion,
    execdata: &ExecData,
    checker: &Checker,
) -> Result<(), ScriptError> {
    let k = split_p2mr_key(pubkey, sigversion);
    let mut hash_type = sighash::SIGHASH_DEFAULT;
    let mut sig = sig;
    if sigversion == SigVersion::P2mrEcc {
        // As in BIP 342, the hash type is there if the signature is one byte longer.
        let size = k.ecc_sig_size();
        if sig.len() != size && sig.len() != size + 1 {
            return Err(ScriptError::P2mrSigSize);
        }
        if sig.len() == size + 1 {
            hash_type = sig[size];
            sig = &sig[..size];
            if hash_type == sighash::SIGHASH_DEFAULT {
                return Err(ScriptError::SchnorrSigHashtype);
            }
        }
    } else {
        // The hash type is not optional: signature sizes vary.
        let Some((&ht, rest)) = sig.split_last() else {
            return Err(ScriptError::P2mrSigSize);
        };
        hash_type = ht;
        sig = rest;
        if hash_type == sighash::SIGHASH_DEFAULT {
            return Err(ScriptError::SchnorrSigHashtype);
        }
        if !p2mr_sig_size_ok(&k, sig.len()) {
            return Err(ScriptError::P2mrSigSize);
        }
    }
    let msg = checker
        .mux_sighash(hash_type, k.key_version, execdata)
        .ok_or(ScriptError::SchnorrSigHashtype)?;
    verify_p2mr_parts(&k, sig, &msg)
}

/// **Experimental, shorproof proposal (no draft exists):** post-quantum
/// `OP_CHECKSIGFROMSTACK` in SHRINCSnet leaves ([`flags::CSFS_PQ`]).
///
/// `<sig> <msg> <pubkey>`, BIP-348's semantics carried over to SHRINCSnet's
/// key types: the signature (no hash type byte: there is no transaction
/// digest) is the key's parts weakest first, each signing `msg` followed by
/// the signature bytes before it, exactly like `OP_CHECKSIG` with `msg` in
/// place of the signature hash. SHRINCS context empty. 50 budget units per
/// non-empty signature, debited first. Empty signature: push false. Unknown
/// key type: succeeds (non-standard). Malformed known type: fails.
///
/// As in BIP-348 there is no domain separation from `OP_CHECKSIG`: a key
/// used for oracle attestations must not also guard coins. And every
/// stateful SHRINCS signature, CSFS or not, uses up a state counter.
fn eval_checksigfromstack_p2mr(
    sig: &[u8],
    msg: &[u8],
    pubkey: &[u8],
    execdata: &mut ExecData,
    flags: Flags,
    sigversion: SigVersion,
) -> Result<bool, ScriptError> {
    let success = !sig.is_empty();
    if success {
        consume_validation_weight(execdata)?;
    }
    if pubkey.is_empty() {
        return Err(ScriptError::PubkeyType);
    }
    match p2mr_key_type(sigversion, pubkey) {
        KeyType::Known => {
            if success {
                let k = split_p2mr_key(pubkey, sigversion);
                if !p2mr_sig_size_ok(&k, sig.len()) {
                    return Err(ScriptError::P2mrSigSize);
                }
                verify_p2mr_parts(&k, sig, msg)?;
            }
        }
        KeyType::Malformed => return Err(ScriptError::P2mrPubkeySize),
        KeyType::Unknown => {
            if flags & flags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE != 0 {
                return Err(ScriptError::DiscourageUpgradablePubkeyType);
            }
        }
    }
    Ok(success)
}

/// SHRINCSnet `EvalChecksigP2MR`: BIP-342's sequence (50 units per non-empty
/// signature, debited first), except that a known key type with the wrong
/// size fails even with an empty signature.
fn eval_checksig_p2mr(
    sig: &[u8],
    pubkey: &[u8],
    execdata: &mut ExecData,
    flags: Flags,
    checker: &Checker,
    sigversion: SigVersion,
) -> Result<bool, ScriptError> {
    let success = !sig.is_empty();
    if success {
        consume_validation_weight(execdata)?;
    }
    if pubkey.is_empty() {
        return Err(ScriptError::PubkeyType);
    }
    match p2mr_key_type(sigversion, pubkey) {
        KeyType::Known => {
            if success {
                check_p2mr_signature(sig, pubkey, sigversion, execdata, checker)?;
            }
        }
        KeyType::Malformed => return Err(ScriptError::P2mrPubkeySize),
        KeyType::Unknown => {
            if flags & flags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE != 0 {
                return Err(ScriptError::DiscourageUpgradablePubkeyType);
            }
        }
    }
    Ok(success)
}

/// Experimental sigops cost of a SHRINCS check: a pure function of the
/// signature (its indicator byte), as CHECKSIGMUX requires, sized from the
/// worst-case SHA-256 compression count so that it holds on CPUs without
/// SHA extensions (≈2 compressions per unit; a Schnorr check is 50 units).
/// Every SHRINCS signature is larger than its own cost, so it always brings
/// enough witness budget to pay for itself.
pub fn shrincs_sigops_cost(sig_data: &[u8]) -> i64 {
    match sig_data.first() {
        Some(&crate::shrincs::FXMSS_HEIGHT) => MUX_COST_SHRINCS_STATELESS,
        Some(&leaf_height) => {
            MUX_COST_SHRINCS_STATEFUL + (crate::shrincs::FXMSS_HEIGHT - leaf_height) as i64
        }
        None => MUX_COST_SHRINCS_STATEFUL,
    }
}

/// CHECKSIGMUX `OP_CHECKSIG` / `OP_CHECKSIGADD` core (leaf 0xc2). Returns
/// whether the signature counts (pushed as true / added to the counter).
///
/// Order follows the draft: empty key fails; empty signature is a soft false;
/// reserved scheme flags succeed without cost; the hash_type byte is
/// mandatory; the scheme's cost is debited *after* verification but before
/// the result is used, so an exhausted budget wins over a bad signature.
///
/// Where the parent draft (signature = `signature_data || hash_type`) and the
/// flag-0x02 draft (64 *or* 65 bytes) disagree, the parent wins: a Schnorr
/// signature is always 65 bytes here.
fn eval_checksig_mux(
    sig: &[u8],
    pubkey: &[u8],
    execdata: &mut ExecData,
    flags: Flags,
    checker: &Checker,
) -> Result<bool, ScriptError> {
    let Some((&flag, pubkey_data)) = pubkey.split_first() else {
        return Err(ScriptError::PubkeyType);
    };
    let defined = match flag {
        MUX_FLAG_SCHNORR => flags & flags::MUX_SCHNORR != 0,
        MUX_FLAG_SHRINCS => flags & flags::MUX_SHRINCS != 0,
        _ => false,
    };
    // Policy: wallets must only use defined flags (like unknown key types in 0xc0).
    if !defined && flags & flags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE != 0 {
        return Err(ScriptError::DiscourageUpgradablePubkeyType);
    }
    let Some((&hash_type, sig_data)) = sig.split_last() else {
        return Ok(false);
    };
    if !defined {
        return Ok(true);
    }
    if hash_type == sighash::SIGHASH_DEFAULT
        || !(hash_type <= 0x03 || (0x81..=0x83).contains(&hash_type))
    {
        return Err(ScriptError::MuxSigHashtype);
    }
    let msg = checker.mux_sighash(hash_type, flag, execdata);
    let (ok, cost) = match flag {
        MUX_FLAG_SCHNORR => (
            pubkey_data.len() == 32
                && sig_data.len() == 64
                && msg.is_some_and(|m| verify_schnorr(sig_data, pubkey_data, &m)),
            MUX_COST_SCHNORR,
        ),
        MUX_FLAG_SHRINCS => (
            msg.is_some_and(|m| crate::shrincs::verify(&m, sig_data, b"", pubkey_data)),
            shrincs_sigops_cost(sig_data),
        ),
        _ => unreachable!("only defined flags reach verification"),
    };
    let w = execdata
        .validation_weight_left
        .as_mut()
        .expect("validation weight initialised for leaf 0xc2");
    *w -= cost;
    if *w < 0 {
        return Err(ScriptError::TapscriptValidationWeight);
    }
    if !ok {
        return Err(ScriptError::MuxSig);
    }
    Ok(true)
}

/// BIP-348 `OP_CHECKSIGFROMSTACK` semantics (port of Core PR #32247's
/// `EvalChecksigFromStack`). Same ordering rules as tapscript CHECKSIG:
/// upgradable key types first, empty sig = soft false, bad sig = hard fail.
pub fn eval_checksigfromstack(
    sig: &[u8],
    msg: &[u8],
    pubkey: &[u8],
    execdata: &mut ExecData,
    flags: Flags,
) -> Result<bool, ScriptError> {
    let success = !sig.is_empty();
    if success {
        // Counts against the BIP-342 sigops budget, like any signature check.
        consume_validation_weight(execdata)?;
    }
    if pubkey.is_empty() {
        return Err(ScriptError::PubkeyType);
    } else if pubkey.len() == 32 {
        if !success {
            return Ok(false);
        }
        if sig.len() != 64 {
            return Err(ScriptError::SchnorrSigSize);
        }
        // The message is NOT hashed first: BIP-340 accepts any length.
        if !verify_schnorr(sig, pubkey, msg) {
            return Err(ScriptError::SchnorrSig);
        }
    } else if flags & flags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE != 0 {
        return Err(ScriptError::DiscourageUpgradablePubkeyType);
    }
    Ok(success)
}

// ---------------------------------------------------------------------------
// EvalScript
// ---------------------------------------------------------------------------

#[inline]
fn num(v: &[u8], minimal: bool) -> Result<ScriptNum, ScriptError> {
    ScriptNum::decode(v, minimal, ScriptNum::DEFAULT_MAX_SIZE)
        .map_err(|_| ScriptError::UnknownError)
}

#[inline]
fn need(stack: &Stack, n: usize) -> Res {
    if stack.len() < n {
        Err(ScriptError::InvalidStackOperation)
    } else {
        Ok(())
    }
}

#[inline]
fn top(stack: &Stack, i: usize) -> &Valtype {
    &stack[stack.len() - i]
}

const VCH_TRUE: &[u8] = &[1];
const VCH_FALSE: &[u8] = &[];

fn is_disabled(op: u8) -> bool {
    matches!(
        op,
        OP_CAT
            | OP_SUBSTR
            | OP_LEFT
            | OP_RIGHT
            | OP_INVERT
            | OP_AND
            | OP_OR
            | OP_XOR
            | OP_2MUL
            | OP_2DIV
            | OP_MUL
            | OP_DIV
            | OP_MOD
            | OP_LSHIFT
            | OP_RSHIFT
    )
}

/// Core's `EvalScript`.
pub fn eval_script(
    stack: &mut Stack,
    script: &[u8],
    flags: Flags,
    checker: &Checker,
    sigversion: SigVersion,
    execdata: &mut ExecData,
) -> Res {
    debug_assert!(sigversion != SigVersion::Taproot);
    let pre_tapscript = matches!(sigversion, SigVersion::Base | SigVersion::WitnessV0);
    if pre_tapscript && script.len() > MAX_SCRIPT_SIZE {
        return Err(ScriptError::ScriptSize);
    }
    let mut pc = 0usize;
    let mut pbegincodehash = 0usize;
    let mut vf_exec = ConditionStack::default();
    let mut altstack: Stack = Vec::new();
    let mut op_count: i32 = 0;
    let require_minimal = flags & flags::MINIMALDATA != 0;
    let mut opcode_pos: u32 = 0;
    execdata.codeseparator_pos = 0xffff_ffff;

    while pc < script.len() {
        let f_exec = vf_exec.all_true();

        let Some(ins) = get_op(script, &mut pc) else {
            return Err(ScriptError::BadOpcode);
        };
        let opcode = ins.opcode;
        if ins.data.len() > execdata.max_element_size {
            return Err(ScriptError::PushSize);
        }
        if pre_tapscript && opcode > OP_16 {
            op_count += 1;
            if op_count > MAX_OPS_PER_SCRIPT {
                return Err(ScriptError::OpCount);
            }
        }
        if is_disabled(opcode) {
            return Err(ScriptError::DisabledOpcode);
        }
        if opcode == OP_CODESEPARATOR
            && sigversion == SigVersion::Base
            && flags & flags::CONST_SCRIPTCODE != 0
        {
            return Err(ScriptError::OpCodeSeparator);
        }

        if f_exec && opcode <= OP_PUSHDATA4 {
            if require_minimal && !check_minimal_push(ins.data, opcode) {
                return Err(ScriptError::MinimalData);
            }
            stack.push(ins.data.to_vec());
        } else if f_exec || (OP_IF..=OP_ENDIF).contains(&opcode) {
            match opcode {
                // Push value
                OP_1NEGATE | OP_1..=OP_16 => {
                    let n = opcode as i64 - (OP_1 as i64 - 1);
                    stack.push(ScriptNum(n).to_vch());
                }

                // Control
                OP_NOP => {}

                OP_CHECKLOCKTIMEVERIFY => {
                    if flags & flags::CHECKLOCKTIMEVERIFY != 0 {
                        need(stack, 1)?;
                        let lock_time = ScriptNum::decode(top(stack, 1), require_minimal, 5)
                            .map_err(|_| ScriptError::UnknownError)?;
                        if lock_time.0 < 0 {
                            return Err(ScriptError::NegativeLocktime);
                        }
                        if !checker.check_lock_time(lock_time.0) {
                            return Err(ScriptError::UnsatisfiedLocktime);
                        }
                    }
                }

                OP_CHECKSEQUENCEVERIFY => {
                    if flags & flags::CHECKSEQUENCEVERIFY != 0 {
                        need(stack, 1)?;
                        let sequence = ScriptNum::decode(top(stack, 1), require_minimal, 5)
                            .map_err(|_| ScriptError::UnknownError)?;
                        if sequence.0 < 0 {
                            return Err(ScriptError::NegativeLocktime);
                        }
                        if sequence.0 & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0
                            && !checker.check_sequence(sequence.0)
                        {
                            return Err(ScriptError::UnsatisfiedLocktime);
                        }
                    }
                }

                // ---- BIP-119 ------------------------------------------------
                OP_CHECKTEMPLATEVERIFY => {
                    // Pre-activation policy has its own flag (as in Core PR #31989);
                    // see `flags::from_core_policy` for mapping today's Core flags.
                    if flags & flags::DISCOURAGE_CHECKTEMPLATEVERIFY != 0 {
                        return Err(ScriptError::DiscourageUpgradableNops);
                    }
                    if flags & flags::CHECKTEMPLATEVERIFY != 0 {
                        need(stack, 1)?;
                        let arg = top(stack, 1);
                        if arg.len() == 32 {
                            if !checker.check_default_template_hash(arg) {
                                return Err(ScriptError::TemplateMismatch);
                            }
                        } else if flags & flags::DISCOURAGE_UPGRADABLE_CHECKTEMPLATEVERIFY != 0 {
                            // Other sizes are reserved for future template types.
                            return Err(ScriptError::DiscourageUpgradableNops);
                        }
                    }
                }

                OP_NOP1 | OP_NOP5..=OP_NOP10 => {
                    if flags & flags::DISCOURAGE_UPGRADABLE_NOPS != 0 {
                        return Err(ScriptError::DiscourageUpgradableNops);
                    }
                }

                OP_IF | OP_NOTIF => {
                    let mut value = false;
                    if f_exec {
                        if stack.is_empty() {
                            return Err(ScriptError::UnbalancedConditional);
                        }
                        let vch = top(stack, 1);
                        if sigversion.is_tapscript_like()
                            && (vch.len() > 1 || (vch.len() == 1 && vch[0] != 1))
                        {
                            return Err(ScriptError::TapscriptMinimalIf);
                        }
                        if sigversion == SigVersion::WitnessV0 && flags & flags::MINIMALIF != 0 {
                            if vch.len() > 1 || (vch.len() == 1 && vch[0] != 1) {
                                return Err(ScriptError::MinimalIf);
                            }
                        }
                        value = cast_to_bool(vch);
                        if opcode == OP_NOTIF {
                            value = !value;
                        }
                        stack.pop();
                    }
                    vf_exec.push(value);
                }

                OP_ELSE => {
                    if vf_exec.is_empty() {
                        return Err(ScriptError::UnbalancedConditional);
                    }
                    vf_exec.toggle_top();
                }

                OP_ENDIF => {
                    if vf_exec.is_empty() {
                        return Err(ScriptError::UnbalancedConditional);
                    }
                    vf_exec.pop();
                }

                OP_VERIFY => {
                    need(stack, 1)?;
                    if cast_to_bool(top(stack, 1)) {
                        stack.pop();
                    } else {
                        return Err(ScriptError::Verify);
                    }
                }

                OP_RETURN => return Err(ScriptError::OpReturn),

                // Stack ops
                OP_TOALTSTACK => {
                    need(stack, 1)?;
                    altstack.push(stack.pop().unwrap());
                }
                OP_FROMALTSTACK => {
                    let Some(v) = altstack.pop() else {
                        return Err(ScriptError::InvalidAltstackOperation);
                    };
                    stack.push(v);
                }
                OP_2DROP => {
                    need(stack, 2)?;
                    stack.pop();
                    stack.pop();
                }
                OP_2DUP => {
                    need(stack, 2)?;
                    let (a, b) = (top(stack, 2).clone(), top(stack, 1).clone());
                    stack.push(a);
                    stack.push(b);
                }
                OP_3DUP => {
                    need(stack, 3)?;
                    let (a, b, c) = (
                        top(stack, 3).clone(),
                        top(stack, 2).clone(),
                        top(stack, 1).clone(),
                    );
                    stack.push(a);
                    stack.push(b);
                    stack.push(c);
                }
                OP_2OVER => {
                    need(stack, 4)?;
                    let (a, b) = (top(stack, 4).clone(), top(stack, 3).clone());
                    stack.push(a);
                    stack.push(b);
                }
                OP_2ROT => {
                    need(stack, 6)?;
                    let n = stack.len();
                    let a = stack.remove(n - 6);
                    let b = stack.remove(n - 6);
                    stack.push(a);
                    stack.push(b);
                }
                OP_2SWAP => {
                    need(stack, 4)?;
                    let n = stack.len();
                    stack.swap(n - 4, n - 2);
                    stack.swap(n - 3, n - 1);
                }
                OP_IFDUP => {
                    need(stack, 1)?;
                    let v = top(stack, 1).clone();
                    if cast_to_bool(&v) {
                        stack.push(v);
                    }
                }
                OP_DEPTH => {
                    let n = stack.len() as i64;
                    stack.push(ScriptNum(n).to_vch());
                }
                OP_DROP => {
                    need(stack, 1)?;
                    stack.pop();
                }
                OP_DUP => {
                    need(stack, 1)?;
                    let v = top(stack, 1).clone();
                    stack.push(v);
                }
                OP_NIP => {
                    need(stack, 2)?;
                    let n = stack.len();
                    stack.remove(n - 2);
                }
                OP_OVER => {
                    need(stack, 2)?;
                    let v = top(stack, 2).clone();
                    stack.push(v);
                }
                OP_PICK | OP_ROLL => {
                    need(stack, 2)?;
                    let n = num(top(stack, 1), require_minimal)?.getint();
                    stack.pop();
                    if n < 0 || n as usize >= stack.len() {
                        return Err(ScriptError::InvalidStackOperation);
                    }
                    let idx = stack.len() - n as usize - 1;
                    let v = if opcode == OP_ROLL {
                        stack.remove(idx)
                    } else {
                        stack[idx].clone()
                    };
                    stack.push(v);
                }
                OP_ROT => {
                    need(stack, 3)?;
                    let n = stack.len();
                    stack.swap(n - 3, n - 2);
                    stack.swap(n - 2, n - 1);
                }
                OP_SWAP => {
                    need(stack, 2)?;
                    let n = stack.len();
                    stack.swap(n - 2, n - 1);
                }
                OP_TUCK => {
                    need(stack, 2)?;
                    let v = top(stack, 1).clone();
                    let n = stack.len();
                    stack.insert(n - 2, v);
                }
                OP_SIZE => {
                    need(stack, 1)?;
                    let n = top(stack, 1).len() as i64;
                    stack.push(ScriptNum(n).to_vch());
                }

                // Bitwise logic
                OP_EQUAL | OP_EQUALVERIFY => {
                    need(stack, 2)?;
                    let b = stack.pop().unwrap();
                    let a = stack.pop().unwrap();
                    let equal = a == b;
                    stack.push(if equal { VCH_TRUE } else { VCH_FALSE }.to_vec());
                    if opcode == OP_EQUALVERIFY {
                        if equal {
                            stack.pop();
                        } else {
                            return Err(ScriptError::EqualVerify);
                        }
                    }
                }

                // Numeric
                OP_1ADD | OP_1SUB | OP_NEGATE | OP_ABS | OP_NOT | OP_0NOTEQUAL => {
                    need(stack, 1)?;
                    let bn = num(top(stack, 1), require_minimal)?.0;
                    let r = match opcode {
                        OP_1ADD => bn + 1,
                        OP_1SUB => bn - 1,
                        OP_NEGATE => -bn,
                        OP_ABS => bn.abs(),
                        OP_NOT => (bn == 0) as i64,
                        _ => (bn != 0) as i64,
                    };
                    stack.pop();
                    stack.push(ScriptNum(r).to_vch());
                }

                OP_ADD
                | OP_SUB
                | OP_BOOLAND
                | OP_BOOLOR
                | OP_NUMEQUAL
                | OP_NUMEQUALVERIFY
                | OP_NUMNOTEQUAL
                | OP_LESSTHAN
                | OP_GREATERTHAN
                | OP_LESSTHANOREQUAL
                | OP_GREATERTHANOREQUAL
                | OP_MIN
                | OP_MAX => {
                    need(stack, 2)?;
                    let b1 = num(top(stack, 2), require_minimal)?.0;
                    let b2 = num(top(stack, 1), require_minimal)?.0;
                    let r = match opcode {
                        OP_ADD => b1 + b2,
                        OP_SUB => b1 - b2,
                        OP_BOOLAND => (b1 != 0 && b2 != 0) as i64,
                        OP_BOOLOR => (b1 != 0 || b2 != 0) as i64,
                        OP_NUMEQUAL | OP_NUMEQUALVERIFY => (b1 == b2) as i64,
                        OP_NUMNOTEQUAL => (b1 != b2) as i64,
                        OP_LESSTHAN => (b1 < b2) as i64,
                        OP_GREATERTHAN => (b1 > b2) as i64,
                        OP_LESSTHANOREQUAL => (b1 <= b2) as i64,
                        OP_GREATERTHANOREQUAL => (b1 >= b2) as i64,
                        OP_MIN => b1.min(b2),
                        _ => b1.max(b2),
                    };
                    stack.pop();
                    stack.pop();
                    stack.push(ScriptNum(r).to_vch());
                    if opcode == OP_NUMEQUALVERIFY {
                        if cast_to_bool(top(stack, 1)) {
                            stack.pop();
                        } else {
                            return Err(ScriptError::NumEqualVerify);
                        }
                    }
                }

                OP_WITHIN => {
                    need(stack, 3)?;
                    let b1 = num(top(stack, 3), require_minimal)?.0;
                    let b2 = num(top(stack, 2), require_minimal)?.0;
                    let b3 = num(top(stack, 1), require_minimal)?.0;
                    let value = b2 <= b1 && b1 < b3;
                    stack.truncate(stack.len() - 3);
                    stack.push(if value { VCH_TRUE } else { VCH_FALSE }.to_vec());
                }

                // Crypto
                OP_RIPEMD160 | OP_SHA1 | OP_SHA256 | OP_HASH160 | OP_HASH256 => {
                    need(stack, 1)?;
                    let v = stack.pop().unwrap();
                    let h: Vec<u8> = match opcode {
                        OP_RIPEMD160 => ripemd160::Hash::hash(&v).to_byte_array().to_vec(),
                        OP_SHA1 => sha1::Hash::hash(&v).to_byte_array().to_vec(),
                        OP_SHA256 => sha256::Hash::hash(&v).to_byte_array().to_vec(),
                        OP_HASH160 => hash160::Hash::hash(&v).to_byte_array().to_vec(),
                        _ => sha256d::Hash::hash(&v).to_byte_array().to_vec(),
                    };
                    stack.push(h);
                }

                OP_CODESEPARATOR => {
                    pbegincodehash = pc;
                    execdata.codeseparator_pos = opcode_pos;
                }

                OP_CHECKSIG | OP_CHECKSIGVERIFY => {
                    need(stack, 2)?;
                    let sig = top(stack, 2).clone();
                    let pubkey = top(stack, 1).clone();
                    let success = match sigversion {
                        SigVersion::Tapscript => {
                            eval_checksig_tapscript(&sig, &pubkey, execdata, flags, checker)?
                        }
                        SigVersion::Checksigmux => {
                            eval_checksig_mux(&sig, &pubkey, execdata, flags, checker)?
                        }
                        SigVersion::P2mrPqc | SigVersion::P2mrEcc => {
                            eval_checksig_p2mr(&sig, &pubkey, execdata, flags, checker, sigversion)?
                        }
                        _ => eval_checksig_pre_tapscript(
                            &sig,
                            &pubkey,
                            &script[pbegincodehash..],
                            flags,
                            checker,
                            sigversion,
                        )?,
                    };
                    stack.pop();
                    stack.pop();
                    stack.push(if success { VCH_TRUE } else { VCH_FALSE }.to_vec());
                    if opcode == OP_CHECKSIGVERIFY {
                        if success {
                            stack.pop();
                        } else {
                            return Err(ScriptError::CheckSigVerify);
                        }
                    }
                }

                OP_CHECKSHRINCS | OP_CHECKSHRINCSVERIFY | OP_CHECKSHRINCSADD
                    if flags & flags::CHECKSHRINCS != 0 && sigversion == SigVersion::Tapscript =>
                {
                    // hashcover `bip-checkshrincs`: the three opcodes carved out
                    // of OP_SUCCESS210-212. With the flag off they are still
                    // OP_SUCCESSx and never reach this match.
                    let add = opcode == OP_CHECKSHRINCSADD;
                    need(stack, if add { 3 } else { 2 })?;
                    let (sig, n, pubkey) = if add {
                        (
                            top(stack, 3).clone(),
                            num(top(stack, 2), require_minimal)?.0,
                            top(stack, 1).clone(),
                        )
                    } else {
                        (top(stack, 2).clone(), 0, top(stack, 1).clone())
                    };
                    let r = eval_checkshrincs(&sig, &pubkey, execdata, flags, checker)?;
                    stack.truncate(stack.len() - if add { 3 } else { 2 });
                    let pushed = match r {
                        None if add => Some(n),
                        None => None,
                        Some(true) if add => Some(n + 1),
                        Some(true) => Some(1),
                        Some(false) => Some(0),
                    };
                    match (opcode, pushed) {
                        (OP_CHECKSHRINCSVERIFY, Some(0)) | (OP_CHECKSHRINCSVERIFY, None) => {
                            return Err(ScriptError::CheckShrincsVerify);
                        }
                        (OP_CHECKSHRINCSVERIFY, _) => {}
                        (_, Some(v)) => stack.push(ScriptNum(v).to_vch()),
                        (_, None) => stack.push(Vec::new()),
                    }
                }

                OP_CHECKSIGADD => {
                    if pre_tapscript {
                        return Err(ScriptError::BadOpcode);
                    }
                    need(stack, 3)?;
                    let sig = top(stack, 3).clone();
                    let n = num(top(stack, 2), require_minimal)?.0;
                    let pubkey = top(stack, 1).clone();
                    let success = if sigversion == SigVersion::Checksigmux {
                        eval_checksig_mux(&sig, &pubkey, execdata, flags, checker)?
                    } else if matches!(sigversion, SigVersion::P2mrPqc | SigVersion::P2mrEcc) {
                        eval_checksig_p2mr(&sig, &pubkey, execdata, flags, checker, sigversion)?
                    } else {
                        eval_checksig_tapscript(&sig, &pubkey, execdata, flags, checker)?
                    };
                    stack.truncate(stack.len() - 3);
                    stack.push(ScriptNum(n + success as i64).to_vch());
                }

                OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                    if sigversion.is_tapscript_like() {
                        return Err(ScriptError::TapscriptCheckMultisig);
                    }
                    let mut i: usize = 1;
                    if stack.len() < i {
                        return Err(ScriptError::InvalidStackOperation);
                    }
                    let mut keys_count = num(top(stack, i), require_minimal)?.getint();
                    if keys_count < 0 || keys_count > MAX_PUBKEYS_PER_MULTISIG {
                        return Err(ScriptError::PubkeyCount);
                    }
                    op_count += keys_count;
                    if op_count > MAX_OPS_PER_SCRIPT {
                        return Err(ScriptError::OpCount);
                    }
                    i += 1;
                    let mut ikey = i;
                    // Position of the last non-signature item (top = 1), for NULLFAIL cleanup.
                    let mut ikey2 = keys_count as usize + 2;
                    i += keys_count as usize;
                    if stack.len() < i {
                        return Err(ScriptError::InvalidStackOperation);
                    }
                    let mut sigs_count = num(top(stack, i), require_minimal)?.getint();
                    if sigs_count < 0 || sigs_count > keys_count {
                        return Err(ScriptError::SigCount);
                    }
                    i += 1;
                    let mut isig = i;
                    i += sigs_count as usize;
                    if stack.len() < i {
                        return Err(ScriptError::InvalidStackOperation);
                    }

                    let mut script_code = script[pbegincodehash..].to_vec();
                    for k in 0..sigs_count as usize {
                        if sigversion == SigVersion::Base {
                            let mut needle = Vec::new();
                            push_data(&mut needle, top(stack, isig + k));
                            let found = find_and_delete(&mut script_code, &needle);
                            if found > 0 && flags & flags::CONST_SCRIPTCODE != 0 {
                                return Err(ScriptError::SigFindAndDelete);
                            }
                        }
                    }

                    let mut success = true;
                    while success && sigs_count > 0 {
                        let sig = top(stack, isig);
                        let pubkey = top(stack, ikey);
                        // Order of these checks is observable (see Core's script tests).
                        check_signature_encoding(sig, flags)?;
                        check_pubkey_encoding(pubkey, flags, sigversion)?;
                        let ok =
                            checker.check_ecdsa_signature(sig, pubkey, &script_code, sigversion);
                        if ok {
                            isig += 1;
                            sigs_count -= 1;
                        }
                        ikey += 1;
                        keys_count -= 1;
                        if sigs_count > keys_count {
                            success = false;
                        }
                    }

                    // Clean up the stack of actual arguments.
                    while i > 1 {
                        i -= 1;
                        if !success
                            && flags & flags::NULLFAIL != 0
                            && ikey2 == 0
                            && !top(stack, 1).is_empty()
                        {
                            return Err(ScriptError::SigNullFail);
                        }
                        if ikey2 > 0 {
                            ikey2 -= 1;
                        }
                        stack.pop();
                    }

                    // The historic off-by-one: one extra, unchecked element is consumed.
                    if stack.is_empty() {
                        return Err(ScriptError::InvalidStackOperation);
                    }
                    if flags & flags::NULLDUMMY != 0 && !top(stack, 1).is_empty() {
                        return Err(ScriptError::SigNullDummy);
                    }
                    stack.pop();
                    stack.push(if success { VCH_TRUE } else { VCH_FALSE }.to_vec());
                    if opcode == OP_CHECKMULTISIGVERIFY {
                        if success {
                            stack.pop();
                        } else {
                            return Err(ScriptError::CheckMultisigVerify);
                        }
                    }
                }

                // ---- BIP-348 ------------------------------------------------
                OP_CHECKSIGFROMSTACK => {
                    // Tapscript only. (Reaching this in tapscript implies the
                    // CHECKSIGFROMSTACK flag is set: otherwise the OP_SUCCESS
                    // pre-scan already decided the spend.)
                    // CHECKSIGMUX leaves never get here: there 0xcc stays
                    // OP_SUCCESS204 (BIP-348 only defines it for leaf 0xc0).
                    // SHRINCSnet leaves get here only with CSFS_PQ active.
                    let pq = matches!(sigversion, SigVersion::P2mrPqc | SigVersion::P2mrEcc);
                    if pre_tapscript || (sigversion != SigVersion::Tapscript && !pq) {
                        return Err(ScriptError::BadOpcode);
                    }
                    // <sig> <msg> <pubkey>
                    need(stack, 3)?;
                    let sig = top(stack, 3).clone();
                    let msg = top(stack, 2).clone();
                    let pubkey = top(stack, 1).clone();
                    let success = if pq {
                        eval_checksigfromstack_p2mr(
                            &sig, &msg, &pubkey, execdata, flags, sigversion,
                        )?
                    } else {
                        eval_checksigfromstack(&sig, &msg, &pubkey, execdata, flags)?
                    };
                    stack.truncate(stack.len() - 3);
                    stack.push(if success { VCH_TRUE } else { VCH_FALSE }.to_vec());
                }

                _ => return Err(ScriptError::BadOpcode),
            }
        }

        if stack.len() + altstack.len() > MAX_STACK_SIZE {
            return Err(ScriptError::StackSize);
        }
        opcode_pos = opcode_pos.wrapping_add(1);
    }

    if !vf_exec.is_empty() {
        return Err(ScriptError::UnbalancedConditional);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Witness programs
// ---------------------------------------------------------------------------

fn witness_stack_serialized_size(stack: &[Valtype]) -> usize {
    fn cs(n: usize) -> usize {
        if n < 253 {
            1
        } else if n <= 0xffff {
            3
        } else if n <= 0xffff_ffff {
            5
        } else {
            9
        }
    }
    cs(stack.len()) + stack.iter().map(|e| cs(e.len()) + e.len()).sum::<usize>()
}

fn execute_witness_script(
    stack_in: &[Valtype],
    exec_script: &[u8],
    flags: Flags,
    sigversion: SigVersion,
    checker: &Checker,
    execdata: &mut ExecData,
) -> Res {
    let mut stack: Stack = stack_in.to_vec();

    let mut has_checkshrincs = false;
    if sigversion.is_tapscript_like() {
        // OP_SUCCESSx processing overrides everything, including stack element size limits.
        let mut pc = 0usize;
        while pc < exec_script.len() {
            let Some(ins) = get_op(exec_script, &mut pc) else {
                return Err(ScriptError::BadOpcode);
            };
            if is_op_success(ins.opcode) {
                let pq_leaf = matches!(sigversion, SigVersion::P2mrPqc | SigVersion::P2mrEcc);
                if matches!(
                    ins.opcode,
                    OP_CHECKSHRINCS | OP_CHECKSHRINCSVERIFY | OP_CHECKSHRINCSADD
                ) && sigversion == SigVersion::Tapscript
                    && flags & flags::CHECKSHRINCS != 0
                {
                    // Real opcodes now, not OP_SUCCESSx: keep scanning, and
                    // remember that the large-element rules apply to this script.
                    has_checkshrincs = true;
                } else if ins.opcode == OP_CHECKSIGFROMSTACK
                    && pq_leaf
                    && flags & flags::CSFS_PQ != 0
                {
                    // Post-quantum CSFS active: a real opcode, keep scanning.
                } else if ins.opcode == OP_CHECKSIGFROMSTACK && sigversion == SigVersion::Tapscript
                {
                    if flags & flags::DISCOURAGE_CHECKSIGFROMSTACK != 0 {
                        return Err(ScriptError::DiscourageOpSuccess);
                    } else if flags & flags::CHECKSIGFROMSTACK == 0 {
                        return Ok(()); // still OP_SUCCESS204
                    }
                    // Active: a real opcode now, keep scanning.
                } else {
                    if flags & flags::DISCOURAGE_OP_SUCCESS != 0 {
                        return Err(ScriptError::DiscourageOpSuccess);
                    }
                    return Ok(());
                }
            }
        }
        if stack.len() > MAX_STACK_SIZE {
            return Err(ScriptError::StackSize);
        }
    }

    // `bip-checkshrincs`: a tapscript that contains OP_CHECKSHRINCS* lifts the
    // 520-byte limit on *initial* stack elements, because they can only be
    // consumed, never produced (rule 6 below checks what is left at the end).
    let element_limit = if has_checkshrincs {
        MAX_SHRINCS_ELEMENT_SIZE
    } else {
        sigversion.max_element_size()
    };
    execdata.max_element_size = element_limit;
    if stack.iter().any(|e| e.len() > element_limit) {
        return Err(ScriptError::PushSize);
    }

    eval_script(
        &mut stack,
        exec_script,
        flags,
        checker,
        sigversion,
        execdata,
    )?;

    // Witness scripts implicitly require a clean stack.
    if stack.len() != 1 {
        return Err(ScriptError::CleanStack);
    }

    if !cast_to_bool(&stack[0]) {
        return Err(ScriptError::EvalFalse);
    }
    Ok(())
}

/// BIP-341 tapleaf hash.
pub fn tapleaf_hash(leaf_version: u8, script: &[u8]) -> [u8; 32] {
    let mut d = Vec::with_capacity(script.len() + 4);
    d.push(leaf_version);
    sighash::ser_string(&mut d, script);
    tagged_hash("TapLeaf", &d)
}

/// BIP-341 tapbranch hash (children sorted lexicographically).
pub fn tapbranch_hash(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut d = Vec::with_capacity(64);
    if a < b {
        d.extend_from_slice(a);
        d.extend_from_slice(b);
    } else {
        d.extend_from_slice(b);
        d.extend_from_slice(a);
    }
    tagged_hash("TapBranch", &d)
}

/// BIP-341 tweak `t = H_TapTweak(P || merkle_root)`.
pub fn taptweak_hash(internal_key: &[u8; 32], merkle_root: Option<&[u8; 32]>) -> [u8; 32] {
    let mut d = internal_key.to_vec();
    if let Some(r) = merkle_root {
        d.extend_from_slice(r);
    }
    tagged_hash("TapTweak", &d)
}

/// Build a taproot output committing to a single tapscript leaf (depth 0).
/// Returns `(output_key, control_block)`.
pub fn single_leaf_taproot(internal_key: &XOnlyPublicKey, script: &[u8]) -> ([u8; 32], Vec<u8>) {
    let internal = internal_key.to_byte_array();
    let root = tapleaf_hash(TAPROOT_LEAF_TAPSCRIPT, script);
    let tweak =
        Scalar::from_be_bytes(taptweak_hash(&internal, Some(&root))).expect("tweak in range");
    let (output, parity) = internal_key.add_tweak(&tweak).expect("valid tweak");
    let mut control = vec![TAPROOT_LEAF_TAPSCRIPT | if parity == Parity::Odd { 1 } else { 0 }];
    control.extend_from_slice(&internal);
    (output.to_byte_array(), control)
}

fn verify_taproot_commitment(control: &[u8], program: &[u8], leaf_hash: &[u8; 32]) -> bool {
    let path_len = (control.len() - TAPROOT_CONTROL_BASE_SIZE) / TAPROOT_CONTROL_NODE_SIZE;
    let mut k = *leaf_hash;
    for i in 0..path_len {
        let start = TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * i;
        k = tapbranch_hash(&k, &control[start..start + TAPROOT_CONTROL_NODE_SIZE]);
    }
    let internal: [u8; 32] = control[1..33].try_into().unwrap();
    let Ok(p) = XOnlyPublicKey::from_byte_array(internal) else {
        return false;
    };
    let Ok(q_bytes) = <[u8; 32]>::try_from(program) else {
        return false;
    };
    let Ok(q) = XOnlyPublicKey::from_byte_array(q_bytes) else {
        return false;
    };
    let Ok(tweak) = Scalar::from_be_bytes(taptweak_hash(&internal, Some(&k))) else {
        return false;
    };
    let parity = if control[0] & 1 == 1 {
        Parity::Odd
    } else {
        Parity::Even
    };
    p.tweak_add_check(&q, parity, tweak)
}

/// Fold a tapleaf hash up a Merkle path (32-byte nodes), BIP-341 style.
fn merkle_root_from_path(leaf_hash: [u8; 32], path: &[u8]) -> [u8; 32] {
    path.chunks_exact(TAPROOT_CONTROL_NODE_SIZE)
        .fold(leaf_hash, |k, node| tapbranch_hash(&k, node))
}

/// BIP-360 "Script Validation", step by step. The leaf is then executed with
/// BIP-342 rules: secp256k1 Schnorr CHECKSIG works, and so do CTV and CSFS
/// when their own switches are on.
fn verify_p2mr(
    witness: &[Valtype],
    program: &[u8],
    flags: Flags,
    checker: &Checker,
    execdata: &mut ExecData,
) -> Res {
    let is_annex = |e: &Valtype| !e.is_empty() && e[0] == ANNEX_TAG;
    // "Fail if the witness stack does not have two or more elements."
    if witness.is_empty() {
        return Err(ScriptError::WitnessProgramWitnessEmpty);
    }
    // BIP 360 names no error; Core's convention for a witness program spent with
    // too few elements (segwit v0, and Hashcover's P2MR) is WITNESS_PROGRAM_MISMATCH.
    if witness.len() < 2 {
        return Err(ScriptError::WitnessProgramMismatch);
    }
    // "Fail if the witness stack has exactly two elements and the first byte of
    //  the last element is 0x50."
    let mut stack: &[Valtype] = witness;
    if is_annex(&stack[stack.len() - 1]) {
        if stack.len() == 2 {
            return Err(ScriptError::WitnessProgramMismatch);
        }
        let mut ser = Vec::new();
        sighash::ser_string(&mut ser, &stack[stack.len() - 1]);
        execdata.annex_hash = Some(sha256::Hash::hash(&ser).to_byte_array());
        stack = &stack[..stack.len() - 1];
    }
    // At least two elements remain (three or more before removing an annex).
    let control = &stack[stack.len() - 1];
    let script = &stack[stack.len() - 2];
    let stack = &stack[..stack.len() - 2];

    // Control block: 1 + 32*m bytes, 0 <= m <= 128.
    if control.is_empty()
        || control.len() > 1 + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT
        || (control.len() - 1) % TAPROOT_CONTROL_NODE_SIZE != 0
    {
        return Err(ScriptError::TaprootWrongControlSize);
    }
    // "the last bit of c[0] is unused and must be 1."
    if control[0] & 1 != 1 {
        return Err(ScriptError::P2mrInvalidControlByte);
    }
    let leaf_version = control[0] & TAPROOT_LEAF_MASK;
    let leaf_hash = tapleaf_hash(leaf_version, script);
    if merkle_root_from_path(leaf_hash, &control[1..]) != program {
        return Err(ScriptError::WitnessProgramMismatch);
    }
    execdata.tapleaf_hash = Some(leaf_hash);
    if flags & flags::SHRINCSNET != 0 {
        // SHRINCSnet rules (BIP 360 0.12): a tree of a single leaf is not
        // executed; only leaf versions 0xc2 and 0xc4 are defined.
        if control.len() == 1 {
            if flags & flags::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION != 0 {
                return Err(ScriptError::DiscourageUpgradableTaprootVersion);
            }
            return Ok(());
        }
        let sigversion = match leaf_version {
            TAPROOT_LEAF_CHECKSIGMUX => Some(SigVersion::P2mrPqc),
            P2MR_LEAF_ECC => {
                if flags & flags::P2MR_ECC_DISABLED != 0 {
                    return Err(ScriptError::P2mrEccDisabled);
                }
                Some(SigVersion::P2mrEcc)
            }
            _ => None,
        };
        if let Some(sigversion) = sigversion {
            execdata.validation_weight_left =
                Some(witness_stack_serialized_size(witness) as i64 + VALIDATION_WEIGHT_OFFSET);
            return execute_witness_script(stack, script, flags, sigversion, checker, execdata);
        }
        if flags & flags::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION != 0 {
            return Err(ScriptError::DiscourageUpgradableTaprootVersion);
        }
        return Ok(());
    }
    let sigversion = match leaf_version {
        TAPROOT_LEAF_TAPSCRIPT => Some(SigVersion::Tapscript),
        TAPROOT_LEAF_CHECKSIGMUX if flags & flags::CHECKSIGMUX != 0 => {
            Some(SigVersion::Checksigmux)
        }
        _ => None,
    };
    if let Some(sigversion) = sigversion {
        // Both leaf versions start from the BIP-342 budget: 50 + witness size.
        execdata.validation_weight_left =
            Some(witness_stack_serialized_size(witness) as i64 + VALIDATION_WEIGHT_OFFSET);
        return execute_witness_script(stack, script, flags, sigversion, checker, execdata);
    }
    if flags & flags::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION != 0 {
        return Err(ScriptError::DiscourageUpgradableTaprootVersion);
    }
    Ok(())
}

fn verify_witness_program(
    witness: &[Valtype],
    witversion: u8,
    program: &[u8],
    flags: Flags,
    checker: &Checker,
    is_p2sh: bool,
) -> Res {
    let mut execdata = ExecData::default();
    let mut stack: &[Valtype] = witness;

    if witversion == 0 {
        if program.len() == 32 {
            // P2WSH
            let Some((script_bytes, rest)) = stack.split_last() else {
                return Err(ScriptError::WitnessProgramWitnessEmpty);
            };
            if sha256::Hash::hash(script_bytes).to_byte_array() != program {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            execute_witness_script(
                rest,
                script_bytes,
                flags,
                SigVersion::WitnessV0,
                checker,
                &mut execdata,
            )
        } else if program.len() == 20 {
            // P2WPKH
            if stack.len() != 2 {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            let mut exec_script = vec![OP_DUP, OP_HASH160];
            push_data(&mut exec_script, program);
            exec_script.push(OP_EQUALVERIFY);
            exec_script.push(OP_CHECKSIG);
            execute_witness_script(
                stack,
                &exec_script,
                flags,
                SigVersion::WitnessV0,
                checker,
                &mut execdata,
            )
        } else {
            Err(ScriptError::WitnessProgramWrongLength)
        }
    } else if witversion == 1 && program.len() == 32 && !is_p2sh {
        // BIP-341 taproot
        if flags & flags::TAPROOT == 0 {
            return Ok(());
        }
        if stack.is_empty() {
            return Err(ScriptError::WitnessProgramWitnessEmpty);
        }
        if stack.len() >= 2 {
            let last = &stack[stack.len() - 1];
            if !last.is_empty() && last[0] == ANNEX_TAG {
                let mut ser = Vec::new();
                sighash::ser_string(&mut ser, last);
                execdata.annex_hash = Some(sha256::Hash::hash(&ser).to_byte_array());
                stack = &stack[..stack.len() - 1];
            }
        }
        if stack.len() == 1 {
            // Key path.
            checker.check_schnorr_signature(&stack[0], program, SigVersion::Taproot, &execdata)
        } else {
            // Script path.
            let control = &stack[stack.len() - 1];
            let script = &stack[stack.len() - 2];
            let stack = &stack[..stack.len() - 2];
            if control.len() < TAPROOT_CONTROL_BASE_SIZE
                || control.len() > TAPROOT_CONTROL_MAX_SIZE
                || (control.len() - TAPROOT_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE != 0
            {
                return Err(ScriptError::TaprootWrongControlSize);
            }
            let leaf_hash = tapleaf_hash(control[0] & TAPROOT_LEAF_MASK, script);
            if !verify_taproot_commitment(control, program, &leaf_hash) {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            execdata.tapleaf_hash = Some(leaf_hash);
            if control[0] & TAPROOT_LEAF_MASK == TAPROOT_LEAF_TAPSCRIPT {
                execdata.validation_weight_left =
                    Some(witness_stack_serialized_size(witness) as i64 + VALIDATION_WEIGHT_OFFSET);
                return execute_witness_script(
                    stack,
                    script,
                    flags,
                    SigVersion::Tapscript,
                    checker,
                    &mut execdata,
                );
            }
            if flags & flags::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION != 0 {
                return Err(ScriptError::DiscourageUpgradableTaprootVersion);
            }
            Ok(())
        }
    } else if witversion == 2 && program.len() == 32 && !is_p2sh && flags & flags::P2MR != 0 {
        verify_p2mr(witness, program, flags, checker, &mut execdata)
    } else if !is_p2sh && is_pay_to_anchor(witversion, program) {
        Ok(())
    } else {
        if flags & flags::DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM != 0 {
            return Err(ScriptError::DiscourageUpgradableWitnessProgram);
        }
        Ok(())
    }
}

/// Core's `VerifyScript`: validate one input.
pub fn verify_script(
    script_sig: &[u8],
    script_pubkey: &[u8],
    witness: &[Valtype],
    flags: Flags,
    checker: &Checker,
) -> Res {
    if flags & flags::SIGPUSHONLY != 0 && !is_push_only(script_sig) {
        return Err(ScriptError::SigPushOnly);
    }
    let mut had_witness = false;

    let mut stack: Stack = Vec::new();
    let mut execdata = ExecData::default();
    eval_script(
        &mut stack,
        script_sig,
        flags,
        checker,
        SigVersion::Base,
        &mut execdata,
    )?;
    let stack_copy = if flags & flags::P2SH != 0 {
        stack.clone()
    } else {
        Vec::new()
    };
    let mut execdata = ExecData::default();
    eval_script(
        &mut stack,
        script_pubkey,
        flags,
        checker,
        SigVersion::Base,
        &mut execdata,
    )?;
    if stack.is_empty() || !cast_to_bool(stack.last().unwrap()) {
        return Err(ScriptError::EvalFalse);
    }

    // Bare witness programs.
    if flags & flags::WITNESS != 0 {
        if let Some((version, program)) = witness_program(script_pubkey) {
            had_witness = true;
            if !script_sig.is_empty() {
                return Err(ScriptError::WitnessMalleated);
            }
            verify_witness_program(witness, version, program, flags, checker, false)?;
            stack.truncate(1);
        }
    }

    // P2SH.
    if flags & flags::P2SH != 0 && is_p2sh(script_pubkey) {
        if !is_push_only(script_sig) {
            return Err(ScriptError::SigPushOnly);
        }
        stack = stack_copy;
        let redeem_script = stack.pop().expect("P2SH stack cannot be empty here");
        let mut execdata = ExecData::default();
        eval_script(
            &mut stack,
            &redeem_script,
            flags,
            checker,
            SigVersion::Base,
            &mut execdata,
        )?;
        if stack.is_empty() || !cast_to_bool(stack.last().unwrap()) {
            return Err(ScriptError::EvalFalse);
        }
        if flags & flags::WITNESS != 0 {
            if let Some((version, program)) = witness_program(&redeem_script) {
                had_witness = true;
                let mut expected = Vec::new();
                push_data(&mut expected, &redeem_script);
                if script_sig != expected.as_slice() {
                    return Err(ScriptError::WitnessMalleatedP2sh);
                }
                verify_witness_program(witness, version, program, flags, checker, true)?;
                stack.truncate(1);
            }
        }
    }

    if flags & flags::CLEANSTACK != 0 {
        assert!(
            flags & flags::P2SH != 0 && flags & flags::WITNESS != 0,
            "CLEANSTACK requires P2SH and WITNESS"
        );
        if stack.len() != 1 {
            return Err(ScriptError::CleanStack);
        }
    }

    if flags & flags::WITNESS != 0 {
        assert!(flags & flags::P2SH != 0, "WITNESS requires P2SH");
        if !had_witness && !witness.is_empty() {
            return Err(ScriptError::WitnessUnexpected);
        }
    }
    Ok(())
}
