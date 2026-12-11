//! Quantum protection end to end: P2MR outputs whose leaves use CHECKSIGMUX
//! (leaf version 0xc2) with SHRINCS post-quantum keys, alone, as a hybrid
//! with secp256k1 Schnorr, as a 1-of-2 fallback, and under a CTV covenant.
//!
//! The leaf-version and scheme rules follow the pqc-workgroup drafts
//! ("CHECKSIG Multiplexer", "Multi-Scheme Flag 0x02") @ 81bcdb2. The SHRINCS
//! flag byte (0x01, not yet in a BIP) and its sigops cost are this crate's **experimental**
//! choices: no BIP assigns them yet.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use secp256k1::Keypair;

use shorproof::error::ScriptError;
use shorproof::flags::{self, Flags};
use shorproof::forks::Config;
use shorproof::interpreter::{
    MUX_FLAG_SCHNORR, MUX_FLAG_SHRINCS, TAPROOT_LEAF_CHECKSIGMUX, TAPROOT_LEAF_TAPSCRIPT,
    shrincs_sigops_cost, tapleaf_hash,
};
use shorproof::opcodes::*;
use shorproof::p2mr::{self, Tree};
use shorproof::script::push_data;
use shorproof::sighash::{TaprootSpend, taproot_sighash_with_key_version};
use shorproof::{TxData, VerifyError, ctv, shrincs, verify_transaction};

const ALL: u8 = 0x01;
const NONE: u8 = 0x02;
const SINGLE_ACP: u8 = 0x83;

fn consensus() -> Flags {
    config().consensus_flags(0)
}

fn policy() -> Flags {
    config().policy_flags(0)
}

fn config() -> Config {
    Config::from_toml("[forks]\nbip119 = true\nbip360 = true\nchecksigmux = true\nshrincs = true\n")
        .unwrap()
}

fn err(e: ScriptError) -> Result<(), VerifyError> {
    Err(VerifyError::Script { input: 0, error: e })
}

fn mux_key(flag: u8, data: &[u8]) -> Vec<u8> {
    let mut k = vec![flag];
    k.extend_from_slice(data);
    k
}

fn script(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    push_data(&mut v, data);
    v
}

fn unsigned_spend() -> Transaction {
    Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x51; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0xffff_fffd),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: ScriptBuf::from_bytes(vec![OP_1]),
        }],
    }
}

struct Wallet {
    schnorr: Keypair,
    pq_sk: [u8; shrincs::SECKEY_SIZE],
    pq_pk: [u8; shrincs::PUBKEY_SIZE],
}

fn wallet() -> Wallet {
    let mut sk = [0u8; 32];
    sk[31] = 77;
    // Unbalanced FXMSS of depth 8: 9 cheap stateful signatures, then stateless.
    let (pq_sk, pq_pk) =
        shrincs::keygen(&[0x5a; 48], [shrincs::FXMSS_SHAPE_UNBALANCED, 8]).unwrap();
    Wallet {
        schnorr: Keypair::from_secret_bytes(sk).unwrap(),
        pq_sk,
        pq_pk,
    }
}

impl Wallet {
    fn schnorr_key(&self) -> Vec<u8> {
        mux_key(
            MUX_FLAG_SCHNORR,
            &self.schnorr.x_only_public_key().0.to_byte_array(),
        )
    }
    fn pq_key(&self) -> Vec<u8> {
        mux_key(MUX_FLAG_SHRINCS, &self.pq_pk)
    }
}

/// One P2MR output holding several leaves; spends a single input.
struct Output {
    leaves: Vec<(u8, Vec<u8>)>,
    cbs: Vec<Vec<u8>>,
    spent: Vec<TxOut>,
}

impl Output {
    fn new(leaves: Vec<(u8, Vec<u8>)>) -> Self {
        let tree = Tree::balanced(
            leaves
                .iter()
                .map(|(v, s)| Tree::leaf_with_version(*v, s.clone()))
                .collect(),
        )
        .unwrap();
        assert_eq!(
            tree.leaves()
                .iter()
                .map(|(v, s)| (*v, s.to_vec()))
                .collect::<Vec<_>>(),
            leaves
        );
        let spent = vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes(p2mr::script_pubkey(&tree.hash())),
        }];
        Output {
            cbs: tree.control_blocks().unwrap(),
            leaves,
            spent,
        }
    }

    fn sighash(
        &self,
        tx: &Transaction,
        leaf: usize,
        key_version: u8,
        hash_type: u8,
    ) -> Option<[u8; 32]> {
        let (v, s) = &self.leaves[leaf];
        let spend = TaprootSpend {
            annex_hash: None,
            script_path: Some((tapleaf_hash(*v, s), 0xffff_ffff)),
        };
        taproot_sighash_with_key_version(
            tx,
            0,
            hash_type,
            &spend,
            key_version,
            &TxData::new(tx, self.spent.clone()),
        )
    }

    fn witness(&self, leaf: usize, items: Vec<Vec<u8>>) -> Witness {
        let mut w = items;
        w.push(self.leaves[leaf].1.clone());
        w.push(self.cbs[leaf].clone());
        Witness::from_slice(&w)
    }

    fn spend(
        &self,
        tx: &Transaction,
        leaf: usize,
        items: Vec<Vec<u8>>,
        flags: Flags,
    ) -> Result<(), VerifyError> {
        let mut tx = tx.clone();
        tx.input[0].witness = self.witness(leaf, items);
        verify_transaction(&tx, &self.spent, flags)
    }
}

fn pq_sign(w: &Wallet, msg: &[u8; 32], state: Option<u64>, hash_type: u8) -> Vec<u8> {
    let mut sig = shrincs::sign(msg, b"", &w.pq_sk, state, None).unwrap();
    sig.push(hash_type);
    sig
}

fn schnorr_sign(w: &Wallet, msg: &[u8; 32], hash_type: u8) -> Vec<u8> {
    let mut sig = w
        .schnorr
        .sign_schnorr_no_aux_rand(msg)
        .to_byte_array()
        .to_vec();
    sig.push(hash_type);
    sig
}

#[test]
fn shrincs_leaf_stateful_and_stateless() {
    let w = wallet();
    let out = Output::new(vec![(
        TAPROOT_LEAF_CHECKSIGMUX,
        script(&[&push(&w.pq_key()), &[OP_CHECKSIG]]),
    )]);
    let tx = unsigned_spend();

    for (state, ht, len) in [
        (Some(0), ALL, 549), // first leaf of the stateful tree: smallest signature
        (Some(5), SINGLE_ACP, 549 + 5 * 16),
        (None, NONE, 5778), // stateless fallback: larger than 520 bytes
    ] {
        let msg = out.sighash(&tx, 0, MUX_FLAG_SHRINCS, ht).unwrap();
        let sig = pq_sign(&w, &msg, state, ht);
        assert_eq!(sig.len(), len);
        assert_eq!(
            out.spend(&tx, 0, vec![sig.clone()], consensus()),
            Ok(()),
            "{state:?}"
        );
        assert_eq!(
            out.spend(&tx, 0, vec![sig], policy()),
            Ok(()),
            "{state:?} policy"
        );
    }
}

#[test]
fn shrincs_leaf_rejections() {
    let w = wallet();
    let out = Output::new(vec![(
        TAPROOT_LEAF_CHECKSIGMUX,
        script(&[&push(&w.pq_key()), &[OP_CHECKSIG]]),
    )]);
    let tx = unsigned_spend();
    let msg = out.sighash(&tx, 0, MUX_FLAG_SHRINCS, ALL).unwrap();
    let good = pq_sign(&w, &msg, Some(1), ALL);
    assert_eq!(out.spend(&tx, 0, vec![good.clone()], consensus()), Ok(()));

    // hash_type is mandatory and SIGHASH_DEFAULT does not exist in leaf 0xc2.
    let mut zero = good.clone();
    *zero.last_mut().unwrap() = 0x00;
    assert_eq!(
        out.spend(&tx, 0, vec![zero], consensus()),
        err(ScriptError::MuxSigHashtype)
    );
    let mut undefined = good.clone();
    *undefined.last_mut().unwrap() = 0x04;
    assert_eq!(
        out.spend(&tx, 0, vec![undefined], consensus()),
        err(ScriptError::MuxSigHashtype)
    );
    // A raw SHRINCS signature (no hash_type byte) does not pass either.
    assert!(
        out.spend(&tx, 0, vec![good[..good.len() - 1].to_vec()], consensus())
            .is_err()
    );

    // The signature commits to its hash_type…
    let mut other_type = good.clone();
    *other_type.last_mut().unwrap() = NONE;
    assert_eq!(
        out.spend(&tx, 0, vec![other_type], consensus()),
        err(ScriptError::MuxSig)
    );
    // …to key_version = scheme flag (a 0xc0-style message with key_version 0 is refused)…
    let v0 = out.sighash(&tx, 0, 0x00, ALL).unwrap();
    assert_eq!(
        out.spend(&tx, 0, vec![pq_sign(&w, &v0, Some(1), ALL)], consensus()),
        err(ScriptError::MuxSig)
    );
    // …and to the transaction.
    let mut changed = tx.clone();
    changed.output[0].value = Amount::from_sat(89_999);
    assert_eq!(
        out.spend(&changed, 0, vec![good.clone()], consensus()),
        err(ScriptError::MuxSig)
    );
    // Any flipped byte breaks it.
    for pos in [1, 100, 300, good.len() - 2] {
        let mut bad = good.clone();
        bad[pos] ^= 1;
        assert_eq!(
            out.spend(&tx, 0, vec![bad], consensus()),
            err(ScriptError::MuxSig),
            "pos {pos}"
        );
    }
    // Empty signature: CHECKSIG pushes false.
    assert_eq!(
        out.spend(&tx, 0, vec![vec![]], consensus()),
        err(ScriptError::EvalFalse)
    );
}

#[test]
fn hybrid_schnorr_and_shrincs_both_required() {
    let w = wallet();
    let leaf = script(&[
        &push(&w.schnorr_key()),
        &[OP_CHECKSIGVERIFY],
        &push(&w.pq_key()),
        &[OP_CHECKSIG],
    ]);
    let out = Output::new(vec![(TAPROOT_LEAF_CHECKSIGMUX, leaf)]);
    let tx = unsigned_spend();
    let m_s = out.sighash(&tx, 0, MUX_FLAG_SCHNORR, ALL).unwrap();
    let m_q = out.sighash(&tx, 0, MUX_FLAG_SHRINCS, ALL).unwrap();
    // Distinct key_version ⇒ distinct messages for the two schemes.
    assert_ne!(m_s, m_q);
    let s = schnorr_sign(&w, &m_s, ALL);
    let q = pq_sign(&w, &m_q, Some(2), ALL);

    assert_eq!(
        out.spend(&tx, 0, vec![q.clone(), s.clone()], consensus()),
        Ok(())
    );
    assert_eq!(
        out.spend(&tx, 0, vec![q.clone(), s.clone()], policy()),
        Ok(())
    );
    // Breaking either half (e.g. secp256k1 falls to a quantum computer and
    // the attacker forges only the Schnorr part) is not enough.
    assert_eq!(
        out.spend(&tx, 0, vec![q.clone(), vec![]], consensus()),
        err(ScriptError::CheckSigVerify)
    );
    assert_eq!(
        out.spend(&tx, 0, vec![vec![], s.clone()], consensus()),
        err(ScriptError::EvalFalse)
    );
    // Signatures are not interchangeable across schemes.
    let s_with_q_msg = schnorr_sign(&w, &m_q, ALL);
    assert_eq!(
        out.spend(&tx, 0, vec![q, s_with_q_msg], consensus()),
        err(ScriptError::MuxSig)
    );
    // Flag 0x02: the parent draft's `signature_data || hash_type` framing
    // makes a bare 64-byte BIP-340 signature 63 bytes of data, which fails.
    assert!(
        out.spend(&tx, 0, vec![vec![], s[..64].to_vec()], consensus())
            .is_err()
    );
}

#[test]
fn either_classical_or_post_quantum_with_checksigadd() {
    let w = wallet();
    // 1-of-2: spend with Schnorr today, with SHRINCS once secp256k1 is in danger.
    let leaf = script(&[
        &push(&w.schnorr_key()),
        &[OP_CHECKSIG],
        &push(&w.pq_key()),
        &[OP_CHECKSIGADD, OP_1, OP_NUMEQUAL],
    ]);
    let out = Output::new(vec![(TAPROOT_LEAF_CHECKSIGMUX, leaf)]);
    let tx = unsigned_spend();
    let s = schnorr_sign(
        &w,
        &out.sighash(&tx, 0, MUX_FLAG_SCHNORR, ALL).unwrap(),
        ALL,
    );
    let q = pq_sign(
        &w,
        &out.sighash(&tx, 0, MUX_FLAG_SHRINCS, ALL).unwrap(),
        Some(3),
        ALL,
    );

    assert_eq!(
        out.spend(&tx, 0, vec![vec![], s.clone()], consensus()),
        Ok(())
    );
    assert_eq!(
        out.spend(&tx, 0, vec![q.clone(), vec![]], consensus()),
        Ok(())
    );
    assert_eq!(
        out.spend(&tx, 0, vec![vec![], vec![]], consensus()),
        err(ScriptError::EvalFalse)
    );
    assert_eq!(
        out.spend(&tx, 0, vec![q, s], consensus()),
        err(ScriptError::EvalFalse)
    ); // 2 ≠ 1
}

#[test]
fn ctv_covenant_with_post_quantum_key() {
    let w = wallet();
    let tx = unsigned_spend();
    let template = ctv::template_hash(&tx, 0);
    let leaf = script(&[
        &push(&template),
        &[OP_CHECKTEMPLATEVERIFY, OP_DROP],
        &push(&w.pq_key()),
        &[OP_CHECKSIG],
    ]);
    let out = Output::new(vec![(TAPROOT_LEAF_CHECKSIGMUX, leaf)]);
    let q = pq_sign(
        &w,
        &out.sighash(&tx, 0, MUX_FLAG_SHRINCS, ALL).unwrap(),
        Some(4),
        ALL,
    );
    assert_eq!(out.spend(&tx, 0, vec![q.clone()], consensus()), Ok(()));
    let mut changed = tx.clone();
    changed.output[0].value = Amount::from_sat(1_000);
    assert_eq!(
        out.spend(&changed, 0, vec![q], consensus()),
        err(ScriptError::TemplateMismatch)
    );
}

#[test]
fn leaf_versions_coexist_and_element_size_limits() {
    let w = wallet();
    let xonly = w.schnorr.x_only_public_key().0.to_byte_array();
    let classic = script(&[&push(&xonly), &[OP_CHECKSIG]]);
    // A flagged SHRINCS key in a 0xc0 leaf is just an unknown key type there.
    let pq_in_c0 = script(&[&push(&w.pq_key()), &[OP_CHECKSIG]]);
    let drop_one = vec![OP_DROP, OP_1];
    let out = Output::new(vec![
        (TAPROOT_LEAF_TAPSCRIPT, classic),
        (TAPROOT_LEAF_TAPSCRIPT, pq_in_c0),
        (TAPROOT_LEAF_CHECKSIGMUX, drop_one.clone()),
        (TAPROOT_LEAF_TAPSCRIPT, drop_one),
    ]);
    let tx = unsigned_spend();

    // 0xc0 leaf: today's BIP-342 Schnorr, key_version 0, 64-byte SIGHASH_DEFAULT allowed.
    let m = out.sighash(&tx, 0, 0x00, 0x00).unwrap();
    let sig = w
        .schnorr
        .sign_schnorr_no_aux_rand(&m)
        .to_byte_array()
        .to_vec();
    assert_eq!(out.spend(&tx, 0, vec![sig], consensus()), Ok(()));

    // 6000-byte elements in 0xc2, 520 in 0xc0.
    assert_eq!(out.spend(&tx, 2, vec![vec![7; 6000]], consensus()), Ok(()));
    assert_eq!(
        out.spend(&tx, 2, vec![vec![7; 6001]], consensus()),
        err(ScriptError::PushSize)
    );
    assert_eq!(out.spend(&tx, 3, vec![vec![7; 520]], consensus()), Ok(()));
    assert_eq!(
        out.spend(&tx, 3, vec![vec![7; 521]], consensus()),
        err(ScriptError::PushSize)
    );
    // So SHRINCS signatures, even the smallest (549 bytes), only fit in a 0xc2 leaf.
    assert_eq!(
        out.spend(&tx, 1, vec![vec![7; 549]], consensus()),
        err(ScriptError::PushSize)
    );
    assert_eq!(
        out.spend(&tx, 1, vec![vec![7; 5778]], consensus()),
        err(ScriptError::PushSize)
    );
}

#[test]
fn activation_and_policy() {
    let w = wallet();
    let out = Output::new(vec![(
        TAPROOT_LEAF_CHECKSIGMUX,
        script(&[&push(&w.pq_key()), &[OP_CHECKSIG]]),
    )]);
    let tx = unsigned_spend();
    let junk = vec![vec![0xaa; 100]];

    // Before CHECKSIGMUX activates, 0xc2 is an unknown leaf version: consensus
    // accepts anything, policy refuses it (BIP-341 upgrade path).
    let p2mr_only = flags::MANDATORY | flags::P2MR;
    assert_eq!(out.spend(&tx, 0, junk.clone(), p2mr_only), Ok(()));
    assert_eq!(
        out.spend(&tx, 0, junk.clone(), p2mr_only | flags::STANDARD),
        err(ScriptError::DiscourageUpgradableTaprootVersion)
    );

    // CHECKSIGMUX active but SHRINCS not yet: flag 0x01 is reserved, i.e.
    // succeeds unconditionally, and policy refuses it.
    let mux_no_pq = p2mr_only | flags::CHECKSIGMUX | flags::MUX_SCHNORR;
    assert_eq!(out.spend(&tx, 0, junk.clone(), mux_no_pq), Ok(()));
    assert_eq!(
        out.spend(&tx, 0, junk.clone(), mux_no_pq | flags::STANDARD),
        err(ScriptError::DiscourageUpgradablePubkeyType)
    );

    // Once SHRINCS is defined the same junk is a failed signature.
    assert_eq!(
        out.spend(&tx, 0, junk, consensus()),
        err(ScriptError::MuxSigHashtype)
    );
    // (400 bytes: enough witness budget for the 235 units its indicator claims.)
    let mut junk2 = vec![0xaa; 400];
    junk2.push(ALL);
    assert_eq!(
        out.spend(&tx, 0, vec![junk2], consensus()),
        err(ScriptError::MuxSig)
    );

    // The config refuses SHRINCS without its leaf version.
    assert!(Config::from_toml("[forks]\nbip360 = true\nshrincs = true\n").is_err());
}

#[test]
fn sigops_budget_is_charged_after_verification() {
    let w = wallet();
    let tx = unsigned_spend();
    let pq_key = push(&w.pq_key());

    // k stateless checks of the same signature (OP_DUP): 1500 units each,
    // against a budget of 50 + witness size.
    let mut seen = (false, false);
    for k in 1..=6usize {
        let mut leaf = Vec::new();
        for _ in 0..k - 1 {
            leaf.extend([&[OP_DUP][..], &pq_key, &[OP_CHECKSIGVERIFY]].concat());
        }
        leaf.extend([&pq_key[..], &[OP_CHECKSIG]].concat());
        let out = Output::new(vec![(TAPROOT_LEAF_CHECKSIGMUX, leaf)]);
        let sig = pq_sign(
            &w,
            &out.sighash(&tx, 0, MUX_FLAG_SHRINCS, ALL).unwrap(),
            None,
            ALL,
        );
        let budget = 50 + serialize(&out.witness(0, vec![sig.clone()])).len() as i64;
        let cost = shrincs_sigops_cost(&sig[..sig.len() - 1]);
        assert_eq!(cost, 1500);
        let got = out.spend(&tx, 0, vec![sig], consensus());
        if cost * k as i64 <= budget {
            assert_eq!(got, Ok(()), "k = {k}");
            seen.0 = true;
        } else {
            assert_eq!(got, err(ScriptError::TapscriptValidationWeight), "k = {k}");
            seen.1 = true;
        }
    }
    assert_eq!(seen, (true, true));

    // The cost is a pure function of the signature's indicator byte, and an
    // exhausted budget takes precedence over a bad signature.
    let out = Output::new(vec![(
        TAPROOT_LEAF_CHECKSIGMUX,
        script(&[&pq_key, &[OP_CHECKSIG]]),
    )]);
    let claims_stateless = vec![shrincs::FXMSS_HEIGHT, ALL];
    assert_eq!(
        out.spend(&tx, 0, vec![claims_stateless], consensus()),
        err(ScriptError::TapscriptValidationWeight)
    );
    // With enough budget (extra witness weight dropped by the script) the same
    // bytes are just a bad signature.
    let out = Output::new(vec![(
        TAPROOT_LEAF_CHECKSIGMUX,
        script(&[&[OP_DROP], &pq_key, &[OP_CHECKSIG]]),
    )]);
    assert_eq!(
        out.spend(
            &tx,
            0,
            vec![vec![shrincs::FXMSS_HEIGHT, ALL], vec![0; 1500]],
            consensus()
        ),
        err(ScriptError::MuxSig)
    );
}
