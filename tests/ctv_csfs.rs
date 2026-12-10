//! Tests written for this crate, on top of Core's vectors.
//!
//! Core's unit vectors barely touch CSFS signature validity (the reference PR
//! tests that in Python functional tests), so a CSFS that accepted *any*
//! signature would still pass them. These tests close that gap and exercise
//! CTV + CSFS together.

#![allow(clippy::cloned_ref_to_slice_refs)]

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use secp256k1::Keypair;

use shorproof::error::ScriptError;
use shorproof::flags::{self, Flags};
use shorproof::forks::Config;
use shorproof::interpreter::single_leaf_taproot;
use shorproof::opcodes::*;
use shorproof::script::{push_data, push_int};
use shorproof::{VerifyError, ctv, verify_transaction};

const ALL_ON: Flags = flags::MANDATORY | flags::CHECKTEMPLATEVERIFY | flags::CHECKSIGFROMSTACK;

fn keypair(n: u8) -> Keypair {
    let mut sk = [0u8; 32];
    sk[31] = n;
    Keypair::from_secret_bytes(sk).unwrap()
}

fn xonly(kp: &Keypair) -> [u8; 32] {
    kp.x_only_public_key().0.to_byte_array()
}

/// A taproot output with one tapscript leaf, and an unsigned spend of it.
struct Leaf {
    script: Vec<u8>,
    spent: TxOut,
    control: Vec<u8>,
    tx: Transaction,
}

fn leaf(script: Vec<u8>) -> Leaf {
    let internal = keypair(7).x_only_public_key().0;
    let (output_key, control) = single_leaf_taproot(&internal, &script);
    let mut spk = vec![OP_1, 0x20];
    spk.extend_from_slice(&output_key);
    let spent = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x11; 32]),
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
    };
    Leaf {
        script,
        spent,
        control,
        tx,
    }
}

impl Leaf {
    fn verify(&self, items: &[Vec<u8>], fl: Flags) -> Result<(), ScriptError> {
        let mut tx = self.tx.clone();
        let mut w: Vec<Vec<u8>> = items.to_owned();
        w.push(self.script.clone());
        w.push(self.control.clone());
        tx.input[0].witness = Witness::from_slice(&w);
        verify_transaction(&tx, &[self.spent.clone()], fl).map_err(|e| match e {
            VerifyError::Script { error, .. } => error,
            other => panic!("{other}"),
        })
    }
}

fn csfs_script(pubkey: &[u8]) -> Vec<u8> {
    // <sig> <msg> | <pubkey> CHECKSIGFROMSTACK
    let mut s = Vec::new();
    push_data(&mut s, pubkey);
    s.push(OP_CHECKSIGFROMSTACK);
    s
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

// ---------------------------------------------------------------------------
// BIP-348
// ---------------------------------------------------------------------------

/// Every BIP-340 vector, run through OP_CHECKSIGFROMSTACK (including the
/// variable-length messages of vectors 15–18, which CSFS must not hash).
#[test]
fn csfs_bip340_vectors() {
    let csv = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/bip340/test-vectors.csv"
    ))
    .unwrap();
    let mut n = 0;
    for line in csv.lines().skip(1) {
        let c: Vec<&str> = line.split(',').collect();
        let (pk, msg, sig, ok) = (unhex(c[2]), unhex(c[4]), unhex(c[5]), c[6] == "TRUE");
        let l = leaf(csfs_script(&pk));
        let res = l.verify(&[sig, msg], ALL_ON);
        if ok {
            assert_eq!(res, Ok(()), "vector {}", c[0]);
        } else {
            assert_eq!(res, Err(ScriptError::SchnorrSig), "vector {}", c[0]);
        }
        n += 1;
    }
    assert_eq!(n, 19);
}

#[test]
fn csfs_rules() {
    let kp = keypair(3);
    let pk = xonly(&kp);
    let msg = b"opcodes in the bag".to_vec();
    let sig = kp.sign_schnorr_no_aux_rand(&msg).to_byte_array().to_vec();

    // Valid signature over an arbitrary (non-32-byte) message.
    assert_eq!(
        leaf(csfs_script(&pk)).verify(&[sig.clone(), msg.clone()], ALL_ON),
        Ok(())
    );

    // Same message, other key: hard failure, not a soft "false".
    let other = xonly(&keypair(4));
    assert_eq!(
        leaf(csfs_script(&other)).verify(&[sig.clone(), msg.clone()], ALL_ON),
        Err(ScriptError::SchnorrSig)
    );

    // Empty signature: pushes false (script ends false).
    assert_eq!(
        leaf(csfs_script(&pk)).verify(&[vec![], msg.clone()], ALL_ON),
        Err(ScriptError::EvalFalse)
    );
    let mut not = csfs_script(&pk);
    not.push(OP_NOT);
    assert_eq!(leaf(not).verify(&[vec![], msg.clone()], ALL_ON), Ok(()));

    // 65-byte signature (sighash byte) is not allowed: no sighash in CSFS.
    let mut sig65 = sig.clone();
    sig65.push(0x01);
    assert_eq!(
        leaf(csfs_script(&pk)).verify(&[sig65, msg.clone()], ALL_ON),
        Err(ScriptError::SchnorrSigSize)
    );

    // Empty pubkey fails, even with an empty signature.
    assert_eq!(
        leaf(csfs_script(&[])).verify(&[vec![], msg.clone()], ALL_ON),
        Err(ScriptError::PubkeyType)
    );

    // Unknown pubkey type (33 bytes): succeeds, unless policy discourages it.
    let unknown = [0x02u8; 33];
    assert_eq!(
        leaf(csfs_script(&unknown)).verify(&[vec![1], msg.clone()], ALL_ON),
        Ok(())
    );
    assert_eq!(
        leaf(csfs_script(&unknown)).verify(
            &[vec![1], msg.clone()],
            ALL_ON | flags::DISCOURAGE_UPGRADABLE_PUBKEYTYPE
        ),
        Err(ScriptError::DiscourageUpgradablePubkeyType)
    );

    // Fewer than three stack items.
    assert_eq!(
        leaf(csfs_script(&pk)).verify(&[msg.clone()], ALL_ON),
        Err(ScriptError::InvalidStackOperation)
    );
}

#[test]
fn csfs_activation_and_policy() {
    let pk = xonly(&keypair(3));
    let garbage = vec![vec![0xab; 64], b"x".to_vec()];

    // Not active: 0xcc is still OP_SUCCESS204 — anything goes...
    let l = leaf(csfs_script(&pk));
    assert_eq!(l.verify(&garbage, flags::MANDATORY), Ok(()));
    // ...which is exactly why today's policy refuses to relay it.
    assert_eq!(
        l.verify(&garbage, flags::STANDARD),
        Err(ScriptError::DiscourageOpSuccess)
    );
    // Active: the signature is really checked.
    assert_eq!(l.verify(&garbage, ALL_ON), Err(ScriptError::SchnorrSig));
    // Once active, DISCOURAGE_OP_SUCCESS no longer applies to 0xcc.
    let kp = keypair(3);
    let sig = kp.sign_schnorr_no_aux_rand(b"x").to_byte_array().to_vec();
    assert_eq!(
        l.verify(&[sig, b"x".to_vec()], ALL_ON | flags::DISCOURAGE_OP_SUCCESS),
        Ok(())
    );
}

#[test]
fn csfs_is_tapscript_only() {
    // P2WSH with 0xcc executed: BAD_OPCODE whether or not CSFS is active.
    let mut ws = Vec::new();
    push_int(&mut ws, 1);
    ws.push(OP_CHECKSIGFROMSTACK);
    let program = bitcoin::hashes::sha256::Hash::hash(&ws).to_byte_array();
    let mut spk = vec![OP_0, 0x20];
    spk.extend_from_slice(&program);
    let spent = TxOut {
        value: Amount::from_sat(1000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    let mut tx = leaf(vec![]).tx;
    tx.input[0].witness = Witness::from_slice(&[ws]);
    for fl in [flags::MANDATORY, ALL_ON] {
        assert_eq!(
            verify_transaction(&tx, &[spent.clone()], fl),
            Err(VerifyError::Script {
                input: 0,
                error: ScriptError::BadOpcode
            })
        );
    }
}

/// CSFS spends the BIP-342 sigops budget like CHECKSIG. Without that, a
/// script could force unbounded signature checks per witness byte.
#[test]
fn csfs_counts_against_validation_budget() {
    let unknown = [0x02u8; 33]; // no crypto: isolates the budget accounting
    let build = |reps: usize| {
        let mut s = Vec::new();
        for _ in 0..reps {
            push_data(&mut s, &[1]); // non-empty sig
            push_data(&mut s, &[7]); // msg
            push_data(&mut s, &unknown);
            s.push(OP_CHECKSIGFROMSTACK);
            s.push(OP_DROP);
        }
        s.push(OP_1);
        s
    };
    assert_eq!(leaf(build(5)).verify(&[], ALL_ON), Ok(()));
    assert_eq!(
        leaf(build(20)).verify(&[], ALL_ON),
        Err(ScriptError::TapscriptValidationWeight)
    );
}

// ---------------------------------------------------------------------------
// BIP-119
// ---------------------------------------------------------------------------

fn ctv_leaf_script(hash: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::new();
    push_data(&mut s, hash);
    s.push(OP_CHECKTEMPLATEVERIFY);
    s
}

#[test]
fn ctv_in_tapscript() {
    let base = leaf(vec![]);
    let hash = ctv::template_hash(&base.tx, 0);
    let l = Leaf {
        script: ctv_leaf_script(&hash),
        ..leaf(ctv_leaf_script(&hash))
    };
    // Template matches.
    assert_eq!(l.verify(&[], ALL_ON), Ok(()));
    // Any change to outputs, sequence, version or locktime breaks it.
    let mut bad = leaf(ctv_leaf_script(&hash));
    bad.tx.output[0].value = Amount::from_sat(89_999);
    assert_eq!(bad.verify(&[], ALL_ON), Err(ScriptError::TemplateMismatch));
    let mut bad = leaf(ctv_leaf_script(&hash));
    bad.tx.input[0].sequence = Sequence(0);
    assert_eq!(bad.verify(&[], ALL_ON), Err(ScriptError::TemplateMismatch));
    let mut bad = leaf(ctv_leaf_script(&hash));
    bad.tx.lock_time = LockTime::from_consensus(1);
    assert_eq!(bad.verify(&[], ALL_ON), Err(ScriptError::TemplateMismatch));
    // But the spent prevout is NOT committed (that is what makes CTV chains possible).
    let mut ok = leaf(ctv_leaf_script(&hash));
    ok.tx.input[0].previous_output.txid = Txid::from_byte_array([0x22; 32]);
    assert_eq!(ok.verify(&[], ALL_ON), Ok(()));
}

#[test]
fn ctv_activation_and_policy() {
    let base = leaf(vec![]);
    let wrong = [0x42u8; 32];
    let l = leaf(ctv_leaf_script(&wrong));
    // Not active: OP_NOP4, the hash is ignored, the 32-byte push stays on the stack (true).
    assert_eq!(l.verify(&[], flags::MANDATORY), Ok(()));
    assert_eq!(
        l.verify(&[], flags::STANDARD),
        Err(ScriptError::DiscourageUpgradableNops)
    );
    // Active.
    assert_eq!(l.verify(&[], ALL_ON), Err(ScriptError::TemplateMismatch));
    let good = leaf(ctv_leaf_script(&ctv::template_hash(&base.tx, 0)));
    assert_eq!(good.verify(&[], ALL_ON), Ok(()));
    // Other argument sizes are reserved for future template types: NOP-like, but non-standard.
    let mut s20 = Vec::new();
    push_data(&mut s20, &[0x01u8; 20]); // non-zero so the leftover push is "true"
    s20.push(OP_CHECKTEMPLATEVERIFY);
    let l20 = leaf(s20);
    assert_eq!(l20.verify(&[], ALL_ON), Ok(()));
    let policy = Config::from_toml("[forks]\nbip119 = true\nbip348 = true\n")
        .unwrap()
        .policy_flags(0);
    assert_eq!(
        l20.verify(&[], policy),
        Err(ScriptError::DiscourageUpgradableNops)
    );
    assert_eq!(good.verify(&[], policy), Ok(()));
}

#[test]
fn bare_ctv_output() {
    let mut tx = leaf(vec![]).tx;
    let hash = ctv::template_hash(&tx, 0);
    let spk = ctv::bare_ctv_script(&hash);
    assert!(ctv::is_bare_ctv(&spk));
    let spent = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: ScriptBuf::from_bytes(spk),
    };
    assert_eq!(verify_transaction(&tx, &[spent.clone()], ALL_ON), Ok(()));
    tx.output.push(TxOut {
        value: Amount::from_sat(1),
        script_pubkey: ScriptBuf::new(),
    });
    assert_eq!(
        verify_transaction(&tx, &[spent], ALL_ON),
        Err(VerifyError::Script {
            input: 0,
            error: ScriptError::TemplateMismatch
        })
    );
}

// ---------------------------------------------------------------------------
// CTV + CSFS together
// ---------------------------------------------------------------------------

/// BIP-348's LN-Symmetry building block: `CTV <pk> CSFS` with a witness of
/// `<sig> <ctv-hash>` behaves like an ANYPREVOUT signature: the key holder
/// signs a *template*, and the signature can be attached to any input that
/// spends this script.
#[test]
fn ctv_plus_csfs_rebindable_signature() {
    let kp = keypair(9);
    let mut script = vec![OP_CHECKTEMPLATEVERIFY];
    push_data(&mut script, &xonly(&kp));
    script.push(OP_CHECKSIGFROMSTACK);

    let l = leaf(script.clone());
    let hash = ctv::template_hash(&l.tx, 0);
    let sig = kp.sign_schnorr_no_aux_rand(&hash).to_byte_array().to_vec();

    assert_eq!(l.verify(&[sig.clone(), hash.to_vec()], ALL_ON), Ok(()));

    // Rebinding: same signature, different prevout (e.g. a later channel state).
    let mut moved = leaf(script.clone());
    moved.tx.input[0].previous_output = OutPoint {
        txid: Txid::from_byte_array([0x33; 32]),
        vout: 5,
    };
    assert_eq!(moved.verify(&[sig.clone(), hash.to_vec()], ALL_ON), Ok(()));

    // Changing what the signature committed to fails CTV.
    let mut stolen = leaf(script.clone());
    stolen.tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![OP_1 + 1]);
    assert_eq!(
        stolen.verify(&[sig.clone(), hash.to_vec()], ALL_ON),
        Err(ScriptError::TemplateMismatch)
    );

    // Signature from someone else fails CSFS.
    let mallory = keypair(10)
        .sign_schnorr_no_aux_rand(&hash)
        .to_byte_array()
        .to_vec();
    assert_eq!(
        l.verify(&[mallory, hash.to_vec()], ALL_ON),
        Err(ScriptError::SchnorrSig)
    );

    // Only CSFS active: CTV is a NOP, so the template is NOT enforced. Both
    // opcodes are needed for the construction to be safe.
    assert_eq!(
        stolen.verify(
            &[sig, hash.to_vec()],
            flags::MANDATORY | flags::CHECKSIGFROMSTACK
        ),
        Ok(())
    );
}

#[test]
fn forks_config_switches_rules() {
    let wrong = [0x42u8; 32];
    let l = leaf(ctv_leaf_script(&wrong));
    let off = Config::default();
    let on = Config::from_toml("[forks]\nbip119 = true\n[activation]\nbip119 = 1000\n").unwrap();
    assert_eq!(l.verify(&[], off.consensus_flags(5000)), Ok(()));
    assert_eq!(l.verify(&[], on.consensus_flags(999)), Ok(()));
    assert_eq!(
        l.verify(&[], on.consensus_flags(1000)),
        Err(ScriptError::TemplateMismatch)
    );
}
