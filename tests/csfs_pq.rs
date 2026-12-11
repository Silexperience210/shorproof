//! Post-quantum `OP_CHECKSIGFROMSTACK` in SHRINCSnet leaves (flag CSFS_PQ).
//! **Experimental shorproof proposal: no draft specifies it.**
//!
//! Use case: a post-quantum oracle. The spend needs the owner's signature on
//! the transaction (OP_CHECKSIG) AND an oracle attestation of an arbitrary
//! message (OP_CHECKSIGFROMSTACK), both with SHRINCS-based keys.

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

use shorproof::error::ScriptError;
use shorproof::flags::{self, Flags};
use shorproof::forks::Config;
use shorproof::interpreter::tapleaf_hash;
use shorproof::opcodes::*;
use shorproof::p2mr::{self, Tree};
use shorproof::script::push_data;
use shorproof::sighash::{TaprootSpend, taproot_sighash_with_key_version};
use shorproof::{TxData, VerifyError, p521, shrincs, verify_transaction};

const BASE: Flags = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
const ON: Flags = BASE | flags::CSFS_PQ;

fn push(d: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    push_data(&mut v, d);
    v
}

fn err(e: ScriptError) -> Result<(), VerifyError> {
    Err(VerifyError::Script { input: 0, error: e })
}

struct Keys {
    owner_sk: [u8; shrincs::SECKEY_SIZE],
    owner_pk: [u8; shrincs::PUBKEY_SIZE],
    oracle_sk: [u8; shrincs::SECKEY_SIZE],
    oracle_pk: [u8; shrincs::PUBKEY_SIZE],
    p521_sk: [u8; 66],
    p521_pk: [u8; 66],
}

fn keys() -> Keys {
    let (owner_sk, owner_pk) =
        shrincs::keygen(&[1; 48], [shrincs::FXMSS_SHAPE_UNBALANCED, 4]).unwrap();
    let (oracle_sk, oracle_pk) =
        shrincs::keygen(&[2; 48], [shrincs::FXMSS_SHAPE_UNBALANCED, 4]).unwrap();
    let mut p = [0u8; 66];
    p[65] = 42;
    Keys {
        owner_sk,
        owner_pk,
        oracle_sk,
        oracle_pk,
        p521_sk: p,
        p521_pk: p521::pubkey(&p).unwrap(),
    }
}

fn tx() -> Transaction {
    Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([9; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: ScriptBuf::from_bytes(vec![OP_1]),
        }],
    }
}

/// Spends `leaf` (version `v`) of a two-leaf tree; `items(sighash_fn)` builds
/// the witness elements below the script.
fn spend(
    v: u8,
    leaf: &[u8],
    flags: Flags,
    items: impl Fn(&dyn Fn(u8, u8) -> [u8; 32]) -> Vec<Vec<u8>>,
) -> Result<(), VerifyError> {
    let tree = Tree::branch(
        Tree::leaf_with_version(v, leaf.to_vec()),
        Tree::leaf_with_version(0xc2, vec![OP_0]),
    );
    let spent = vec![TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::from_bytes(p2mr::script_pubkey(&tree.hash())),
    }];
    let mut t = tx();
    let txdata = TxData::new(&t, spent.clone());
    let lh = tapleaf_hash(v, leaf);
    let sighash = |kv: u8, ht: u8| {
        let s = TaprootSpend {
            annex_hash: None,
            script_path: Some((lh, 0xffff_ffff)),
        };
        taproot_sighash_with_key_version(&t, 0, ht, &s, kv, &txdata).unwrap()
    };
    let mut w = items(&sighash);
    w.push(leaf.to_vec());
    w.push(tree.control_blocks().unwrap().remove(0));
    t.input[0].witness = Witness::from_slice(&w);
    verify_transaction(&t, &spent, flags)
}

const MSG: &[u8] = b"oracle: BTC/EUR 2026-12-11 = 123456; outcome #7";

#[test]
fn pq_oracle_and_owner() {
    let k = keys();
    let owner = [&[0x01][..], &k.owner_pk].concat();
    let oracle = [&[0x01][..], &k.oracle_pk].concat();
    // <owner_sig> <oracle_sig> | <msg> <oracle> CSFS VERIFY <owner> CHECKSIG
    let leaf = [
        &push(MSG)[..],
        &push(&oracle),
        &[OP_CHECKSIGFROMSTACK, OP_VERIFY],
        &push(&owner),
        &[OP_CHECKSIG],
    ]
    .concat();
    let attestation = shrincs::sign(MSG, b"", &k.oracle_sk, Some(0), None).unwrap();
    let owner_sig = |s: &dyn Fn(u8, u8) -> [u8; 32]| {
        [
            shrincs::sign(&s(0x01, 0x01), b"", &k.owner_sk, Some(0), None).unwrap(),
            vec![0x01],
        ]
        .concat()
    };

    assert_eq!(
        spend(0xc2, &leaf, ON, |s| vec![owner_sig(s), attestation.clone()]),
        Ok(())
    );
    assert_eq!(
        spend(0xc2, &leaf, ON | flags::STANDARD, |s| vec![
            owner_sig(s),
            attestation.clone()
        ]),
        Ok(())
    );
    // An attestation of another message, or by another key, fails.
    let other = shrincs::sign(b"outcome #8", b"", &k.oracle_sk, Some(1), None).unwrap();
    assert_eq!(
        spend(0xc2, &leaf, ON, |s| vec![owner_sig(s), other.clone()]),
        err(ScriptError::ShrincsSig)
    );
    let forged = shrincs::sign(MSG, b"", &k.owner_sk, Some(1), None).unwrap();
    assert_eq!(
        spend(0xc2, &leaf, ON, |s| vec![owner_sig(s), forged.clone()]),
        err(ScriptError::ShrincsSig)
    );
    // A CHECKSIG-style signature (with a hash type byte) has the wrong size here… or is invalid.
    let mut with_ht = attestation.clone();
    with_ht.push(0x01);
    assert!(spend(0xc2, &leaf, ON, |s| vec![owner_sig(s), with_ht.clone()]).is_err());
    // Stateless oracle signatures work too (5777 bytes, only in a 6000-byte leaf).
    let stateless = shrincs::sign(MSG, b"", &k.oracle_sk, None, None).unwrap();
    assert_eq!(
        spend(0xc2, &leaf, ON, |s| vec![owner_sig(s), stateless.clone()]),
        Ok(())
    );
}

#[test]
fn hybrid_and_p521_keys() {
    let k = keys();
    let secp = secp256k1::Keypair::from_secret_bytes([7; 32]).unwrap();
    let x = secp.x_only_public_key().0.to_byte_array();
    // 0x07 key in leaf 0xc2: secp256k1(msg) || P-521(msg||k) || SHRINCS(msg||k||e)
    let hybrid = [&[0x07][..], &k.oracle_pk, &k.p521_pk, &x].concat();
    let leaf = [&push(MSG)[..], &push(&hybrid), &[OP_CHECKSIGFROMSTACK]].concat();
    let ks = secp.sign_schnorr_no_aux_rand(MSG).to_byte_array().to_vec();
    let es = p521::sign(&k.p521_sk, &[MSG, &ks].concat())
        .unwrap()
        .to_vec();
    let qs = shrincs::sign(&[MSG, &ks, &es].concat(), b"", &k.oracle_sk, Some(2), None).unwrap();
    let full = [ks.clone(), es.clone(), qs.clone()].concat();
    assert_eq!(spend(0xc2, &leaf, ON, |_| vec![full.clone()]), Ok(()));
    // SHRINCS part must cover the ECC parts (sequential combiner).
    let loose = shrincs::sign(MSG, b"", &k.oracle_sk, Some(3), None).unwrap();
    assert_eq!(
        spend(0xc2, &leaf, ON, |_| vec![
            [ks.clone(), es.clone(), loose.clone()].concat()
        ]),
        err(ScriptError::ShrincsSig)
    );
    let mut bad_secp = full.clone();
    bad_secp[5] ^= 1;
    assert_eq!(
        spend(0xc2, &leaf, ON, |_| vec![bad_secp.clone()]),
        err(ScriptError::P2mrSecp256k1Sig)
    );

    // P-521 key in leaf 0xc4.
    let leaf = [&push(MSG)[..], &push(&k.p521_pk), &[OP_CHECKSIGFROMSTACK]].concat();
    let e = p521::sign(&k.p521_sk, MSG).unwrap().to_vec();
    assert_eq!(spend(0xc4, &leaf, ON, |_| vec![e.clone()]), Ok(()));
    assert_eq!(
        spend(0xc4, &leaf, ON | flags::P2MR_ECC_DISABLED, |_| vec![
            e.clone()
        ]),
        err(ScriptError::P2mrEccDisabled)
    );
    let mut with_ht = e.clone();
    with_ht.push(0x01);
    assert_eq!(
        spend(0xc4, &leaf, ON, |_| vec![with_ht.clone()]),
        err(ScriptError::P2mrSigSize)
    );
}

#[test]
fn bip348_like_edge_cases() {
    let k = keys();
    let oracle = [&[0x01][..], &k.oracle_pk].concat();
    let csfs = |key: &[u8]| [&push(MSG)[..], &push(key), &[OP_CHECKSIGFROMSTACK]].concat();
    // Empty signature: pushes false.
    assert_eq!(
        spend(0xc2, &csfs(&oracle), ON, |_| vec![vec![]]),
        err(ScriptError::EvalFalse)
    );
    // Empty key fails; malformed known type fails even with an empty signature.
    assert_eq!(
        spend(0xc2, &csfs(&[]), ON, |_| vec![vec![1]]),
        err(ScriptError::PubkeyType)
    );
    assert_eq!(
        spend(0xc2, &csfs(&[&oracle[..], &[0]].concat()), ON, |_| vec![
            vec![]
        ]),
        err(ScriptError::P2mrPubkeySize)
    );
    // Unknown key type: succeeds by consensus, refused by policy.
    let unknown = vec![0x02; 40];
    assert_eq!(spend(0xc2, &csfs(&unknown), ON, |_| vec![vec![1]]), Ok(()));
    assert_eq!(
        spend(0xc2, &csfs(&unknown), ON | flags::STANDARD, |_| vec![vec![
            1
        ]]),
        err(ScriptError::DiscourageUpgradablePubkeyType)
    );
    // 50 budget units per non-empty signature, debited first: with sig, msg
    // and key on the stack, each check costs 6 script bytes (3 OP_PICK…), so
    // the budget (50 + witness size) runs out after a predictable number.
    let witness_base = 1 + 2 + (1 + MSG.len()) + (1 + unknown.len()) + 34;
    for n in [1usize, 4, 30] {
        let mut leaf = Vec::new();
        for _ in 0..n {
            leaf.extend([
                0x52,
                OP_PICK,
                0x52,
                OP_PICK,
                0x52,
                OP_PICK,
                OP_CHECKSIGFROMSTACK,
                OP_VERIFY,
            ]);
        }
        leaf.extend([OP_DROP, OP_DROP]);
        let budget = 50 + witness_base + if leaf.len() < 253 { 1 } else { 3 } + leaf.len();
        let want = if 50 * n <= budget {
            Ok(())
        } else {
            err(ScriptError::TapscriptValidationWeight)
        };
        let got = spend(0xc2, &leaf, ON, |_| {
            vec![vec![1], MSG.to_vec(), unknown.clone()]
        });
        assert_eq!(got, want, "{n} checks, budget {budget}");
    }
}

#[test]
fn soft_fork_activation() {
    let k = keys();
    let oracle = [&[0x01][..], &k.oracle_pk].concat();
    let leaf = [&push(MSG)[..], &push(&oracle), &[OP_CHECKSIGFROMSTACK]].concat();
    let junk = |_: &dyn Fn(u8, u8) -> [u8; 32]| vec![vec![0xee; 600]];
    // Before activation 0xcc is OP_SUCCESS204 in SHRINCSnet leaves: anything
    // goes by consensus, policy refuses.
    assert_eq!(spend(0xc2, &leaf, BASE, junk), Ok(()));
    assert_eq!(
        spend(0xc2, &leaf, BASE | flags::STANDARD, junk),
        err(ScriptError::DiscourageOpSuccess)
    );
    // After: the same junk is a failed signature (it only restricts).
    assert!(spend(0xc2, &leaf, ON, junk).is_err());
    // Config: csfs_pq needs shrincsnet.
    assert!(Config::from_toml("[forks]\nbip360 = true\ncsfs_pq = true\n").is_err());
    let c =
        Config::from_toml("[forks]\nbip360 = true\nshrincsnet = true\ncsfs_pq = true\n").unwrap();
    assert_ne!(c.consensus_flags(0) & flags::CSFS_PQ, 0);
}
