//! Build and sign a P2MR spend of our own (SHRINCSnet dialect).
//!
//! ```text
//! p2mr_spend <key-file> <state-file> <txid:vout> <spent-spk-hex> <spent-sats> \
//!            <dest-spk-hex> <dest-sats> <fee-sats> <leaf>...
//! ```
//!
//! `leaf` is `c2:<raw script hex>`, `c4:<raw script hex>` or `c0:<raw script hex>`,
//! in tree order (the order the address was built with). The leaf signed here is
//! the 0xc2 one holding the key of `<key-file>`; the signature is stateful, so
//! `<state-file>` is consumed exactly as the interface does.
//!
//! The transaction is checked with [`shorproof::verify_transaction`] under the
//! SHRINCSnet rules before it is printed, so a hex string on stdout is a
//! transaction shorproof itself accepts.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

use shorproof::flags;
use shorproof::interpreter::P2MR_PQC_KEY_SHRINCS;
use shorproof::opcodes::OP_CHECKSIG;
use shorproof::p2mr::Tree;
use shorproof::shrincs_signer::Signer;
use shorproof::sighash::{SIGHASH_ALL, TaprootSpend, TxData, taproot_sighash_with_key_version};

fn hexd(s: &str) -> Vec<u8> {
    hex::decode(s.trim()).unwrap_or_else(|e| panic!("{s}: {e}"))
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 9 {
        eprintln!(
            "usage: p2mr_spend <key-file> <state-file> <txid:vout> <spent-spk-hex> <spent-sats> \
             <dest-spk-hex> <dest-sats> <fee-sats> <leaf>..."
        );
        std::process::exit(2);
    }
    let (key_file, state_file, outpoint) = (&a[0], &a[1], &a[2]);
    let spent_spk = hexd(&a[3]);
    let spent_sats: u64 = a[4].parse().unwrap();
    let dest_spk = hexd(&a[5]);
    let dest_sats: u64 = a[6].parse().unwrap();
    let fee: u64 = a[7].parse().unwrap();

    // The tree, in the order the address was built with.
    let mut leaves = Vec::new();
    for spec in &a[8..] {
        let (version, script) = if let Some(h) = spec.strip_prefix("c2:") {
            (0xc2u8, hexd(h))
        } else if let Some(h) = spec.strip_prefix("c4:") {
            (0xc4, hexd(h))
        } else if let Some(h) = spec.strip_prefix("c0:") {
            (0xc0, hexd(h))
        } else {
            panic!("leaf {spec}: expected c0:, c2: or c4:");
        };
        leaves.push(Tree::leaf_with_version(version, script));
    }
    let tree = Tree::balanced(leaves).expect("at least one leaf");

    // Which leaf can this key sign: <0x31 0x01 pubkey> OP_CHECKSIG, and the
    // public key must be the one the key file holds.
    let sk: [u8; shorproof::shrincs::SECKEY_SIZE] =
        hexd(&std::fs::read_to_string(key_file).unwrap())
            .try_into()
            .expect("the key file holds a secret key in hex");
    let pk = shorproof::shrincs::pubkey_from_seckey(&sk);
    let wanted: Vec<u8> = [&[0x31, P2MR_PQC_KEY_SHRINCS][..], &pk, &[OP_CHECKSIG]].concat();
    let (idx, leaf_version, leaf_script) = tree
        .leaves()
        .iter()
        .enumerate()
        .find(|(_, (v, s))| *v & 0xfe == 0xc2 && *s == wanted.as_slice())
        .map(|(i, (v, s))| (i, *v, s.to_vec()))
        .expect("no 0xc2 leaf of this key in the tree");

    // The transaction: one P2MR input, one output, no change.
    if spent_sats != dest_sats + fee {
        panic!("spent_sats {spent_sats} != dest_sats {dest_sats} + fee {fee}");
    }
    let (txid_hex, vout) = outpoint.split_once(':').expect("<txid:vout>");
    let mut txid = hexd(txid_hex);
    txid.reverse(); // display order -> internal byte order
    let txid = Txid::from_slice(&txid).unwrap();
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid,
                vout: vout.parse().unwrap(),
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(dest_sats),
            script_pubkey: ScriptBuf::from_bytes(dest_spk),
        }],
    };

    // Sighash over this very transaction, with the leaf being spent.
    let spent = vec![TxOut {
        value: Amount::from_sat(spent_sats),
        script_pubkey: ScriptBuf::from_bytes(spent_spk.clone()),
    }];
    let leaf_hash = Tree::leaf_with_version(leaf_version, leaf_script.clone()).hash();
    let spend = TaprootSpend {
        annex_hash: None,
        script_path: Some((leaf_hash, 0xffff_ffff)),
    };
    let msg = {
        let txdata = TxData::new(&tx, spent.clone());
        taproot_sighash_with_key_version(
            &tx,
            0,
            SIGHASH_ALL as u8,
            &spend,
            P2MR_PQC_KEY_SHRINCS,
            &txdata,
        )
        .expect("valid hash type")
    };

    // Sign: the state counter is consumed here, exactly once.
    let (mut signer, mode) = {
        let signer = Signer::open(sk, state_file).expect("state file");
        let mode = format!("{:?}", signer.state());
        (signer, mode)
    };
    let sig = signer.sign(&msg, b"").expect("sign");
    eprintln!("signed with {mode}: {} bytes", sig.len());
    let mut sig_data = sig;
    sig_data.push(SIGHASH_ALL as u8); // the hash type byte is mandatory here

    let cb = tree.control_blocks().unwrap().swap_remove(idx);
    tx.input[0].witness = Witness::from_slice(&[sig_data, leaf_script, cb]);

    // Check it with shorproof itself before printing anything.
    let flags = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
    match shorproof::verify_transaction(&tx, &spent, flags) {
        Ok(()) => {
            eprintln!(
                "shorproof accepts the spend (leaf {idx}, {} bytes)",
                serialize(&tx).len()
            );
            println!("{}", hex::encode(serialize(&tx)));
        }
        Err(e) => {
            eprintln!("shorproof REJECTS the spend it just built: {e}");
            std::process::exit(1);
        }
    }
}
