//! Differential fuzzing with *valid* signatures.
//!
//! Random scripts never produce a valid signature, so they cannot tell whether
//! two implementations compute the same signature hash. Here each case is
//! signed with shorproof's own sighash code (legacy, BIP-143, BIP-341/342; every
//! hash type, OP_CODESEPARATOR, FindAndDelete, the SIGHASH_SINGLE bug, annex,
//! key path) and then run through Bitcoin Core. If Core accepts, the two
//! sighash implementations agree on that case. A share of the cases is then
//! mutated after signing (byte flips, amounts, sequences, hash types...) and
//! both implementations must still agree.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::hashes::{hash160, sha256, Hash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use secp256k1::{Keypair, Message, Scalar, SecretKey};

use shorproof::flags::{self, Flags};
use shorproof::interpreter::{single_leaf_taproot, taptweak_hash, tapleaf_hash, Checker, TAPROOT_LEAF_TAPSCRIPT};
use shorproof::opcodes::*;
use shorproof::script::{push_data, push_int};
use shorproof::sighash::{legacy_sighash, segwit_v0_sighash, taproot_sighash, TaprootSpend};
use shorproof::{verify_script, TxData};

use crate::{hex, Rng};

const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

fn sk(i: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[0] = 0x42;
    b[31] = i + 1;
    SecretKey::from_secret_bytes(b).unwrap()
}

fn pubkey_bytes(r: &mut Rng, k: &SecretKey) -> Vec<u8> {
    let pk = secp256k1::PublicKey::from_secret_key(k);
    if r.chance(15) { pk.serialize_uncompressed().to_vec() } else { pk.serialize().to_vec() }
}

/// DER ECDSA signature + hash type byte. Sometimes high-S (still consensus-valid).
fn ecdsa_sig(r: &mut Rng, k: &SecretKey, hash: [u8; 32], hash_type: u8) -> Vec<u8> {
    let sig = k.sign_ecdsa(Message::from_digest(hash));
    let mut der = if r.chance(10) {
        let mut c = sig.serialize_compact();
        // s' = n - s
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let v = N[i] as i16 - c[32 + i] as i16 - borrow;
            borrow = (v < 0) as i16;
            c[32 + i] = v.rem_euclid(256) as u8;
        }
        secp256k1::ecdsa::Signature::from_compact(&c).unwrap().serialize_der().to_vec()
    } else {
        sig.serialize_der().to_vec()
    };
    der.push(hash_type);
    der
}

fn legacy_hash_type(r: &mut Rng) -> u8 {
    if r.chance(80) { r.pick(&[1u8, 2, 3, 0x81, 0x82, 0x83]) } else { r.next() as u8 }
}

fn tap_hash_type(r: &mut Rng) -> u8 {
    r.pick(&[0u8, 0, 1, 2, 3, 0x81, 0x82, 0x83])
}

fn tap_sig(kp: &Keypair, hash: [u8; 32], hash_type: u8) -> Vec<u8> {
    let mut s = kp.sign_schnorr_no_aux_rand(&hash).to_byte_array().to_vec();
    if hash_type != 0 {
        s.push(hash_type);
    }
    s
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ctx {
    Bare,
    P2sh,
    P2wsh,
    Tapscript,
    KeyPath,
}

struct Case {
    tx: Transaction,
    spent: Vec<TxOut>,
    n_in: usize,
}

fn random_tx(r: &mut Rng) -> (Transaction, Vec<TxOut>, usize) {
    let n_inputs = 1 + r.below(3) as usize;
    let n_outputs = 1 + r.below(3) as usize;
    let input = (0..n_inputs)
        .map(|i| TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([i as u8 + 1; 32]), vout: r.below(3) as u32 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence(r.pick(&[0xffff_ffffu32, 0xffff_fffe, 0, 7])),
            witness: Witness::new(),
        })
        .collect();
    let output = (0..n_outputs)
        .map(|i| TxOut { value: Amount::from_sat(1000 + i as u64), script_pubkey: ScriptBuf::from_bytes(vec![OP_1 + i as u8]) })
        .collect();
    let tx = Transaction {
        version: Version(r.pick(&[1i32, 2])),
        lock_time: LockTime::from_consensus(r.pick(&[0u32, 5, 600_000_000])),
        input,
        output,
    };
    let spent = (0..n_inputs)
        .map(|i| {
            let mut spk = vec![OP_0, 0x14];
            spk.extend([i as u8; 20]);
            TxOut { value: Amount::from_sat(50_000 + 7 * i as u64), script_pubkey: ScriptBuf::from_bytes(spk) }
        })
        .collect();
    let n_in = r.below(n_inputs as u64) as usize;
    (tx, spent, n_in)
}

fn ecdsa_case(r: &mut Rng, ctx: Ctx) -> Case {
    let (mut tx, mut spent, n_in) = random_tx(r);
    let amount = spent[n_in].value.to_sat() as i64;
    let template = r.below(if ctx == Ctx::Bare { 6 } else { 5 });
    let keys: Vec<SecretKey> = (0..3).map(|i| sk(r.below(6) as u8 + i * 7)).collect();
    let pks: Vec<Vec<u8>> = keys.iter().map(|k| pubkey_bytes(r, k)).collect();

    // `script` is the script whose code is signed; `sigs_needed` are (key, scriptCode).
    let mut script = Vec::new();
    // (key index, scriptCode used for this signature)
    let mut plan: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut fad_placeholder = false;
    match template {
        0 => {
            push_data(&mut script, &pks[0]);
            script.push(OP_CHECKSIG);
            plan.push((0, script.clone()));
        }
        1 => {
            script.push(OP_CODESEPARATOR);
            push_data(&mut script, &pks[0]);
            script.push(OP_CHECKSIG);
            plan.push((0, script[1..].to_vec()));
        }
        2 => {
            push_data(&mut script, &pks[0]);
            script.push(OP_CHECKSIGVERIFY);
            push_data(&mut script, &pks[1]);
            script.push(OP_CHECKSIG);
            plan.push((0, script.clone()));
            plan.push((1, script.clone()));
        }
        3 => {
            push_data(&mut script, &pks[0]);
            script.push(OP_CHECKSIGVERIFY);
            let sep = script.len();
            script.push(OP_CODESEPARATOR);
            push_data(&mut script, &pks[1]);
            script.push(OP_CHECKSIG);
            plan.push((0, script.clone()));
            plan.push((1, script[sep + 1..].to_vec()));
        }
        4 => {
            push_int(&mut script, 2);
            for pk in &pks {
                push_data(&mut script, pk);
            }
            push_int(&mut script, 3);
            script.push(OP_CHECKMULTISIG);
            let (a, b) = if r.chance(50) { (0, 1) } else if r.chance(50) { (0, 2) } else { (1, 2) };
            plan.push((a, script.clone()));
            plan.push((b, script.clone()));
        }
        _ => {
            // FindAndDelete: the signature itself appears in the locking script.
            script.push(OP_DROP);
            push_data(&mut script, &pks[0]);
            script.push(OP_CHECKSIG);
            plan.push((0, script.clone()));
            fad_placeholder = true;
        }
    }

    // Spent output for this input.
    let sigversion_v0 = ctx == Ctx::P2wsh;
    let lock_script = |script: &[u8]| -> Vec<u8> {
        match ctx {
            Ctx::Bare => script.to_vec(),
            Ctx::P2sh => {
                let mut s = vec![OP_HASH160, 0x14];
                s.extend(hash160::Hash::hash(script).to_byte_array());
                s.push(OP_EQUAL);
                s
            }
            _ => {
                let mut s = vec![OP_0, 0x20];
                s.extend(sha256::Hash::hash(script).to_byte_array());
                s
            }
        }
    };

    // Sign. (Placeholders: the FindAndDelete template's sig is signed over a
    // scriptCode that no longer contains it, which is exactly what Core does.)
    let txdata_for_sign = |tx: &Transaction, spent: &[TxOut]| TxData::new(tx, spent.to_vec());
    // The final locking script for the FAD template depends on the signature,
    // but the signature does not depend on it, except through the spent
    // output's scriptPubKey, which only BIP-341 sighashes commit to.
    spent[n_in].script_pubkey = ScriptBuf::from_bytes(lock_script(&script));
    let td = txdata_for_sign(&tx, &spent);
    let mut sigs = Vec::new();
    for (ki, code) in &plan {
        let ht = legacy_hash_type(r);
        let h = if sigversion_v0 {
            segwit_v0_sighash(code, &tx, n_in, ht as i32, amount, &td)
        } else {
            legacy_sighash(code, &tx, n_in, ht as i32)
        };
        sigs.push(ecdsa_sig(r, &keys[*ki], h, ht));
    }
    if fad_placeholder {
        let mut s = Vec::new();
        push_data(&mut s, &sigs[0]);
        s.extend_from_slice(&script);
        script = s;
        spent[n_in].script_pubkey = ScriptBuf::from_bytes(lock_script(&script));
    }

    // Unlocking data: last signature checked first is on top.
    let mut items: Vec<Vec<u8>> = Vec::new();
    if template == 4 {
        items.push(vec![]); // CHECKMULTISIG dummy
        items.extend(sigs.iter().cloned());
    } else {
        items.extend(sigs.iter().rev().cloned());
    }
    match ctx {
        Ctx::Bare | Ctx::P2sh => {
            let mut ss = Vec::new();
            for it in &items {
                push_data(&mut ss, it);
            }
            if ctx == Ctx::P2sh {
                push_data(&mut ss, &script);
            }
            tx.input[n_in].script_sig = ScriptBuf::from_bytes(ss);
        }
        _ => {
            items.push(script.clone());
            tx.input[n_in].witness = Witness::from_slice(&items);
        }
    }
    Case { tx, spent, n_in }
}

fn tap_case(r: &mut Rng, ctx: Ctx) -> Case {
    let (mut tx, mut spent, n_in) = random_tx(r);
    let kps: Vec<Keypair> = (0..2).map(|i| Keypair::from_secret_key(&sk(r.below(6) as u8 + i * 7))).collect();
    let xs: Vec<[u8; 32]> = kps.iter().map(|k| k.x_only_public_key().0.to_byte_array()).collect();
    let annex = if r.chance(20) { Some(vec![0x50, r.next() as u8, 0x01]) } else { None };
    let annex_hash = annex.as_ref().map(|a| {
        let mut ser = vec![a.len() as u8];
        ser.extend(a);
        sha256::Hash::hash(&ser).to_byte_array()
    });
    let internal_kp = Keypair::from_secret_key(&sk(30));
    let internal = internal_kp.x_only_public_key().0;

    if ctx == Ctx::KeyPath {
        let tweak = Scalar::from_be_bytes(taptweak_hash(&internal.to_byte_array(), None)).unwrap();
        let tweaked = internal_kp.add_xonly_tweak(&tweak).unwrap();
        let mut spk = vec![OP_1, 0x20];
        spk.extend(tweaked.x_only_public_key().0.to_byte_array());
        spent[n_in].script_pubkey = ScriptBuf::from_bytes(spk);
        let td = TxData::new(&tx, spent.clone());
        let ht = tap_hash_type(r);
        let spend = TaprootSpend { annex_hash, script_path: None };
        let mut w = match taproot_sighash(&tx, n_in, ht, &spend, &td) {
            Some(h) => vec![tap_sig(&tweaked, h, ht)],
            None => vec![vec![0x01; 64]], // SIGHASH_SINGLE without output: unsignable
        };
        if let Some(a) = annex {
            w.push(a);
        }
        tx.input[n_in].witness = Witness::from_slice(&w);
        return Case { tx, spent, n_in };
    }

    let template = r.below(4);
    let mut script = Vec::new();
    // (key index, codeseparator position)
    let mut plan: Vec<(usize, u32)> = Vec::new();
    match template {
        0 => {
            push_data(&mut script, &xs[0]);
            script.push(OP_CHECKSIG);
            plan.push((0, 0xffff_ffff));
        }
        1 => {
            script.push(OP_CODESEPARATOR);
            push_data(&mut script, &xs[0]);
            script.push(OP_CHECKSIG);
            plan.push((0, 0));
        }
        2 => {
            push_data(&mut script, &xs[0]);
            script.push(OP_CHECKSIGVERIFY);
            script.push(OP_CODESEPARATOR);
            push_data(&mut script, &xs[1]);
            script.push(OP_CHECKSIG);
            plan.push((0, 0xffff_ffff));
            plan.push((1, 2));
        }
        _ => {
            push_data(&mut script, &xs[0]);
            script.push(OP_CHECKSIG);
            push_data(&mut script, &xs[1]);
            script.push(OP_CHECKSIGADD);
            push_int(&mut script, 2);
            script.push(OP_NUMEQUAL);
            plan.push((0, 0xffff_ffff));
            plan.push((1, 0xffff_ffff));
        }
    }
    let (out, control) = single_leaf_taproot(&internal, &script);
    let mut spk = vec![OP_1, 0x20];
    spk.extend(out);
    spent[n_in].script_pubkey = ScriptBuf::from_bytes(spk);
    let td = TxData::new(&tx, spent.clone());
    let leaf = tapleaf_hash(TAPROOT_LEAF_TAPSCRIPT, &script);
    let mut sigs = Vec::new();
    for (ki, pos) in &plan {
        let ht = tap_hash_type(r);
        let spend = TaprootSpend { annex_hash, script_path: Some((leaf, *pos)) };
        sigs.push(match taproot_sighash(&tx, n_in, ht, &spend, &td) {
            Some(h) => tap_sig(&kps[*ki], h, ht),
            None => vec![0x01; 64],
        });
    }
    let mut w: Vec<Vec<u8>> = sigs.into_iter().rev().collect();
    w.push(script);
    w.push(control);
    if let Some(a) = annex {
        w.push(a);
    }
    tx.input[n_in].witness = Witness::from_slice(&w);
    Case { tx, spent, n_in }
}

fn mutate(r: &mut Rng, c: &mut Case) -> &'static str {
    let n_in = c.n_in;
    match r.below(8) {
        0 => {
            let mut w: Vec<Vec<u8>> = c.tx.input[n_in].witness.iter().map(|x| x.to_vec()).collect();
            if let Some(e) = w.iter_mut().find(|e| !e.is_empty()) {
                let i = r.below(e.len() as u64) as usize;
                e[i] ^= 1 << r.below(8);
            }
            c.tx.input[n_in].witness = Witness::from_slice(&w);
            "flip witness byte"
        }
        1 => {
            let mut ss = c.tx.input[n_in].script_sig.to_bytes();
            if !ss.is_empty() {
                let i = r.below(ss.len() as u64) as usize;
                ss[i] ^= 1 << r.below(8);
            }
            c.tx.input[n_in].script_sig = ScriptBuf::from_bytes(ss);
            "flip scriptSig byte"
        }
        2 => {
            let o = r.below(c.tx.output.len() as u64) as usize;
            c.tx.output[o].value = Amount::from_sat(c.tx.output[o].value.to_sat() + 1);
            "output value"
        }
        3 => {
            c.spent[n_in].value = Amount::from_sat(c.spent[n_in].value.to_sat() + 1);
            "spent amount"
        }
        4 => {
            let i = r.below(c.tx.input.len() as u64) as usize;
            c.tx.input[i].sequence = Sequence(c.tx.input[i].sequence.0 ^ 1);
            "a sequence"
        }
        5 => {
            let i = r.below(c.spent.len() as u64) as usize;
            if i != n_in {
                let mut s = c.spent[i].script_pubkey.to_bytes();
                s[2] ^= 0xff;
                c.spent[i].script_pubkey = ScriptBuf::from_bytes(s);
            }
            "another spent script"
        }
        6 => {
            // Change the last byte of the first signature-looking element (hash type).
            let mut w: Vec<Vec<u8>> = c.tx.input[n_in].witness.iter().map(|x| x.to_vec()).collect();
            if let Some(e) = w.iter_mut().find(|e| e.len() >= 64) {
                *e.last_mut().unwrap() = r.next() as u8;
            }
            c.tx.input[n_in].witness = Witness::from_slice(&w);
            "hash type byte"
        }
        _ => {
            let mut w: Vec<Vec<u8>> = c.tx.input[n_in].witness.iter().map(|x| x.to_vec()).collect();
            if !w.is_empty() && r.chance(50) {
                w.remove(0);
            } else {
                w.insert(0, vec![]);
            }
            c.tx.input[n_in].witness = Witness::from_slice(&w);
            "witness element count"
        }
    }
}

/// Time per-input verification, shorproof vs Bitcoin Core, on unmutated signed cases.
pub fn bench(per_ctx: usize, seed: u64) {
    let mut r = Rng(seed);
    let ctxs = [Ctx::Bare, Ctx::P2sh, Ctx::P2wsh, Ctx::Tapscript, Ctx::KeyPath];
    // Warm up both libraries (context creation, caches) before timing.
    for _ in 0..500 {
        let c = ecdsa_case(&mut r, Ctx::Bare);
        let _ = shorproof::verify_transaction(&c.tx, &c.spent, flags::MANDATORY);
        let raw = serialize(&c.tx);
        let _ = bitcoinconsensus::verify(c.spent[c.n_in].script_pubkey.as_bytes(), c.spent[c.n_in].value.to_sat(), &raw, None, c.n_in);
    }
    println!("{:>10} {:>12} {:>12} {:>7}", "context", "shorproof µs", "Core µs", "ratio");
    for ctx in ctxs {
        let cases: Vec<Case> = (0..per_ctx)
            .map(|_| match ctx {
                Ctx::Tapscript | Ctx::KeyPath => tap_case(&mut r, ctx),
                _ => ecdsa_case(&mut r, ctx),
            })
            .collect();
        let raws: Vec<Vec<u8>> = cases.iter().map(|c| serialize(&c.tx)).collect();
        let fl = flags::MANDATORY;

        let t = std::time::Instant::now();
        let mut ok = 0;
        for c in &cases {
            // Includes the per-transaction precomputation, as a node would pay it.
            let txdata = TxData::new(&c.tx, c.spent.clone());
            let input = &c.tx.input[c.n_in];
            let witness: Vec<Vec<u8>> = input.witness.iter().map(|w| w.to_vec()).collect();
            let checker = Checker { tx: &c.tx, n_in: c.n_in, amount: c.spent[c.n_in].value.to_sat() as i64, txdata: &txdata };
            ok += verify_script(input.script_sig.as_bytes(), c.spent[c.n_in].script_pubkey.as_bytes(), &witness, fl, &checker)
                .is_ok() as usize;
        }
        let ours = t.elapsed().as_secs_f64() * 1e6 / cases.len() as f64;

        let t = std::time::Instant::now();
        let mut ok2 = 0;
        for (c, raw) in cases.iter().zip(&raws) {
            let utxos: Vec<bitcoinconsensus::Utxo> = c
                .spent
                .iter()
                .map(|o| bitcoinconsensus::Utxo {
                    script_pubkey: o.script_pubkey.as_bytes().as_ptr(),
                    script_pubkey_len: o.script_pubkey.len() as u32,
                    value: o.value.to_sat() as i64,
                })
                .collect();
            let spk = c.spent[c.n_in].script_pubkey.as_bytes();
            ok2 += bitcoinconsensus::verify_with_flags(spk, c.spent[c.n_in].value.to_sat(), raw, Some(&utxos), c.n_in, fl as u32)
                .is_ok() as usize;
        }
        let core = t.elapsed().as_secs_f64() * 1e6 / cases.len() as f64;
        assert_eq!(ok, ok2, "results must agree");
        println!("{:>10} {:>12.1} {:>12.1} {:>7.2}", format!("{ctx:?}"), ours, core, ours / core);
    }
}

/// Block-like batch: sequential vs `verify_transactions_parallel`.
pub fn bench_parallel(n: usize, seed: u64) {
    let mut r = Rng(seed);
    let ctxs = [Ctx::Bare, Ctx::P2sh, Ctx::P2wsh, Ctx::Tapscript, Ctx::KeyPath];
    let mut cases = Vec::new();
    while cases.len() < n {
        let ctx = ctxs[r.below(5) as usize];
        let c = match ctx {
            Ctx::Tapscript | Ctx::KeyPath => tap_case(&mut r, ctx),
            _ => ecdsa_case(&mut r, ctx),
        };
        // Only the signed input is valid, so keep single-input transactions.
        if c.tx.input.len() == 1 && shorproof::verify_transaction(&c.tx, &c.spent, flags::MANDATORY).is_ok() {
            cases.push(c);
        }
    }
    let items: Vec<(&Transaction, &[TxOut])> = cases.iter().map(|c| (&c.tx, c.spent.as_slice())).collect();
    let t = std::time::Instant::now();
    for (tx, spent) in &items {
        shorproof::verify_transaction(tx, spent, flags::MANDATORY).unwrap();
    }
    let _warm = t.elapsed();
    let t = std::time::Instant::now();
    for (tx, spent) in &items {
        shorproof::verify_transaction(tx, spent, flags::MANDATORY).unwrap();
    }
    let seq = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    shorproof::verify_transactions_parallel(&items, flags::MANDATORY).unwrap();
    let par = t.elapsed().as_secs_f64();
    println!(
        "batch of {n} inputs: sequential {:.1} ms, parallel {:.1} ms on {} threads ({:.2}x)",
        seq * 1e3,
        par * 1e3,
        rayon_threads(),
        seq / par
    );
}

fn rayon_threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

pub fn run(iters: u64, seed: u64) -> u64 {
    let mut r = Rng(seed);
    let ctxs = [Ctx::Bare, Ctx::P2sh, Ctx::P2wsh, Ctx::Tapscript, Ctx::KeyPath];
    let mut stats = [[0u64; 2]; 5]; // unmutated cases: [ctx][core accepted?]
    let mut mutated = [0u64; 2];
    let mut mismatches = 0u64;
    for i in 0..iters {
        let ci = r.below(5) as usize;
        let ctx = ctxs[ci];
        let mut c = match ctx {
            Ctx::Tapscript | Ctx::KeyPath => tap_case(&mut r, ctx),
            _ => ecdsa_case(&mut r, ctx),
        };
        let is_mutated = r.chance(35);
        let what = if is_mutated { mutate(&mut r, &mut c) } else { "none" };
        let fl: Flags = if r.chance(85) { flags::MANDATORY } else { flags::MANDATORY & !flags::TAPROOT };

        let txdata = TxData::new(&c.tx, c.spent.clone());
        let input = &c.tx.input[c.n_in];
        let witness: Vec<Vec<u8>> = input.witness.iter().map(|w| w.to_vec()).collect();
        let amount = c.spent[c.n_in].value.to_sat();
        let checker = Checker { tx: &c.tx, n_in: c.n_in, amount: amount as i64, txdata: &txdata };
        let spk = c.spent[c.n_in].script_pubkey.as_bytes();
        let ours = verify_script(input.script_sig.as_bytes(), spk, &witness, fl, &checker);

        let raw = serialize(&c.tx);
        let utxos: Vec<bitcoinconsensus::Utxo> = c
            .spent
            .iter()
            .map(|o| bitcoinconsensus::Utxo {
                script_pubkey: o.script_pubkey.as_bytes().as_ptr(),
                script_pubkey_len: o.script_pubkey.len() as u32,
                value: o.value.to_sat() as i64,
            })
            .collect();
        let core = bitcoinconsensus::verify_with_flags(spk, amount, &raw, Some(&utxos), c.n_in, fl as u32);

        if is_mutated {
            mutated[core.is_ok() as usize] += 1;
        } else {
            stats[ci][core.is_ok() as usize] += 1;
        }
        if ours.is_ok() != core.is_ok() {
            mismatches += 1;
            if mismatches <= 10 {
                println!(
                    "MISMATCH #{i} ctx={ctx:?} mutation={what} flags={fl:#x} core={core:?} shorproof={ours:?}\n  tx={}\n  spk={}",
                    hex(&raw),
                    hex(spk)
                );
            }
        }
    }
    for (ci, s) in stats.iter().enumerate() {
        println!("{:>10?}: {:>7} signed cases accepted by Core, {:>6} rejected", ctxs[ci], s[1], s[0]);
    }
    println!("  mutated: {:>7} accepted by Core, {:>6} rejected", mutated[1], mutated[0]);
    println!("iterations: {iters}, seed: {seed}, mismatches: {mismatches}");
    mismatches
}
