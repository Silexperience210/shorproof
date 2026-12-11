//! Differential fuzzer: random scripts, run through both shorproof (CTV/CSFS off)
//! and Bitcoin Core's own interpreter (libbitcoinconsensus, Core v26), with
//! random consensus flags. Any disagreement is printed and counted.
//!
//! usage: cargo run --release -- [random] [iterations] [seed]
//!        cargo run --release -- signed [iterations] [seed]   (valid signatures + mutations)

use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::hashes::{hash160, sha256, Hash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

use shorproof::flags::{self, Flags};
use shorproof::interpreter::{single_leaf_taproot, Checker};
use shorproof::opcodes::*;
use shorproof::script::push_data;
use shorproof::{verify_script, TxData};

mod signed;

pub(crate) struct Rng(pub(crate) u64);
impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub(crate) fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
    pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    pub(crate) fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

const OPS: &[u8] = &[
    OP_DUP, OP_DROP, OP_SWAP, OP_ROT, OP_OVER, OP_PICK, OP_ROLL, OP_NIP, OP_TUCK, OP_2DUP, OP_3DUP, OP_2OVER,
    OP_2ROT, OP_2SWAP, OP_IFDUP, OP_DEPTH, OP_SIZE, OP_TOALTSTACK, OP_FROMALTSTACK, OP_2DROP, OP_IF, OP_NOTIF,
    OP_ELSE, OP_ENDIF, OP_IF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_RETURN, OP_NOP, OP_NOP1, OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY, OP_NOP4, OP_NOP5, OP_NOP10, OP_1ADD, OP_1SUB, OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL,
    OP_ADD, OP_SUB, OP_BOOLAND, OP_BOOLOR, OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_NUMNOTEQUAL, OP_LESSTHAN,
    OP_GREATERTHAN, OP_LESSTHANOREQUAL, OP_GREATERTHANOREQUAL, OP_MIN, OP_MAX, OP_WITHIN, OP_RIPEMD160, OP_SHA1,
    OP_SHA256, OP_HASH160, OP_HASH256, OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG,
    OP_CHECKMULTISIGVERIFY, OP_CHECKSIGADD, OP_EQUAL, OP_EQUALVERIFY, OP_CAT, OP_MUL, OP_RESERVED, OP_VER,
    OP_VERIF, OP_RESERVED1, OP_CHECKSIGFROMSTACK, 0xbb, 0xfe,
];

fn rand_item(r: &mut Rng) -> Vec<u8> {
    match r.below(12) {
        0 => vec![],
        1 => vec![r.below(17) as u8],
        2 => vec![0x80],
        3 => vec![0x81],
        4 => {
            let n = r.below(5) as usize + 1;
            r.bytes(n)
        }
        5 => vec![0, 0x80],
        6 => r.bytes(20),
        7 => r.bytes(32),
        8 => {
            let mut k = r.bytes(33);
            k[0] = r.pick(&[2, 3]);
            k
        }
        9 => {
            // DER-shaped signature with random contents
            let mut s = vec![0x30, 0x44, 0x02, 0x20];
            s.extend(r.bytes(32));
            s.extend([0x02, 0x20]);
            s.extend(r.bytes(32));
            s.push(r.pick(&[1, 2, 3, 0x81, 0x83, 0x00, 0x41]));
            s
        }
        10 => {
            let n = 64 + r.below(2) as usize;
            r.bytes(n)
        }
        _ => {
            let n = r.below(80) as usize;
            r.bytes(n)
        }
    }
}

fn rand_script(r: &mut Rng, max_len: usize) -> Vec<u8> {
    let mut s = Vec::new();
    let n = r.below(max_len as u64 + 1);
    for _ in 0..n {
        match r.below(10) {
            0..=2 => s.push(r.pick(&[OP_0, OP_1NEGATE, OP_1, OP_1 + 1, OP_1 + 2, OP_16])),
            3 => {
                let item = rand_item(r);
                if r.chance(10) && item.len() < 76 {
                    // non-minimal push
                    s.push(OP_PUSHDATA1);
                    s.push(item.len() as u8);
                    s.extend(item);
                } else {
                    push_data(&mut s, &item);
                }
            }
            _ => s.push(r.pick(OPS)),
        }
    }
    if r.chance(3) {
        s.push(r.pick(&[OP_PUSHDATA1, OP_PUSHDATA2, 0x05])); // truncated push
    }
    s
}

fn push_only(r: &mut Rng, n: u64) -> Vec<u8> {
    let mut s = Vec::new();
    for _ in 0..r.below(n + 1) {
        push_data(&mut s, &rand_item(r));
    }
    s
}

fn rand_flags(r: &mut Rng) -> Flags {
    let all = [
        flags::P2SH,
        flags::DERSIG,
        flags::NULLDUMMY,
        flags::CHECKLOCKTIMEVERIFY,
        flags::CHECKSEQUENCEVERIFY,
        flags::WITNESS,
        flags::TAPROOT,
    ];
    // Mostly today's mainnet rules, with random flags dropped/added.
    let mut f = if r.chance(85) { flags::MANDATORY } else { 0 };
    for x in all {
        if r.chance(15) {
            f ^= x;
        }
    }
    if f & flags::WITNESS != 0 {
        f |= flags::P2SH;
    }
    f
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("signed") {
        let iters: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(100_000);
        let seed: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1);
        std::process::exit((signed::run(iters, seed) > 0) as i32);
    }
    if args.get(1).map(String::as_str) == Some("bench") {
        let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5_000);
        signed::bench(n, 3);
        signed::bench_parallel(n, 4);
        return;
    }
    if args.get(1).map(String::as_str) == Some("random") {
        args.remove(1);
    }
    let iters: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(200_000);
    let seed: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    let mut r = Rng(seed);
    let internal = secp256k1::Keypair::from_secret_bytes([7u8; 32]).unwrap().x_only_public_key().0;

    let mut mismatches = 0u64;
    let mut stats = [[0u64; 2]; 4]; // [context][accepted?]
    for i in 0..iters {
        let ctx = r.below(4) as usize;
        let script = rand_script(&mut r, if ctx == 3 { 40 } else { 25 });
        let (script_sig, spk, witness): (Vec<u8>, Vec<u8>, Vec<Vec<u8>>) = match ctx {
            0 => (if r.chance(80) { push_only(&mut r, 4) } else { rand_script(&mut r, 6) }, script, vec![]),
            1 => {
                let mut sig = push_only(&mut r, 4);
                push_data(&mut sig, &script);
                let mut spk = vec![OP_HASH160, 0x14];
                spk.extend(hash160::Hash::hash(&script).to_byte_array());
                spk.push(OP_EQUAL);
                (sig, spk, vec![])
            }
            2 => {
                let mut w: Vec<Vec<u8>> = (0..r.below(5)).map(|_| rand_item(&mut r)).collect();
                let mut spk = vec![OP_0, 0x20];
                spk.extend(sha256::Hash::hash(&script).to_byte_array());
                w.push(script);
                (vec![], spk, w)
            }
            _ => {
                let mut w: Vec<Vec<u8>> = (0..r.below(5)).map(|_| rand_item(&mut r)).collect();
                let (out, control) = single_leaf_taproot(&internal, &script);
                let mut spk = vec![OP_1, 0x20];
                spk.extend(out);
                w.push(script);
                w.push(control);
                if r.chance(5) {
                    w.push(vec![0x50, 1, 2]); // annex
                }
                (vec![], spk, w)
            }
        };
        let amount = r.pick(&[0u64, 1, 50_000, 21_000_000 * 100_000_000]);
        let tx = Transaction {
            version: Version(r.pick(&[1i32, 2, -1, 3])),
            lock_time: LockTime::from_consensus(r.pick(&[0u32, 1, 100, 499_999_999, 500_000_000, 1_700_000_000])),
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 0 },
                script_sig: ScriptBuf::from_bytes(script_sig.clone()),
                sequence: Sequence(r.pick(&[0xffff_ffffu32, 0xffff_fffe, 0, 10, 1 << 22 | 5, 0x8000_0000])),
                witness: Witness::from_slice(&witness),
            }],
            output: vec![TxOut { value: Amount::from_sat(1), script_pubkey: ScriptBuf::new() }],
        };
        let fl = rand_flags(&mut r);
        let spent = TxOut { value: Amount::from_sat(amount), script_pubkey: ScriptBuf::from_bytes(spk.clone()) };

        // shorproof
        let txdata = TxData::new(&tx, vec![spent.clone()]);
        let checker = Checker { tx: &tx, n_in: 0, amount: amount as i64, txdata: &txdata };
        let ours = verify_script(&script_sig, &spk, &witness, fl, &checker);

        // Bitcoin Core
        let raw = serialize(&tx);
        let utxo = bitcoinconsensus::Utxo {
            script_pubkey: spk.as_ptr(),
            script_pubkey_len: spk.len() as u32,
            value: amount as i64,
        };
        let core = bitcoinconsensus::verify_with_flags(&spk, amount, &raw, Some(&[utxo]), 0, fl as u32);

        stats[ctx][core.is_ok() as usize] += 1;
        if ours.is_ok() != core.is_ok() {
            mismatches += 1;
            if mismatches <= 10 {
                println!(
                    "MISMATCH #{i} ctx={ctx} flags={fl:#x} core={core:?} shorproof={ours:?}\n  spk={}\n  sig={}\n  wit={:?}",
                    hex(&spk),
                    hex(&script_sig),
                    witness.iter().map(|w| hex(w)).collect::<Vec<_>>()
                );
            }
        }
    }
    let names = ["bare", "p2sh", "p2wsh", "tapscript"];
    for (c, s) in stats.iter().enumerate() {
        println!("{:>9}: {:>7} accepted by Core, {:>7} rejected", names[c], s[1], s[0]);
    }
    println!("iterations: {iters}, seed: {seed}, mismatches: {mismatches}");
    if mismatches > 0 {
        std::process::exit(1);
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
