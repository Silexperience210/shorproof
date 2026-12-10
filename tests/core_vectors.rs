//! Conformance: run Bitcoin Core's own test vectors against shorproof.
//!
//! Vectors come from the two reference branches named in the ctv-csfs.com letter:
//! * `core-ctv/`  — bitcoin/bitcoin PR #31989 (CTV, by James O'Beirne) @ 18d71b6
//! * `core-csfs/` — bitcoin/bitcoin PR #32247 (CSFS) @ ae64dce
//! * `bip119/`    — BIP-119 template-hash vectors (bitcoin/bips)
//! * `inquisition/` — Bitcoin Inquisition 29.x @ 3db09a1 (CTV + CSFS live on signet)
//!
//! Each branch's files are run with that branch's flag universe, and the
//! harness reproduces Core's `transaction_tests.cpp` / `script_tests.cpp`
//! logic, including the "flags are maximal/minimal" checks.

use std::collections::HashMap;
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::deserialize;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use serde_json::Value;

use shorproof::error::ScriptError;
use shorproof::flags::{self, Flags};
use shorproof::interpreter::{Checker, single_leaf_taproot};
use shorproof::script::parse_asm;
use shorproof::sighash::{TxData, legacy_sighash};
use shorproof::{check_transaction, verify_script};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const BASE_UNIVERSE: Flags = (1 << 21) - 1;
const CTV_UNIVERSE: Flags = BASE_UNIVERSE
    | flags::CHECKTEMPLATEVERIFY
    | flags::DISCOURAGE_UPGRADABLE_CHECKTEMPLATEVERIFY
    | flags::DISCOURAGE_CHECKTEMPLATEVERIFY;
const CSFS_UNIVERSE: Flags =
    BASE_UNIVERSE | flags::CHECKSIGFROMSTACK | flags::DISCOURAGE_CHECKSIGFROMSTACK;

/// A reference branch: its flag universe, and how its policy flags map onto
/// this engine. Each branch knows only one of the two new opcodes; for the
/// other one it still has today's Core policy (generic NOP / OP_SUCCESS
/// discouragement), which this engine expresses with a dedicated flag.
#[derive(Clone, Copy)]
struct Branch {
    universe: Flags,
    translate: fn(Flags) -> Flags,
    /// Flag names this branch spells differently.
    aliases: &'static [(&'static str, Flags)],
    /// Soft forks the branch has but shorproof deliberately does not implement
    /// (vectors that name them are reported as skipped, never silently passed).
    out_of_scope: &'static [&'static str],
}

impl Branch {
    /// `Ok(None)` = the vector depends on an out-of-scope soft fork.
    fn parse(&self, s: &str) -> Result<Option<Flags>, String> {
        let mut f = 0;
        for w in s.split(',').filter(|w| !w.is_empty() && *w != "NONE") {
            if self.out_of_scope.contains(&w) {
                return Ok(None);
            }
            f |= match self.aliases.iter().find(|(n, _)| *n == w) {
                Some((_, flag)) => *flag,
                None => flags::parse(w)?,
            };
        }
        Ok(Some(f))
    }
}

const CTV_BRANCH: Branch = Branch {
    universe: CTV_UNIVERSE,
    aliases: &[],
    out_of_scope: &[],
    translate: |f| {
        if f & flags::DISCOURAGE_OP_SUCCESS != 0 {
            f | flags::DISCOURAGE_CHECKSIGFROMSTACK
        } else {
            f
        }
    },
};

const CSFS_BRANCH: Branch = Branch {
    universe: CSFS_UNIVERSE,
    aliases: &[],
    out_of_scope: &[],
    translate: |f| {
        if f & flags::DISCOURAGE_UPGRADABLE_NOPS != 0 {
            f | flags::DISCOURAGE_CHECKTEMPLATEVERIFY
        } else {
            f
        }
    },
};

fn load(path: &str) -> Vec<Value> {
    let full = format!("{}/tests/data/{}", env!("CARGO_MANIFEST_DIR"), path);
    let s = std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{full}: {e}"));
    serde_json::from_str::<Value>(&s)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn universe_names(universe: Flags) -> Vec<(&'static str, Flags)> {
    flags::NAMES
        .iter()
        .copied()
        .filter(|(_, f)| universe & f != 0)
        .collect()
}

fn trim_flags(mut f: Flags) -> Flags {
    if f & flags::P2SH == 0 {
        f &= !flags::WITNESS;
    }
    if f & flags::WITNESS == 0 {
        f &= !flags::CLEANSTACK;
    }
    f
}

fn fill_flags(mut f: Flags) -> Flags {
    if f & flags::CLEANSTACK != 0 {
        f |= flags::WITNESS;
    }
    if f & flags::WITNESS != 0 {
        f |= flags::P2SH;
    }
    f
}

/// Deterministic xorshift, standing in for Core's FastRandomContext.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn mask(&mut self, universe: Flags) -> Flags {
        (self.next() as Flags) & universe
    }
}

fn hexd(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|_| panic!("bad hex {s}"))
}

struct Report {
    name: String,
    run: usize,
    skipped: usize,
    failures: Vec<String>,
}

impl Report {
    fn new(name: &str) -> Self {
        Report {
            name: name.into(),
            run: 0,
            skipped: 0,
            failures: vec![],
        }
    }
    fn fail(&mut self, msg: String) {
        self.failures.push(msg);
    }
    fn finish(self) {
        let skipped = if self.skipped > 0 {
            format!(", {} skipped (out-of-scope soft forks)", self.skipped)
        } else {
            String::new()
        };
        eprintln!(
            "[{}] {} vectors, {} failures{skipped}",
            self.name,
            self.run - self.skipped,
            self.failures.len()
        );
        for f in self.failures.iter().take(25) {
            eprintln!("  FAIL {f}");
        }
        assert!(
            self.failures.is_empty(),
            "{}: {} failures",
            self.name,
            self.failures.len()
        );
    }
}

/// Bitcoin Inquisition 29.x — the signet where CTV and CSFS are live. It knows
/// both opcodes, plus OP_CAT, INTERNALKEY, ANYPREVOUT and TEMPLATEHASH, which
/// are not part of the ctv-csfs.com request and are out of scope here.
const INQUISITION_BRANCH: Branch = Branch {
    universe: CTV_UNIVERSE | CSFS_UNIVERSE,
    translate: |f| f,
    aliases: &[(
        "DISCOURAGE_UPGRADABLE_CHECK_TEMPLATE_VERIFY_HASH",
        flags::DISCOURAGE_UPGRADABLE_CHECKTEMPLATEVERIFY,
    )],
    out_of_scope: &[
        "OP_CAT",
        "DISCOURAGE_OP_CAT",
        "INTERNALKEY",
        "DISCOURAGE_INTERNALKEY",
        "ANYPREVOUT",
        "DISCOURAGE_ANYPREVOUT",
        "TEMPLATEHASH",
        "DISCOURAGE_TEMPLATEHASH",
    ],
};

// ---------------------------------------------------------------------------
// script_tests.json
// ---------------------------------------------------------------------------

fn credit_tx(spk: &[u8], value: u64) -> Transaction {
    Transaction {
        version: Version(1),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x00, 0x00]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: ScriptBuf::from_bytes(spk.to_vec()),
        }],
    }
}

fn spend_tx(script_sig: &[u8], witness: &[Vec<u8>], credit: &Transaction) -> Transaction {
    Transaction {
        version: Version(1),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: credit.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::from_bytes(script_sig.to_vec()),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(witness),
        }],
        output: vec![TxOut {
            value: credit.output[0].value,
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

fn key0_xonly() -> secp256k1::XOnlyPublicKey {
    let mut sk = [0u8; 32];
    sk[31] = 1;
    let kp = secp256k1::Keypair::from_secret_bytes(sk).unwrap();
    kp.x_only_public_key().0
}

fn run_script_tests(path: &str, branch: Branch) {
    let universe = branch.universe;
    let mut rep = Report::new(path);
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    for test in load(path) {
        let arr = test.as_array().unwrap();
        let mut pos = 0;
        let mut witness: Vec<Vec<u8>> = vec![];
        let mut value: u64 = 0;
        let mut taproot_output: Option<[u8; 32]> = None;
        if !arr.is_empty() && arr[0].is_array() {
            let w = arr[0].as_array().unwrap();
            for el in &w[..w.len() - 1] {
                let el = el.as_str().unwrap();
                if let Some(asm) = el.strip_prefix("#SCRIPT#") {
                    witness.push(parse_asm(asm).unwrap());
                } else if el == "#CONTROLBLOCK#" {
                    let (out, control) =
                        single_leaf_taproot(&key0_xonly(), witness.last().unwrap());
                    taproot_output = Some(out);
                    witness.push(control);
                } else {
                    witness.push(hexd(el));
                }
            }
            value = (w[w.len() - 1].as_f64().unwrap() * 1e8).round() as u64;
            pos = 1;
        }
        if arr.len() < 4 + pos {
            continue; // comment
        }
        rep.run += 1;
        let sig_str = arr[pos].as_str().unwrap();
        let spk_str = arr[pos + 1].as_str().unwrap();
        let flags_str = arr[pos + 2].as_str().unwrap();
        let err_str = arr[pos + 3].as_str().unwrap();
        let label = serde_json::to_string(&test).unwrap();

        let script_sig = parse_asm(sig_str).unwrap();
        let spk = if spk_str == "0x51 0x20 #TAPROOTOUTPUT#" {
            let mut s = vec![0x51, 0x20];
            s.extend_from_slice(&taproot_output.expect("control block generated"));
            s
        } else {
            parse_asm(spk_str).unwrap_or_else(|e| panic!("{label}: {e}"))
        };
        let Some(mut f) = branch.parse(flags_str).unwrap() else {
            rep.skipped += 1;
            continue;
        };
        let expected =
            ScriptError::from_name(err_str).unwrap_or_else(|| panic!("unknown error {err_str}"));
        if f & flags::CLEANSTACK != 0 {
            f |= flags::P2SH | flags::WITNESS;
        }

        let credit = credit_tx(&spk, value);
        let spend = spend_tx(&script_sig, &witness, &credit);
        let txdata = TxData::new(&spend, vec![credit.output[0].clone()]);
        let checker = Checker {
            tx: &spend,
            n_in: 0,
            amount: value as i64,
            txdata: &txdata,
        };
        let run = |fl: Flags| {
            verify_script(
                &script_sig,
                &spk,
                &witness,
                (branch.translate)(fl),
                &checker,
            )
        };

        let got = run(f).err().unwrap_or(ScriptError::Ok);
        if got != expected {
            rep.fail(format!("got {got}, expected {expected}: {label}"));
            continue;
        }
        let expect_ok = expected == ScriptError::Ok;
        for _ in 0..16 {
            let extra = rng.mask(universe & 0xffff);
            let combined = if expect_ok { f & !extra } else { f | extra };
            if combined & flags::CLEANSTACK != 0 && !combined & (flags::P2SH | flags::WITNESS) != 0
            {
                continue;
            }
            if combined & flags::WITNESS != 0 && combined & flags::P2SH == 0 {
                continue;
            }
            if run(combined).is_ok() != expect_ok {
                rep.fail(format!(
                    "flag variation {combined:#x} changed the result: {label}"
                ));
                break;
            }
        }
    }
    rep.finish();
}

// ---------------------------------------------------------------------------
// tx_valid.json / tx_invalid.json
// ---------------------------------------------------------------------------

struct TxCase {
    tx: Transaction,
    spent: Vec<TxOut>,
    label: String,
}

fn parse_tx_case(test: &[Value]) -> Result<TxCase, String> {
    let label = serde_json::to_string(test).unwrap();
    let mut spks: HashMap<OutPoint, (Vec<u8>, i64)> = HashMap::new();
    for input in test[0].as_array().unwrap() {
        let v = input.as_array().unwrap();
        let txid = Txid::from_str(v[0].as_str().unwrap()).unwrap();
        let vout = v[1].as_i64().unwrap() as i32 as u32;
        let spk = parse_asm(v[2].as_str().unwrap()).map_err(|e| format!("{label}: {e}"))?;
        let amount = if v.len() >= 4 {
            v[3].as_i64().unwrap()
        } else {
            0
        };
        spks.insert(OutPoint { txid, vout }, (spk, amount));
    }
    let tx: Transaction = deserialize(&hexd(test[1].as_str().unwrap()))
        .map_err(|e| format!("tx decode {e}: {label}"))?;
    let spent = tx
        .input
        .iter()
        .map(|i| {
            let (spk, amount) = spks.get(&i.previous_output).cloned().unwrap_or_default();
            TxOut {
                value: Amount::from_sat(amount as u64),
                script_pubkey: ScriptBuf::from_bytes(spk),
            }
        })
        .collect();
    Ok(TxCase { tx, spent, label })
}

/// Core's `CheckTxScripts`: true iff every input verifies.
fn tx_scripts_ok(case: &TxCase, txdata: &TxData, fl: Flags, branch: Branch) -> bool {
    let fl = (branch.translate)(fl);
    case.tx.input.iter().enumerate().all(|(n_in, input)| {
        let checker = Checker {
            tx: &case.tx,
            n_in,
            amount: case.spent[n_in].value.to_sat() as i64,
            txdata,
        };
        let witness: Vec<Vec<u8>> = input.witness.iter().map(|w| w.to_vec()).collect();
        verify_script(
            input.script_sig.as_bytes(),
            case.spent[n_in].script_pubkey.as_bytes(),
            &witness,
            fl,
            &checker,
        )
        .is_ok()
    })
}

fn exclude_individual_flags(f: Flags, universe: Flags) -> Vec<Flags> {
    let mut out: Vec<Flags> = vec![];
    for (_, flag) in universe_names(universe) {
        let g = trim_flags(f & !flag);
        if g != f && !out.contains(&g) {
            out.push(g);
        }
    }
    out
}

fn run_tx_valid(path: &str, branch: Branch) {
    let universe = branch.universe;
    let mut rep = Report::new(path);
    let mut rng = Rng(0x00c0_ffee_0000_0001);
    for test in load(path) {
        let test = test.as_array().unwrap();
        if !test[0].is_array() {
            continue;
        }
        rep.run += 1;
        let case = match parse_tx_case(test) {
            Ok(c) => c,
            Err(e) => {
                rep.fail(e);
                continue;
            }
        };
        if let Err(e) = check_transaction(&case.tx) {
            rep.fail(format!("CheckTransaction {e:?}: {}", case.label));
            continue;
        }
        let txdata = TxData::new(&case.tx, case.spent.clone());
        let Some(verify_flags) = branch.parse(test[2].as_str().unwrap()).unwrap() else {
            rep.skipped += 1;
            continue;
        };
        let all = universe & !verify_flags;
        if all != fill_flags(all) {
            rep.fail(format!("bad test flags: {}", case.label));
            continue;
        }
        if !tx_scripts_ok(&case, &txdata, all, branch) {
            rep.fail(format!("unexpectedly failed: {}", case.label));
            continue;
        }
        for (name, flag) in universe_names(universe) {
            if !tx_scripts_ok(
                &case,
                &txdata,
                trim_flags(universe & !(verify_flags | flag)),
                branch,
            ) {
                rep.fail(format!("failed with {name} unset: {}", case.label));
            }
            let r = trim_flags(universe & !(verify_flags | rng.mask(universe)));
            if !tx_scripts_ok(&case, &txdata, r, branch) {
                rep.fail(format!("failed with random flags {r:#x}: {}", case.label));
            }
        }
        for g in exclude_individual_flags(verify_flags, universe) {
            if tx_scripts_ok(&case, &txdata, universe & !g, branch) {
                rep.fail(format!(
                    "too many flags unset ({:#x}): {}",
                    universe & !g,
                    case.label
                ));
            }
        }
    }
    rep.finish();
}

fn run_tx_invalid(path: &str, branch: Branch) {
    let universe = branch.universe;
    let mut rep = Report::new(path);
    let mut rng = Rng(0x0bad_0000_0001);
    for test in load(path) {
        let test = test.as_array().unwrap();
        if !test[0].is_array() {
            continue;
        }
        rep.run += 1;
        let case = match parse_tx_case(test) {
            Ok(c) => c,
            Err(e) => {
                // Undecodable transactions are "BADTX" in Core as well.
                if test[2].as_str() != Some("BADTX") {
                    rep.fail(e);
                }
                continue;
            }
        };
        let flags_str = test[2].as_str().unwrap();
        if check_transaction(&case.tx).is_err() {
            if flags_str != "BADTX" {
                rep.fail(format!(
                    "CheckTransaction failed but not BADTX: {}",
                    case.label
                ));
            }
            continue;
        }
        if flags_str == "BADTX" {
            rep.fail(format!("expected BADTX: {}", case.label));
            continue;
        }
        let txdata = TxData::new(&case.tx, case.spent.clone());
        let Some(verify_flags) = branch.parse(flags_str).unwrap() else {
            rep.skipped += 1;
            continue;
        };
        if verify_flags != fill_flags(verify_flags) {
            rep.fail(format!("bad test flags: {}", case.label));
            continue;
        }
        if tx_scripts_ok(&case, &txdata, verify_flags, branch) {
            rep.fail(format!("unexpectedly passed: {}", case.label));
            continue;
        }
        for (name, flag) in universe_names(universe) {
            if tx_scripts_ok(&case, &txdata, fill_flags(verify_flags | flag), branch) {
                rep.fail(format!("passed with {name} set: {}", case.label));
            }
            let r = fill_flags(verify_flags | rng.mask(universe));
            if tx_scripts_ok(&case, &txdata, r, branch) {
                rep.fail(format!("passed with random flags {r:#x}: {}", case.label));
            }
        }
        for g in exclude_individual_flags(verify_flags, universe) {
            if !tx_scripts_ok(&case, &txdata, g, branch) {
                rep.fail(format!("too many flags set ({g:#x}): {}", case.label));
            }
        }
    }
    rep.finish();
}

// ---------------------------------------------------------------------------
// sighash.json and BIP-119 ctvhash.json
// ---------------------------------------------------------------------------

#[test]
fn core_sighash_vectors() {
    let mut rep = Report::new("sighash.json");
    for test in load("core-csfs/sighash.json") {
        let t = test.as_array().unwrap();
        if t.len() == 1 {
            continue;
        }
        rep.run += 1;
        let tx: Transaction = deserialize(&hexd(t[0].as_str().unwrap())).unwrap();
        if check_transaction(&tx).is_err() {
            rep.fail(format!("CheckTransaction: {test}"));
            continue;
        }
        let script = hexd(t[1].as_str().unwrap());
        let n_in = t[2].as_u64().unwrap() as usize;
        let hash_type = t[3].as_i64().unwrap() as i32;
        let mut got = legacy_sighash(&script, &tx, n_in, hash_type);
        got.reverse(); // uint256::GetHex prints reversed
        if hex::encode(got) != t[4].as_str().unwrap() {
            rep.fail(format!("{test}"));
        }
    }
    rep.finish();
}

#[test]
fn bip119_template_hash_vectors() {
    let mut rep = Report::new("bip119/ctvhash.json");
    for test in load("bip119/ctvhash.json") {
        let Some(obj) = test.as_object() else {
            continue;
        };
        let tx: Transaction = deserialize(&hexd(obj["hex_tx"].as_str().unwrap())).unwrap();
        let idx = obj["spend_index"].as_array().unwrap();
        let res = obj["result"].as_array().unwrap();
        assert_eq!(idx.len(), res.len());
        for (i, r) in idx.iter().zip(res) {
            rep.run += 1;
            let got = shorproof::ctv::template_hash(&tx, i.as_u64().unwrap() as u32);
            if hex::encode(got) != r.as_str().unwrap() {
                rep.fail(format!("index {i}: got {}, want {}", hex::encode(got), r));
            }
        }
    }
    rep.finish();
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

#[test]
fn core_ctv_branch_script_tests() {
    run_script_tests("core-ctv/script_tests.json", CTV_BRANCH);
}

#[test]
fn core_ctv_branch_tx_valid() {
    run_tx_valid("core-ctv/tx_valid.json", CTV_BRANCH);
}

#[test]
fn core_ctv_branch_tx_invalid() {
    run_tx_invalid("core-ctv/tx_invalid.json", CTV_BRANCH);
}

#[test]
fn inquisition_script_tests() {
    run_script_tests("inquisition/script_tests.json", INQUISITION_BRANCH);
}

#[test]
fn inquisition_tx_valid() {
    run_tx_valid("inquisition/tx_valid.json", INQUISITION_BRANCH);
}

#[test]
fn inquisition_tx_invalid() {
    run_tx_invalid("inquisition/tx_invalid.json", INQUISITION_BRANCH);
}

#[test]
fn core_csfs_branch_script_tests() {
    run_script_tests("core-csfs/script_tests.json", CSFS_BRANCH);
}

#[test]
fn core_csfs_branch_tx_valid() {
    run_tx_valid("core-csfs/tx_valid.json", CSFS_BRANCH);
}

#[test]
fn core_csfs_branch_tx_invalid() {
    run_tx_invalid("core-csfs/tx_invalid.json", CSFS_BRANCH);
}
