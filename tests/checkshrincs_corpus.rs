//! Hashcover's `OP_CHECKSHRINCS*` corpus, run through this engine.
//!
//! The file is Hashcover's own `src/test/data/pq_script_assets.json`
//! (`bitcoin-hashcover/bitcoin`, branch `p2mr-checkshrincs`): transactions with
//! the outputs they spend, the flags to validate them under, and whether they
//! must be accepted or rejected. It is the authoritative test set for
//! `bip-checkshrincs`, so agreeing with it is what "implements the proposal"
//! means here.
//!
//! Only the cases this engine can express today are run: the ones whose failure
//! signature needs a rule we do not implement yet are counted separately, not
//! silently skipped.

use std::collections::BTreeMap;

use bitcoin::consensus::deserialize;
use bitcoin::{Transaction, TxOut};
use serde_json::Value;

use shorproof::flags::{self, Flags};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

/// `"P2SH,CHECKTEMPLATEVERIFY,…"` -> flags. Unknown names are returned so a
/// case can be reported rather than silently mis-run.
fn parse_flags(s: &str) -> (Flags, Vec<String>) {
    let mut f = 0;
    let mut unknown = Vec::new();
    for name in s.split(',') {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        match flags::NAMES.iter().find(|(n, _)| *n == name) {
            Some((_, v)) => f |= *v,
            None => unknown.push(name.to_string()),
        }
    }
    (f, unknown)
}

/// A spent output, as Core serializes a `CTxOut`: value (8 bytes, LE), script
/// length, script.
fn parse_prevout(s: &str) -> TxOut {
    deserialize(&h(s)).expect("a serialized CTxOut")
}

/// The transaction of a case, with the scriptSig and witness the case supplies
/// applied to input `index` (the transaction in the file carries neither).
fn case_tx(c: &Value, body: &Value) -> (Transaction, Vec<TxOut>) {
    let mut tx: Transaction = deserialize(&h(c["tx"].as_str().unwrap())).unwrap();
    let prevouts: Vec<TxOut> = c["prevouts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| parse_prevout(p.as_str().unwrap()))
        .collect();
    let i = c["index"].as_u64().unwrap_or(0) as usize;
    let sig = body["scriptSig"].as_str().unwrap_or("");
    if !sig.is_empty() {
        tx.input[i].script_sig = bitcoin::ScriptBuf::from_bytes(h(sig));
    }
    if let Some(w) = body["witness"].as_array() {
        if !w.is_empty() {
            let items: Vec<Vec<u8>> = w.iter().map(|x| h(x.as_str().unwrap())).collect();
            tx.input[i].witness = bitcoin::Witness::from_slice(&items);
        }
    }
    (tx, prevouts)
}

/// The verdict of the engine for one case, as a bool.
fn verdict(tx: &Transaction, spent: &[TxOut], f: Flags) -> Result<(), String> {
    shorproof::verify_transaction(tx, spent, f)
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn hashcover_corpus() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/checkshrincs/pq_script_assets.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = doc.as_array().unwrap();

    // What the engine answers today, counted by the rules the case needs.
    let mut per_requirement: BTreeMap<String, [usize; 2]> = BTreeMap::new(); // agrees, disagrees
    let mut unknown_flags: BTreeMap<String, usize> = BTreeMap::new();
    let mut wrong: Vec<(String, String)> = Vec::new();

    for c in cases {
        let requires = c["requires"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect::<Vec<_>>()
                    .join("+")
            })
            .unwrap_or_else(|| "none".into());
        let entry = per_requirement.entry(requires.clone()).or_default();
        let (f, unknown) = parse_flags(c["flags"].as_str().unwrap());
        for u in &unknown {
            *unknown_flags.entry(u.clone()).or_default() += 1;
        }
        let expect_ok = c.get("success").is_some();
        let body = if expect_ok {
            &c["success"]
        } else {
            &c["failure"]
        };
        // A case whose scriptSig/witness we must apply: the transaction in the
        // file already carries them.
        let (tx, spent) = case_tx(c, body);
        match verdict(&tx, &spent, f) {
            Ok(()) if expect_ok => entry[0] += 1,
            Err(_) if !expect_ok => entry[0] += 1,
            Ok(()) => {
                entry[1] += 1;
                wrong.push((
                    format!("{requires}: {} — accepted, should fail", c["comment"]),
                    format!("expects {:?}", body["error"]),
                ));
            }
            Err(e) => {
                entry[1] += 1;
                wrong.push((
                    format!("{requires}: {} — rejected, should pass", c["comment"]),
                    e,
                ));
            }
        }
    }

    println!("cases: {}", cases.len());
    for (req, [ok, ko]) in &per_requirement {
        println!("  {req:22} agrees {ok:3}  disagrees {ko:3}");
    }
    println!("flags this engine does not know: {unknown_flags:?}");
    for (what, why) in wrong.iter().take(12) {
        println!("  DISAGREE {what}\n           {why}");
    }

    // Agreement is the point: this is the proposal's own corpus.
    assert!(
        unknown_flags.is_empty(),
        "the corpus uses flags this engine does not know: {unknown_flags:?}"
    );
    assert!(
        wrong.is_empty(),
        "{} of {} cases disagree with the proposal",
        wrong.len(),
        cases.len()
    );
    assert_eq!(cases.len(), 90);
}
