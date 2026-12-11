//! The `shorproof` command line: every input can come from a file or from
//! standard input, so large transactions and secrets stay off the command line.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use bitcoin::absolute::LockTime;
use bitcoin::consensus::serialize;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_shorproof");

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("shorproof-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut c = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut si = c.stdin.take().unwrap();
        if let Some(data) = stdin {
            si.write_all(data).unwrap();
        }
    }
    c.wait_with_output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn write(p: &Path, s: &str) -> String {
    std::fs::write(p, s).unwrap();
    p.to_str().unwrap().to_string()
}

fn hexe(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A valid transaction far larger than Linux's 128 KiB per-argument limit:
/// it spends a bare OP_TRUE output into a 200 kB OP_RETURN.
fn big_tx() -> String {
    let mut data = vec![0x6a, 0x4e]; // OP_RETURN OP_PUSHDATA4
    data.extend_from_slice(&200_000u32.to_le_bytes());
    data.extend(std::iter::repeat_n(0xab, 200_000));
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: "11".repeat(32).parse().unwrap(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(data),
        }],
    };
    hexe(&serialize(&tx))
}

#[test]
fn large_transaction_from_file_stdin_and_at_file() {
    let d = dir("big");
    let hex = big_tx();
    assert!(
        hex.len() > 256 * 1024,
        "the test needs a tx over 128 KiB of hex"
    );
    // Hex in a file may be wrapped over several lines.
    let wrapped: String = hex
        .as_bytes()
        .chunks(76)
        .map(|c| format!("{}\n", std::str::from_utf8(c).unwrap()))
        .collect();
    let f = write(&d.join("tx.hex"), &wrapped);

    let o = run(&["verify", "--tx-file", &f, "--spent", "51:1000"], None);
    assert!(o.status.success(), "{}{}", out(&o), err(&o));
    assert!(
        out(&o).starts_with("OK (1 input(s), consensus)"),
        "{}",
        out(&o)
    );

    let o = run(
        &["verify", "--tx", &format!("@{f}"), "--spent", "51:1000"],
        None,
    );
    assert!(o.status.success(), "{}{}", out(&o), err(&o));

    let o = run(
        &["verify", "--tx-file", "-", "--spent", "51:1000"],
        Some(hex.as_bytes()),
    );
    assert!(o.status.success(), "{}{}", out(&o), err(&o));

    // Same transaction, wrong spent script: still decoded, now invalid.
    let o = run(&["verify", "--tx-file", &f, "--spent", "00:1000"], None);
    assert_eq!(o.status.code(), Some(1), "{}{}", out(&o), err(&o));
    assert!(out(&o).starts_with("INVALID"), "{}", out(&o));
}

#[test]
fn mined_shrincsnet_spends_with_spent_file() {
    let d = dir("mined");
    let cfg = write(
        &d.join("forks.toml"),
        "[forks]\nbip360 = true\nshrincsnet = true\n",
    );
    let path = format!(
        "{}/tests/data/shrincsnet/mined_sample.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for t in doc["txs"].as_array().unwrap().iter().take(4) {
        let tx = t["tx"].as_str().unwrap();
        let txf = write(&d.join("tx.hex"), tx);
        let mut spent = String::from("# spent outputs, in input order\n\n");
        for p in t["prevouts"].as_array().unwrap() {
            spent += &format!("{}:{}   # input\n", p["spk"].as_str().unwrap(), p["value"]);
        }
        let sf = write(&d.join("spent.txt"), &spent);
        let ok = run(
            &[
                "verify",
                "--tx-file",
                &txf,
                "--spent-file",
                &sf,
                "--config",
                &cfg,
            ],
            None,
        );
        assert!(
            ok.status.success(),
            "{}: {}{}",
            t["txid"],
            out(&ok),
            err(&ok)
        );

        // Spent file from standard input, transaction from a file.
        let ok = run(
            &[
                "verify",
                "--tx-file",
                &txf,
                "--spent-file",
                "-",
                "--config",
                &cfg,
            ],
            Some(spent.as_bytes()),
        );
        assert!(ok.status.success(), "{}{}", out(&ok), err(&ok));

        // One amount changed: the sighash commits to it, so the spend fails.
        let first = t["prevouts"][0]["value"].as_u64().unwrap();
        let bad = spent.replacen(&format!(":{first} "), &format!(":{} ", first + 1), 1);
        assert_ne!(bad, spent);
        let bf = write(&d.join("bad.txt"), &bad);
        let ko = run(
            &[
                "verify",
                "--tx-file",
                &txf,
                "--spent-file",
                &bf,
                "--config",
                &cfg,
            ],
            None,
        );
        assert_eq!(ko.status.code(), Some(1), "{}{}", out(&ko), err(&ko));
    }
}

#[test]
fn input_errors_are_reported_without_echoing_the_input() {
    let d = dir("errors");
    let sf = write(&d.join("spent.txt"), "51:1000\nnot-a-spent-output\n");
    let o = run(&["verify", "--tx", "00", "--spent-file", &sf], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("spent.txt:2:"), "{}", err(&o));

    // Standard input can feed only one option.
    let o = run(
        &["verify", "--tx-file", "-", "--spent-file", "-"],
        Some(b"00"),
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("only one option"), "{}", err(&o));

    // Transaction given twice.
    let o = run(&["verify", "--tx", "00", "--tx-file", &sf], None);
    assert_eq!(o.status.code(), Some(2));

    // A bad seed is never printed back (it is meant to be secret).
    let secret = "zz".repeat(48);
    let kf = write(&d.join("seed.hex"), &secret);
    let o = run(
        &["shrincs-keygen", "--depth", "2", "--seed-file", &kf],
        None,
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(!err(&o).contains(&secret[..10]), "{}", err(&o));
    let o = run(&["shrincs-keygen", "--depth", "2", "--seed", &secret], None);
    assert!(!err(&o).contains(&secret[..10]), "{}", err(&o));
}

#[test]
fn ctv_hash_from_file() {
    let d = dir("ctv");
    let path = format!(
        "{}/tests/data/shrincsnet/mined_sample.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let tx = doc["txs"][0]["tx"].as_str().unwrap();
    let f = write(&d.join("tx.hex"), &format!("{tx}\n"));
    let a = run(&["ctv-hash", tx, "0"], None);
    let b = run(&["ctv-hash", "--tx-file", &f, "0"], None);
    let c = run(&["ctv-hash", &format!("@{f}")], None);
    let s = run(&["ctv-hash", "--tx-file", "-"], Some(tx.as_bytes()));
    assert!(a.status.success(), "{}", err(&a));
    assert_eq!(out(&a), out(&b));
    assert_eq!(out(&a), out(&c));
    assert_eq!(out(&a), out(&s));
    let o = run(&["ctv-hash", "--tx-file", &f, "99"], None);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn p2mr_leaves_from_file() {
    let d = dir("p2mr");
    let (l1, l2, l3) = ("c2:51", "c4:5151", "c0:515151");
    let f = write(
        &d.join("leaves.txt"),
        &format!("# PQC leaf\n{l1}\n\n{l2}  # ECC leaf\n{l3}\n"),
    );
    let lf = write(&d.join("leaf.hex"), "51 51\n51\n");
    let a = run(&["p2mr", "--hrp", "tb", l1, l2, l3], None);
    let b = run(&["p2mr", "--hrp", "tb", "--leaves-file", &f], None);
    let c = run(&["p2mr", "--hrp", "tb", l1, l2, &format!("c0:@{lf}")], None);
    assert!(a.status.success(), "{}", err(&a));
    assert_eq!(out(&a), out(&b));
    assert_eq!(out(&a), out(&c));
}

#[test]
fn shrincs_seed_and_message_from_files() {
    let d = dir("shrincs");
    let seed = "07".repeat(48);
    let sf = write(
        &d.join("seed.hex"),
        &format!("{}\n{}\n", &seed[..48], &seed[48..]),
    );
    let a = run(&["shrincs-keygen", "--depth", "2", "--seed", &seed], None);
    let b = run(
        &["shrincs-keygen", "--depth", "2", "--seed-file", &sf],
        None,
    );
    let c = run(
        &["shrincs-keygen", "--depth", "2", "--seed-file", "-"],
        Some(seed.as_bytes()),
    );
    assert!(a.status.success(), "{}", err(&a));
    assert_eq!(out(&a), out(&b));
    assert_eq!(out(&a), out(&c));

    // Two identical keys with fresh states: the same message, given inline or
    // from a file, signs to the same bytes at counter 0.
    let msg = "42".repeat(32);
    let mf = write(&d.join("msg.hex"), &format!("{msg}\n"));
    let mut sigs = Vec::new();
    for (i, how) in ["inline", "file", "stdin"].iter().enumerate() {
        let key = d.join(format!("k{i}.key"));
        let state = d.join(format!("k{i}.state"));
        let (key, state) = (key.to_str().unwrap(), state.to_str().unwrap());
        let k = run(
            &[
                "shrincs-keygen",
                "--depth",
                "2",
                "--seed-file",
                &sf,
                "--key-out",
                key,
                "--state",
                state,
            ],
            None,
        );
        assert!(k.status.success(), "{}", err(&k));
        let base = ["shrincs-sign", "--key", key, "--state", state];
        let s = match *how {
            "inline" => run(&[&base[..], &["--msg", &msg]].concat(), None),
            "file" => run(&[&base[..], &["--msg-file", &mf]].concat(), None),
            _ => run(
                &[&base[..], &["--msg-file", "-"]].concat(),
                Some(msg.as_bytes()),
            ),
        };
        assert!(s.status.success(), "{how}: {}", err(&s));
        assert!(err(&s).contains("stateful, counter 0"), "{}", err(&s));
        sigs.push(out(&s));
    }
    assert_eq!(sigs[0], sigs[1]);
    assert_eq!(sigs[0], sigs[2]);
}
