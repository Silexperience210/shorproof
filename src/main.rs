//! `shorproof` command line.
//!
//! ```text
//! shorproof ctv-hash <tx-hex> [input-index]
//! shorproof verify --tx <tx-hex> --spent <scriptpubkey-hex>:<sats> [--spent ...]
//!              [--config forks.toml] [--height N] [--policy]
//! shorproof flags [--config forks.toml] [--height N]
//! shorproof p2mr [--hrp bc|tb|bcrt] <leaf-script-hex>...
//! ```

#![allow(clippy::manual_is_multiple_of)]

use std::process::ExitCode;

use bitcoin::consensus::deserialize;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};

use shorproof::flags::{self, Flags};
use shorproof::forks::Config;

fn usage() -> ExitCode {
    eprintln!(
        "shorproof — Bitcoin script engine with BIP-119 (CTV) and BIP-348 (CSFS) as [forks] switches

USAGE:
  shorproof ctv-hash <tx-hex> [input-index]
  shorproof verify --tx <tx-hex> --spent <spk-hex>:<sats> [--spent ...] [--config FILE] [--height N] [--policy]
  shorproof flags [--config FILE] [--height N]
  shorproof p2mr [--hrp bc|tb|bcrt] <leaf-script-hex>...   (BIP-360 output from tapscript leaves)

Without --config, every fork is OFF (today's Bitcoin rules)."
    );
    ExitCode::from(2)
}

fn hexd(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("odd-length hex: {s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn hexe(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_tx(s: &str) -> Result<Transaction, String> {
    deserialize(&hexd(s)?).map_err(|e| format!("cannot decode transaction: {e}"))
}

struct Opts {
    tx: Option<String>,
    spent: Vec<TxOut>,
    config: Config,
    height: u32,
    policy: bool,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        tx: None,
        spent: vec![],
        config: Config::default(),
        height: u32::MAX,
        policy: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        match a.as_str() {
            "--tx" => o.tx = Some(val()?),
            "--spent" => {
                let v = val()?;
                let (spk, sats) = v
                    .rsplit_once(':')
                    .ok_or("--spent expects <spk-hex>:<sats>")?;
                let sats: u64 = sats.parse().map_err(|_| format!("bad amount {sats}"))?;
                o.spent.push(TxOut {
                    value: Amount::from_sat(sats),
                    script_pubkey: ScriptBuf::from_bytes(hexd(spk)?),
                });
            }
            "--config" => {
                let path = val()?;
                let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
                o.config = Config::from_toml(&text)?;
            }
            "--height" => o.height = val()?.parse().map_err(|_| "bad --height".to_string())?,
            "--policy" => o.policy = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(o)
}

fn flag_names(f: Flags) -> String {
    let names: Vec<&str> = flags::NAMES
        .iter()
        .filter(|(_, b)| f & b != 0)
        .map(|(n, _)| *n)
        .collect();
    names.join(",")
}

fn run(args: Vec<String>) -> Result<ExitCode, String> {
    let Some(cmd) = args.first() else {
        return Ok(usage());
    };
    match cmd.as_str() {
        "ctv-hash" => {
            let tx = parse_tx(args.get(1).ok_or("missing <tx-hex>")?)?;
            let idx: u32 = args
                .get(2)
                .map(|s| s.parse())
                .transpose()
                .map_err(|_| "bad index")?
                .unwrap_or(0);
            if idx as usize >= tx.input.len() {
                return Err(format!(
                    "input index {idx} out of range ({} inputs)",
                    tx.input.len()
                ));
            }
            let h = shorproof::ctv::template_hash(&tx, idx);
            println!("{}", hexe(&h));
            println!(
                "bare CTV scriptPubKey: {}",
                hexe(&shorproof::ctv::bare_ctv_script(&h))
            );
            Ok(ExitCode::SUCCESS)
        }
        "p2mr" => {
            let mut hrp = bitcoin::address::KnownHrp::Mainnet;
            let mut leaves = Vec::new();
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                if a == "--hrp" {
                    hrp = match it.next().map(String::as_str) {
                        Some("bc") => bitcoin::address::KnownHrp::Mainnet,
                        Some("tb") => bitcoin::address::KnownHrp::Testnets,
                        Some("bcrt") => bitcoin::address::KnownHrp::Regtest,
                        other => return Err(format!("unknown --hrp {other:?}")),
                    };
                } else {
                    leaves.push(shorproof::p2mr::Tree::leaf(hexd(a)?));
                }
            }
            let tree =
                shorproof::p2mr::Tree::balanced(leaves).ok_or("give at least one leaf script")?;
            let root = tree.hash();
            println!("merkle root:  {}", hexe(&root));
            println!("scriptPubKey: {}", hexe(&shorproof::p2mr::script_pubkey(&root)));
            println!("address:      {}", shorproof::p2mr::address(&root, hrp));
            for ((_, script), cb) in tree.leaves().iter().zip(tree.control_blocks()?) {
                println!("leaf {}\n  control block {}", hexe(script), hexe(&cb));
            }
            Ok(ExitCode::SUCCESS)
        }
        "flags" => {
            let o = parse_opts(&args[1..])?;
            println!(
                "consensus: {}",
                flag_names(o.config.consensus_flags(o.height))
            );
            println!("policy:    {}", flag_names(o.config.policy_flags(o.height)));
            Ok(ExitCode::SUCCESS)
        }
        "verify" => {
            let o = parse_opts(&args[1..])?;
            let tx = parse_tx(o.tx.as_deref().ok_or("missing --tx")?)?;
            if let Err(e) = shorproof::check_transaction(&tx) {
                println!("INVALID (CheckTransaction): {e:?}");
                return Ok(ExitCode::from(1));
            }
            let f = if o.policy {
                o.config.policy_flags(o.height)
            } else {
                o.config.consensus_flags(o.height)
            };
            match shorproof::verify_transaction(&tx, &o.spent, f) {
                Ok(()) => {
                    println!(
                        "OK ({} input(s), {})",
                        tx.input.len(),
                        if o.policy { "policy" } else { "consensus" }
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!("INVALID: {e}");
                    Ok(ExitCode::from(1))
                }
            }
        }
        _ => Ok(usage()),
    }
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
