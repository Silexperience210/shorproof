//! `shorproof` command line.
//!
//! ```text
//! shorproof ctv-hash <tx-hex> [input-index]
//! shorproof verify --tx <tx-hex> --spent <scriptpubkey-hex>:<sats> [--spent ...]
//!              [--config forks.toml] [--height N] [--policy]
//! shorproof flags [--config forks.toml] [--height N]
//! shorproof p2mr [--hrp bc|tb|bcrt] [c0:|c2:|c4:]<leaf-script-hex>...
//! shorproof shrincs-keygen --depth N [--balanced] [--seed <96-hex>] [--key-out FILE] [--state FILE]
//! shorproof shrincs-sign --key KEYFILE --state FILE --msg <hex> [--ctx <hex>]
//! shorproof ui [--listen 127.0.0.1:8521] [--data-dir DIR]
//! ```

#![allow(clippy::manual_is_multiple_of)]

use std::process::ExitCode;

mod ui;

use bitcoin::consensus::deserialize;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};

use shorproof::flags::{self, Flags};
use shorproof::forks::Config;

fn usage() -> ExitCode {
    eprintln!(
        "shorproof — Bitcoin script engine with quantum protection (P2MR, SHRINCS, P-521,
CHECKSIGMUX and SHRINCSnet dialects), CTV and CSFS, every soft fork behind a [forks] switch

USAGE:
  shorproof ctv-hash <tx-hex> [input-index]
  shorproof verify --tx <tx-hex> --spent <spk-hex>:<sats> [--spent ...] [--config FILE] [--height N] [--policy]
  shorproof flags [--config FILE] [--height N]
  shorproof p2mr [--hrp bc|tb|bcrt] [c0:|c2:|c4:]<leaf-script-hex>...   (P2MR output; c2: PQC leaf, c4: SHRINCSnet ECC leaf)
  shorproof shrincs-keygen --depth N [--balanced] [--seed <96-hex>] [--key-out FILE] [--state FILE]  (EXPERIMENTAL post-quantum key)
  shorproof shrincs-sign --key KEYFILE --state FILE --msg <hex> [--ctx <hex>]  (signs, managing the state counter)
  shorproof ui [--listen 127.0.0.1:8521] [--data-dir DIR]  (local web interface in your browser)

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
                } else if let Some(h) = a.strip_prefix("c2:") {
                    leaves.push(shorproof::p2mr::Tree::leaf_with_version(
                        shorproof::interpreter::TAPROOT_LEAF_CHECKSIGMUX,
                        hexd(h)?,
                    ));
                } else if let Some(h) = a.strip_prefix("c4:") {
                    leaves.push(shorproof::p2mr::Tree::leaf_with_version(
                        shorproof::interpreter::P2MR_LEAF_ECC,
                        hexd(h)?,
                    ));
                } else {
                    leaves.push(shorproof::p2mr::Tree::leaf(hexd(
                        a.strip_prefix("c0:").unwrap_or(a),
                    )?));
                }
            }
            let tree =
                shorproof::p2mr::Tree::balanced(leaves).ok_or("give at least one leaf script")?;
            let root = tree.hash();
            println!("merkle root:  {}", hexe(&root));
            println!(
                "scriptPubKey: {}",
                hexe(&shorproof::p2mr::script_pubkey(&root))
            );
            println!("address:      {}", shorproof::p2mr::address(&root, hrp));
            for ((version, script), cb) in tree.leaves().iter().zip(tree.control_blocks()?) {
                println!(
                    "leaf {version:#04x} {}\n  control block {}",
                    hexe(script),
                    hexe(&cb)
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        "shrincs-keygen" => {
            use shorproof::shrincs;
            let (mut depth, mut balanced, mut seed, mut state, mut key_out) =
                (None, false, None, None, None::<String>);
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--depth" => depth = it.next().and_then(|d| d.parse::<u8>().ok()),
                    "--balanced" => balanced = true,
                    "--seed" => seed = Some(hexd(it.next().ok_or("--seed needs a value")?)?),
                    "--state" => state = Some(it.next().ok_or("--state needs a file")?.clone()),
                    "--key-out" => {
                        key_out = Some(it.next().ok_or("--key-out needs a file")?.clone())
                    }
                    other => return Err(format!("unknown argument {other}")),
                }
            }
            let depth =
                depth.ok_or("--depth N is required (1..=255, or 1..=64 with --balanced)")?;
            let seed: [u8; 48] = match seed {
                Some(s) => s
                    .try_into()
                    .map_err(|_| "--seed must be 48 bytes (96 hex characters)")?,
                None => {
                    use std::io::Read;
                    let mut b = [0u8; 48];
                    std::fs::File::open("/dev/urandom")
                        .and_then(|mut f| f.read_exact(&mut b))
                        .map_err(|e| format!("no system randomness ({e}); pass --seed"))?;
                    b
                }
            };
            let shape = if balanced {
                shrincs::FXMSS_SHAPE_BALANCED
            } else {
                shrincs::FXMSS_SHAPE_UNBALANCED
            };
            let (sk, pk) =
                shrincs::keygen(&seed, [shape, depth]).map_err(|e| format!("keygen: {e:?}"))?;
            let mut mux_key = vec![shorproof::interpreter::MUX_FLAG_SHRINCS];
            mux_key.extend_from_slice(&pk);
            let mut leaf = Vec::new();
            shorproof::script::push_data(&mut leaf, &mux_key);
            leaf.push(shorproof::opcodes::OP_CHECKSIG);
            let leaves = if balanced {
                1u128 << depth
            } else {
                depth as u128 + 1
            };
            match &key_out {
                Some(path) => {
                    // Owner-only file, created fresh (never overwrites a key).
                    let mut o = std::fs::OpenOptions::new();
                    o.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        o.mode(0o600);
                    }
                    let mut f = o.open(path).map_err(|e| format!("{path}: {e}"))?;
                    std::io::Write::write_all(&mut f, format!("{}\n", hexe(&sk)).as_bytes())
                        .map_err(|e| format!("{path}: {e}"))?;
                    println!("secret key:     written to {path} (mode 600; not shown)");
                }
                None => println!("secret key:     {}", hexe(&sk)),
            }
            println!("public key:     {}", hexe(&pk));
            println!("mux public key: {}  (flag 0x01 = SHRINCS)", hexe(&mux_key));
            println!("c2 leaf:        c2:{}", hexe(&leaf));
            println!(
                "stateful signatures: {leaves} (state counter 0..{}), then stateless",
                leaves - 1
            );
            if let Some(path) = state {
                shorproof::shrincs_signer::Signer::create(sk, &path)
                    .map_err(|e| format!("state file {path}: {e:?}"))?;
                println!("state file:     {path} (counter 0; never copy, back up or restore it)");
            }
            eprintln!(
                "WARNING: experimental, not audited. Never reuse a state counter. Regtest/signet only."
            );
            Ok(ExitCode::SUCCESS)
        }
        "shrincs-sign" => {
            use shorproof::shrincs_signer::{Signer, State};
            let (mut key, mut state, mut msg, mut ctx) = (None, None, None, Vec::new());
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                let v = it.next().ok_or(format!("{a} needs a value"))?;
                match a.as_str() {
                    "--key" => key = Some(v.clone()),
                    "--state" => state = Some(v.clone()),
                    "--msg" => msg = Some(hexd(v)?),
                    "--ctx" => ctx = hexd(v)?,
                    other => return Err(format!("unknown argument {other}")),
                }
            }
            // The secret key is read from a file, never from the command line
            // (which would leak it into shell history and process lists).
            let key = key.ok_or("--key KEYFILE (file holding the secret key hex) is required")?;
            let sk_hex = std::fs::read_to_string(&key).map_err(|e| format!("{key}: {e}"))?;
            let sk: [u8; shorproof::shrincs::SECKEY_SIZE] = hexd(sk_hex.trim())?
                .try_into()
                .map_err(|_| "the key file must hold an 82-byte secret key in hex")?;
            let state = state.ok_or("--state FILE is required")?;
            let msg = msg.ok_or("--msg <hex> is required")?;
            let mut signer = Signer::open(sk, &state).map_err(|e| format!("{e:?}"))?;
            let mode = match signer.state() {
                State::Next(n) => format!("stateful, counter {n}"),
                State::Exhausted => "stateless (all stateful leaves used)".into(),
                State::Unavailable => {
                    "stateless (no trustworthy state file: stateful signing refused)".into()
                }
            };
            let sig = signer.sign(&msg, &ctx).map_err(|e| format!("{e:?}"))?;
            println!("{}", hexe(&sig));
            eprintln!("{} bytes, {mode}", sig.len());
            Ok(ExitCode::SUCCESS)
        }
        "ui" => ui::run(&args[1..]),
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
