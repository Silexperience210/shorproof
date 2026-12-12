//! `shorproof` command line.
//!
//! ```text
//! shorproof ctv-hash (<tx-hex> | --tx-file FILE) [input-index]
//! shorproof verify (--tx <tx-hex> | --tx-file FILE)
//!              (--spent <scriptpubkey-hex>:<sats> ... | --spent-file FILE)
//!              [--config forks.toml] [--height N] [--policy]
//! shorproof flags [--config forks.toml] [--height N]
//! shorproof p2mr [--hrp bc|tb|bcrt] [--leaves-file FILE] [c0:|c2:|c4:]<leaf-script-hex>...
//! shorproof shrincs-keygen --depth N [--balanced] [--seed <96-hex> | --seed-file FILE]
//!              [--key-out FILE] [--state FILE]
//! shorproof shrincs-sign --key KEYFILE --state FILE (--msg <hex> | --msg-file FILE)
//!              [--ctx <hex> | --ctx-file FILE]
//! shorproof ui [--listen 127.0.0.1:8521] [--data-dir DIR] [--token-file FILE]
//!              [--node-datadir DIR]
//! shorproof node [--connect HOST:PORT]... [--data-dir DIR] [--import FILE]...
//!              [--reverify] [--exit-when-synced] [--offline]
//! ```
//!
//! Large or secret inputs do not have to go on the command line (Linux caps
//! one argument at 128 KiB, and arguments show up in `ps`):
//!
//! * every `--…-file FILE` option reads FILE, or standard input when FILE is `-`;
//! * every hex value also accepts `@FILE` (or `@-` for standard input);
//! * hex read from a file may contain whitespace and newlines.
//!
//! Standard input can be used by only one option per invocation.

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
  shorproof ctv-hash (<tx-hex> | --tx-file FILE) [input-index]
  shorproof verify (--tx <tx-hex> | --tx-file FILE) (--spent <spk-hex>:<sats> ... | --spent-file FILE)
                   [--config FILE] [--height N] [--policy]
  shorproof flags [--config FILE] [--height N]
  shorproof p2mr [--hrp bc|tb|bcrt] [--leaves-file FILE] [c0:|c2:|c4:]<leaf-script-hex>...
                   (P2MR output; c2: PQC leaf, c4: SHRINCSnet ECC leaf)
  shorproof shrincs-keygen --depth N [--balanced] [--seed <96-hex> | --seed-file FILE]
                   [--key-out FILE] [--state FILE]  (EXPERIMENTAL post-quantum key)
  shorproof shrincs-sign --key KEYFILE --state FILE (--msg <hex> | --msg-file FILE)
                   [--ctx <hex> | --ctx-file FILE]  (signs, managing the state counter)

  shorproof ui [--listen 127.0.0.1:8521] [--data-dir DIR] [--token-file FILE]
                   [--node-datadir DIR]  (local web interface; --node-datadir lets it relay
                   a spend through a local SHRINCSnet node)
  shorproof node [--connect HOST:PORT]... [--data-dir DIR] [--import FILE]...
                   [--reverify] [--exit-when-synced] [--offline]
                   (validating SHRINCSnet node: downloads and checks every block;
                    default peer shrincsnet.com:38333, data in ~/.shorproof/shrincsnet;
                    --import reads blk*.dat files, e.g. from a SHRINCSnet Core node)

FILES AND STANDARD INPUT:
  Every --...-file option reads FILE, or standard input when FILE is '-'.
  Every hex value also accepts @FILE (or @- for standard input).
  Hex read from a file may span several lines. Only one option may read standard input.
  --spent-file: one <spk-hex>:<sats> per line, in input order; blank lines and # comments ignored.
  --leaves-file: one leaf per line, same syntax as the command line.
  Use files for transactions over ~64 kB (Linux caps one argument at 128 KiB)
  and for secrets (arguments are visible to other users in ps).

Without --config, every fork is OFF (today's Bitcoin rules)."
    );
    ExitCode::from(2)
}

/// Decodes hex. Errors never echo the input: it may be a secret (seed) or
/// megabytes long (transaction).
fn hexd(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("odd-length hex ({} characters)", s.len()));
    }
    let b = s.as_bytes();
    let nib = |i: usize| {
        (b[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex character at position {i}"))
    };
    (0..b.len())
        .step_by(2)
        .map(|i| Ok((nib(i)? << 4 | nib(i + 1)?) as u8))
        .collect()
}

static STDIN_TAKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Reads a whole file, or standard input when `path` is `-` (once per run).
fn read_source(path: &str) -> Result<String, String> {
    if path == "-" {
        if STDIN_TAKEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err("standard input ('-') can be used by only one option".into());
        }
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
            .map_err(|e| format!("standard input: {e}"))?;
        Ok(s)
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
    }
}

/// Hex read from a file or standard input: whitespace and newlines ignored.
fn hex_file(path: &str) -> Result<Vec<u8>, String> {
    let text: String = read_source(path)?
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if text.is_empty() {
        return Err(format!("{path}: no hex found"));
    }
    hexd(&text).map_err(|e| format!("{path}: {e}"))
}

/// A hex value from the command line: literal hex, or `@FILE` / `@-`.
fn hex_arg(v: &str) -> Result<Vec<u8>, String> {
    match v.strip_prefix('@') {
        Some(path) => hex_file(path),
        None => hexd(v),
    }
}

/// One `<spk-hex>:<sats>` spent output.
fn parse_spent(v: &str) -> Result<TxOut, String> {
    let (spk, sats) = v
        .rsplit_once(':')
        .ok_or("spent outputs are written <spk-hex>:<sats>")?;
    let sats: u64 = sats
        .trim()
        .parse()
        .map_err(|_| format!("bad amount {sats}"))?;
    Ok(TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::from_bytes(hex_arg(spk.trim())?),
    })
}

/// Lines of a list file, without blank lines and `#` comments, numbered from 1.
fn list_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.split('#').next().unwrap_or("").trim()))
        .filter(|(_, l)| !l.is_empty())
}

fn hexe(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_tx(bytes: &[u8]) -> Result<Transaction, String> {
    deserialize(bytes).map_err(|e| format!("cannot decode transaction: {e}"))
}

struct Opts {
    tx: Option<Vec<u8>>,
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
            "--tx" | "--tx-file" => {
                if o.tx.is_some() {
                    return Err("give the transaction once (--tx or --tx-file)".into());
                }
                let v = val()?;
                o.tx = Some(if a == "--tx" {
                    hex_arg(&v)?
                } else {
                    hex_file(&v)?
                });
            }
            "--spent" => o
                .spent
                .push(parse_spent(&val()?).map_err(|e| format!("--spent: {e}"))?),
            "--spent-file" => {
                let path = val()?;
                let text = read_source(&path)?;
                for (n, line) in list_lines(&text) {
                    o.spent
                        .push(parse_spent(line).map_err(|e| format!("{path}:{n}: {e}"))?);
                }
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
            let (mut tx, mut idx) = (None, None::<u32>);
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                if a == "--tx-file" {
                    let path = it.next().ok_or("--tx-file needs a file")?;
                    tx = Some(hex_file(path)?);
                } else if tx.is_none() {
                    tx = Some(hex_arg(a)?);
                } else if idx.is_none() {
                    idx = Some(a.parse().map_err(|_| format!("bad input index {a}"))?);
                } else {
                    return Err(format!("unexpected argument {a}"));
                }
            }
            let tx = parse_tx(&tx.ok_or("missing <tx-hex> (or --tx-file FILE)")?)?;
            let idx = idx.unwrap_or(0);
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
            // `[c0:|c2:|c4:]<hex or @FILE>` -> one leaf of the tree.
            let leaf = |a: &str| -> Result<_, String> {
                Ok(if let Some(h) = a.strip_prefix("c2:") {
                    shorproof::p2mr::Tree::leaf_with_version(
                        shorproof::interpreter::TAPROOT_LEAF_CHECKSIGMUX,
                        hex_arg(h)?,
                    )
                } else if let Some(h) = a.strip_prefix("c4:") {
                    shorproof::p2mr::Tree::leaf_with_version(
                        shorproof::interpreter::P2MR_LEAF_ECC,
                        hex_arg(h)?,
                    )
                } else {
                    shorproof::p2mr::Tree::leaf(hex_arg(a.strip_prefix("c0:").unwrap_or(a))?)
                })
            };
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                if a == "--hrp" {
                    hrp = match it.next().map(String::as_str) {
                        Some("bc") => bitcoin::address::KnownHrp::Mainnet,
                        Some("tb") => bitcoin::address::KnownHrp::Testnets,
                        Some("bcrt") => bitcoin::address::KnownHrp::Regtest,
                        other => return Err(format!("unknown --hrp {other:?}")),
                    };
                } else if a == "--leaves-file" {
                    let path = it.next().ok_or("--leaves-file needs a file")?;
                    let text = read_source(path)?;
                    for (n, line) in list_lines(&text) {
                        leaves.push(leaf(line).map_err(|e| format!("{path}:{n}: {e}"))?);
                    }
                } else {
                    leaves.push(leaf(a)?);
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
                    "--seed" => seed = Some(hex_arg(it.next().ok_or("--seed needs a value")?)?),
                    "--seed-file" => {
                        seed = Some(hex_file(it.next().ok_or("--seed-file needs a file")?)?)
                    }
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
                    "--msg" => msg = Some(hex_arg(v)?),
                    "--msg-file" => msg = Some(hex_file(v)?),
                    "--ctx" => ctx = hex_arg(v)?,
                    "--ctx-file" => ctx = hex_file(v)?,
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
            let msg = msg.ok_or("--msg <hex> (or --msg-file FILE) is required")?;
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
        "node" => run_node(&args[1..]),
        "flags" => {
            let o = parse_opts(&args[1..])?;
            println!(
                "consensus: {}",
                flag_names(o.config.consensus_flags(o.height))
            );
            println!("policy:    {}", flag_names(o.config.policy_flags(o.height)));
            for w in o.config.warnings(o.height) {
                eprintln!("warning: {w}");
            }
            Ok(ExitCode::SUCCESS)
        }
        "verify" => {
            let o = parse_opts(&args[1..])?;
            let tx = parse_tx(o.tx.as_deref().ok_or("missing --tx (or --tx-file FILE)")?)?;
            if let Err(e) = shorproof::check_transaction(&tx) {
                println!("INVALID (CheckTransaction): {e:?}");
                return Ok(ExitCode::from(1));
            }
            if o.policy && o.config.forks.shrincsnet {
                // SHRINCSnet's relay rules (standardness), then its policy flags.
                let p2mr = o.height >= o.config.activation.shrincsnet;
                return Ok(match shorproof::policy::check(&tx, &o.spent, p2mr, false) {
                    Ok(()) => {
                        println!("OK ({} input(s), SHRINCSnet relay policy)", tx.input.len());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        println!("NON-STANDARD: {e}");
                        ExitCode::from(1)
                    }
                });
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

fn run_node(args: &[String]) -> Result<ExitCode, String> {
    use std::path::PathBuf;
    let mut cfg = shorproof::node::Config {
        params: shorproof::chain::Params::shrincsnet(),
        data_dir: None,
        peers: Vec::new(),
        import: Vec::new(),
        reverify: false,
        exit_when_synced: false,
        offline: false,
    };
    let mut it = args.iter();
    let mut data_dir = None;
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--connect" => cfg.peers.push(val()?),
            "--data-dir" => data_dir = Some(PathBuf::from(val()?)),
            "--import" => cfg.import.push(PathBuf::from(val()?)),
            "--reverify" => cfg.reverify = true,
            "--exit-when-synced" => cfg.exit_when_synced = true,
            "--offline" => cfg.offline = true,
            _ => return Err(format!("unknown option {a}")),
        }
    }
    let dir = match data_dir {
        Some(d) => d,
        None => {
            let home = std::env::var_os("HOME").ok_or("set --data-dir (no HOME)")?;
            PathBuf::from(home).join(".shorproof").join("shrincsnet")
        }
    };
    cfg.data_dir = Some(dir);
    println!(
        "shorproof node: {} (test network only), data in {}",
        cfg.params.name,
        cfg.data_dir.as_ref().unwrap().display()
    );
    let s = shorproof::node::run(cfg)?;
    println!(
        "height {} tip {}; Tripwire {}",
        s.height,
        s.tip,
        match s.tripwire {
            Some((h, b)) => format!("TRIPPED at height {h} by {b}"),
            None => "not tripped".into(),
        }
    );
    Ok(if s.rejected.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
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
