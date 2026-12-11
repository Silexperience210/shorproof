//! `shorproof ui`: a local web interface.
//!
//! A tiny HTTP/1.1 server on top of `std::net`, serving one embedded page
//! and a JSON API. It listens on 127.0.0.1 by default. Every API call must
//! carry the random token printed at start-up (header `X-Shorproof-Token`),
//! so another web page open in the same browser cannot use the API. Keys
//! live in `<data-dir>/keys/` as owner-only files; nothing leaves the
//! machine. Test networks only.
//!
//! `--token-file FILE` keeps the same token across restarts (for a service):
//! the token is read from FILE, or generated and written there (mode 600) on
//! first start. In that mode the token is printed only to a terminal, never
//! to a log.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::consensus::deserialize;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use serde_json::{Value, json};
use shorproof::flags::{self, Flags};
use shorproof::forks::Config;
use shorproof::p2mr::{self, Tree};
use shorproof::shrincs;
use shorproof::shrincs_signer::{Signer, State as SignerState, last_counter};

const PAGE: &str = include_str!("index.html");
const MAX_BODY: usize = 8 * 1024 * 1024;
/// Balanced trees cost 2^depth key generations: keep the UI responsive.
const MAX_BALANCED_DEPTH: u8 = 16;

/// Built-in rule sets offered by the interface.
const PRESETS: [(&str, &str); 5] = [
    ("bitcoin", ""),
    ("shrincsnet", "[forks]\nbip360 = true\nshrincsnet = true\n"),
    (
        "shrincsnet_csfs_pq",
        "[forks]\nbip360 = true\nshrincsnet = true\ncsfs_pq = true\n",
    ),
    (
        "checksigmux",
        "[forks]\nbip360 = true\nchecksigmux = true\nshrincs = true\n",
    ),
    ("covenants", "[forks]\nbip119 = true\nbip348 = true\n"),
];

struct Ui {
    /// Data folder of a local SHRINCSnet node, whose RPC relays the spends built here.
    node_datadir: Option<PathBuf>,
    token: String,
    keys_dir: PathBuf,
}

fn hexe(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hexd(s: &str) -> Result<Vec<u8>, String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    // Non-ASCII input would make the byte slicing below split a character
    // and panic the request thread.
    if !s.is_ascii() {
        return Err("hex must contain only 0-9 and a-f".into());
    }
    if s.len() % 2 != 0 {
        return Err("hex must have an even number of digits".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| format!("invalid hex near position {i}"))
        })
        .collect()
}

/// Token kept in a file across restarts: read it, or create the file (owner-only)
/// with a fresh random token. Refuses a file other users can read.
fn file_token(path: &Path) -> Result<String, String> {
    let shown = path.display();
    match std::fs::read_to_string(path) {
        Ok(text) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(path)
                    .map_err(|e| format!("{shown}: {e}"))?
                    .permissions()
                    .mode();
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "{shown}: other users can read this token file (mode {:o}); run chmod 600 on it",
                        mode & 0o777
                    ));
                }
            }
            let t = text.trim();
            if t.len() < 32 || t.len() > 128 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "{shown}: the token must be 32 to 128 hex characters (delete the file to get a new one)"
                ));
            }
            Ok(t.to_ascii_lowercase())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let t = random_token()?;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(path).map_err(|e| format!("{shown}: {e}"))?;
            f.write_all(format!("{t}\n").as_bytes())
                .map_err(|e| format!("{shown}: {e}"))?;
            Ok(t)
        }
        Err(e) => Err(format!("{shown}: {e}")),
    }
}

fn random_token() -> Result<String, String> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("no system randomness for the access token: {e}"))?;
    Ok(hexe(&b))
}

fn flag_names(f: Flags) -> Vec<&'static str> {
    flags::NAMES
        .iter()
        .filter(|(_, b)| f & b != 0)
        .map(|(n, _)| *n)
        .collect()
}

/// Constant-time comparison of the access token.
fn token_ok(given: &str, expected: &str) -> bool {
    given.len() == expected.len()
        && given
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |a, (x, y)| a | (x ^ y))
            == 0
}

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let mut listen = "127.0.0.1:8521".to_string();
    let mut data_dir: Option<PathBuf> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut node_datadir: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--listen" => listen = it.next().ok_or("--listen needs ADDRESS:PORT")?.clone(),
            "--data-dir" => {
                data_dir = Some(PathBuf::from(it.next().ok_or("--data-dir needs a folder")?))
            }
            "--node-datadir" => {
                node_datadir = Some(PathBuf::from(
                    it.next().ok_or("--node-datadir needs a folder")?,
                ))
            }
            "--token-file" => {
                token_file = Some(PathBuf::from(it.next().ok_or("--token-file needs a file")?))
            }
            other => {
                return Err(format!(
                    "unknown argument {other} (ui [--listen ADDR:PORT] [--data-dir DIR] [--token-file FILE] [--node-datadir DIR])"
                ));
            }
        }
    }
    let data_dir = match data_dir {
        Some(d) => d,
        None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set: pass --data-dir")?)
            .join(".shorproof"),
    };
    let keys_dir = data_dir.join("keys");
    std::fs::create_dir_all(&keys_dir).map_err(|e| format!("{}: {e}", keys_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700));
    }
    let listener =
        TcpListener::bind(&listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let ui = Arc::new(Ui {
        token: match &token_file {
            Some(p) => file_token(p)?,
            None => random_token()?,
        },
        keys_dir,
        node_datadir,
    });
    // Start-up messages ignore write errors: println! panics when nobody reads
    // stdout any more (`shorproof ui | head -1`, a test that read the link,
    // a closed log pipe), which would kill the server it is announcing.
    if !addr.ip().is_loopback() {
        let _ = writeln!(
            std::io::stderr(),
            "WARNING: listening on {addr}, reachable from other machines. Anyone with the URL below controls your test keys."
        );
    }
    let link = match &token_file {
        // A service's stdout ends up in a log: show the token only to a person.
        Some(p) if !std::io::IsTerminal::is_terminal(&std::io::stdout()) => {
            format!("http://{addr}/?t=<token in {}>", p.display())
        }
        _ => format!("http://{addr}/?t={}", ui.token),
    };
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "Shorproof UI: {link}")
        .and_then(|_| writeln!(out, "Keys folder: {}", ui.keys_dir.display()))
        .and_then(|_| {
            writeln!(
                out,
                "Open the link above in your browser. Ctrl+C to stop. TEST NETWORKS ONLY."
            )
        })
        .and_then(|_| out.flush());
    drop(out);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let ui = Arc::clone(&ui);
        std::thread::spawn(move || {
            let _ = handle(stream, &ui);
        });
    }
    Ok(ExitCode::SUCCESS)
}

struct Request {
    method: String,
    path: String,
    token: Option<String>,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream) -> Result<Request, String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    let mut r = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or("empty request")?.to_string();
    let path = parts.next().ok_or("no path")?.to_string();
    let (mut len, mut token, mut header_bytes) = (0usize, None, 0usize);
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h).map_err(|e| e.to_string())?;
        header_bytes += n;
        if n == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if header_bytes > 32 * 1024 {
            return Err("headers too large".into());
        }
        if let Some((k, v)) = h.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().map_err(|_| "bad Content-Length")?,
                "x-shorproof-token" => token = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    if len > MAX_BODY {
        return Err("request too large".into());
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(Request {
        method,
        path,
        token,
        body,
    })
}

fn respond(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         X-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; \
         style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)
}

fn handle(mut stream: TcpStream, ui: &Ui) -> std::io::Result<()> {
    let req = match read_request(&mut stream) {
        Ok(r) => r,
        Err(e) => return respond(&mut stream, "400 Bad Request", "text/plain", e.as_bytes()),
    };
    let route = req.path.split('?').next().unwrap_or("");
    if req.method == "GET" && (route == "/" || route == "/index.html") {
        return respond(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            PAGE.as_bytes(),
        );
    }
    let Some(name) = route.strip_prefix("/api/") else {
        return respond(&mut stream, "404 Not Found", "text/plain", b"not found");
    };
    if req.method != "POST" {
        return respond(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            b"POST only",
        );
    }
    if !req.token.as_deref().is_some_and(|t| token_ok(t, &ui.token)) {
        return respond(&mut stream, "403 Forbidden", "application/json", br#"{"error":"missing or wrong access token: open the link printed by `shorproof ui`"}"#);
    }
    let body: Value = if req.body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return respond(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    json!({"error": e.to_string()}).to_string().as_bytes(),
                );
            }
        }
    };
    let result = match name {
        "info" => api_info(ui),
        "keygen" => api_keygen(ui, &body),
        "sign" => api_sign(ui, &body),
        "address" => api_address(ui, &body),
        "verify" => api_verify(&body),
        "flags" => api_flags(&body),
        "spend" => api_spend(ui, &body),
        "broadcast" => api_broadcast(ui, &body),
        _ => Err("unknown API call".to_string()),
    };
    let (status, v) = match result {
        Ok(v) => ("200 OK", v),
        Err(e) => ("422 Unprocessable Entity", json!({ "error": e })),
    };
    respond(
        &mut stream,
        status,
        "application/json",
        v.to_string().as_bytes(),
    )
}

fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or(format!("missing field `{k}`"))
}

fn key_name(v: &Value) -> Result<String, String> {
    let n = str_field(v, "name")?.trim();
    if n.is_empty()
        || n.len() > 40
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("key names use 1 to 40 letters, digits, - or _".into());
    }
    Ok(n.to_string())
}

fn read_seckey(path: &Path) -> Result<[u8; shrincs::SECKEY_SIZE], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    hexd(text.trim())?
        .try_into()
        .map_err(|_| format!("{}: not an 82-byte SHRINCS secret key", path.display()))
}

/// Signer state as data; the page words it in the user's language.
fn state_json(s: SignerState, last: u64) -> Value {
    match s {
        SignerState::Next(n) => json!({"kind": "next", "next": n, "left": last - n + 1}),
        SignerState::Exhausted => json!({"kind": "exhausted"}),
        SignerState::Unavailable => json!({"kind": "unavailable"}),
    }
}

fn api_info(ui: &Ui) -> Result<Value, String> {
    let mut keys = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(&ui.keys_dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "key"))
        .collect();
    entries.sort();
    for p in entries {
        let name = p
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let Ok(sk) = read_seckey(&p) else { continue };
        let pk = shrincs::pubkey_from_seckey(&sk);
        let last = last_counter([sk[64], sk[65]]).unwrap_or(0);
        // Peek at the state without taking the signer lock for long.
        let state = match Signer::open(sk, p.with_extension("state")) {
            Ok(s) => state_json(s.state(), last),
            Err(e) => json!({"kind": "error", "detail": format!("{e:?}")}),
        };
        keys.push(json!({
            "name": name,
            "pubkey": hexe(&pk),
            "key": hexe(&[&[0x01][..], &pk].concat()),
            "shape": if sk[64] == shrincs::FXMSS_SHAPE_BALANCED { "balanced" } else { "unbalanced" },
            "depth": sk[65],
            "state": state,
        }));
    }
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "keys_dir": ui.keys_dir.display().to_string(),
        "keys": keys,
        "can_broadcast": ui.node_datadir.is_some(),
        "presets": PRESETS.iter().map(|(n, t)| json!({"name": n, "toml": t})).collect::<Vec<_>>(),
    }))
}

fn api_keygen(ui: &Ui, v: &Value) -> Result<Value, String> {
    let name = key_name(v)?;
    let balanced = v.get("balanced").and_then(Value::as_bool).unwrap_or(false);
    let depth = v
        .get("depth")
        .and_then(Value::as_u64)
        .ok_or("missing field `depth`")?;
    let max = if balanced {
        MAX_BALANCED_DEPTH as u64
    } else {
        255
    };
    if depth == 0 || depth > max {
        return Err(format!("depth must be 1 to {max} for this tree shape"));
    }
    let key_path = ui.keys_dir.join(format!("{name}.key"));
    if key_path.exists() {
        return Err(format!("a key named {name} already exists"));
    }
    let mut seed = [0u8; 48];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| e.to_string())?;
    let shape = if balanced {
        shrincs::FXMSS_SHAPE_BALANCED
    } else {
        shrincs::FXMSS_SHAPE_UNBALANCED
    };
    let (sk, pk) = shrincs::keygen(&seed, [shape, depth as u8]).map_err(|e| format!("{e:?}"))?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(&key_path)
        .map_err(|e| format!("{}: {e}", key_path.display()))?;
    f.write_all(format!("{}\n", hexe(&sk)).as_bytes())
        .map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    let signer =
        Signer::create(sk, key_path.with_extension("state")).map_err(|e| format!("{e:?}"))?;
    let key = [&[0x01][..], &pk].concat();
    let mut leaf = Vec::new();
    shorproof::script::push_data(&mut leaf, &key);
    leaf.push(shorproof::opcodes::OP_CHECKSIG);
    let last = last_counter([shape, depth as u8]).unwrap_or(0);
    Ok(json!({
        "name": name,
        "pubkey": hexe(&pk),
        "key": hexe(&key),
        "leaf": hexe(&leaf),
        "state": state_json(signer.state(), last),
        "key_file": key_path.display().to_string(),
    }))
}

fn api_sign(ui: &Ui, v: &Value) -> Result<Value, String> {
    let name = key_name(v)?;
    let msg = hexd(str_field(v, "message")?)?;
    let key_path = ui.keys_dir.join(format!("{name}.key"));
    let sk = read_seckey(&key_path)?;
    let last = last_counter([sk[64], sk[65]]).unwrap_or(0);
    let mut signer =
        Signer::open(sk, key_path.with_extension("state")).map_err(|e| format!("{e:?}"))?;
    let before = signer.state();
    let sig = signer.sign(&msg, b"").map_err(|e| format!("{e:?}"))?;
    let counter = match before {
        SignerState::Next(n) => Some(n),
        _ => None,
    };
    Ok(json!({
        "signature": hexe(&sig),
        "bytes": sig.len(),
        "counter": counter,
        "state": state_json(signer.state(), last),
    }))
}

fn leaf_script(ui: &Ui, leaf: &Value) -> Result<(u8, Vec<u8>), String> {
    let version = match leaf.get("version").and_then(Value::as_str).unwrap_or("c2") {
        "c0" => 0xc0,
        "c2" => 0xc2,
        "c4" => 0xc4,
        other => return Err(format!("unknown leaf version {other} (c0, c2 or c4)")),
    };
    let kind = leaf
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("checksig");
    let data = str_field(leaf, "data")?.trim();
    let script = match kind {
        "raw" => hexd(data)?,
        "checksig" => {
            let key = match data.strip_prefix("key:") {
                Some(name) => {
                    let sk = read_seckey(&ui.keys_dir.join(format!("{name}.key")))?;
                    [&[0x01][..], &shrincs::pubkey_from_seckey(&sk)].concat()
                }
                None => hexd(data)?,
            };
            if key.is_empty() {
                return Err("empty public key".into());
            }
            let mut s = Vec::new();
            shorproof::script::push_data(&mut s, &key);
            s.push(shorproof::opcodes::OP_CHECKSIG);
            s
        }
        other => return Err(format!("unknown leaf kind {other}")),
    };
    Ok((version, script))
}

fn api_address(ui: &Ui, v: &Value) -> Result<Value, String> {
    let hrp = match v
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("regtest")
    {
        "regtest" => "bcrt",
        "signet" | "testnet" => "tb",
        "mainnet" => return Err("mainnet addresses are disabled: this is experimental code".into()),
        other => return Err(format!("unknown network {other}")),
    };
    let leaves = v
        .get("leaves")
        .and_then(Value::as_array)
        .ok_or("missing field `leaves`")?;
    if leaves.is_empty() || leaves.len() > 64 {
        return Err("give 1 to 64 leaves".into());
    }
    let built: Vec<(u8, Vec<u8>)> = leaves
        .iter()
        .enumerate()
        .map(|(i, l)| leaf_script(ui, l).map_err(|e| format!("leaf {}: {e}", i + 1)))
        .collect::<Result<_, _>>()?;
    let tree = Tree::balanced(
        built
            .iter()
            .map(|(ver, s)| Tree::leaf_with_version(*ver, s.clone()))
            .collect(),
    )
    .ok_or("could not build the tree")?;
    let hrp_k = if hrp == "bcrt" {
        bitcoin::address::KnownHrp::Regtest
    } else {
        bitcoin::address::KnownHrp::Testnets
    };
    let address = p2mr::address(&tree.hash(), hrp_k);
    let cbs = tree.control_blocks()?;
    let mut out = Vec::new();
    for ((ver, script), cb) in tree.leaves().iter().zip(cbs) {
        out.push(json!({"version": format!("{ver:#04x}"), "script": hexe(script), "control_block": hexe(&cb)}));
    }
    Ok(json!({
        "address": address,
        "script_pubkey": hexe(&p2mr::script_pubkey(&tree.hash())),
        "leaves": out,
        "single_leaf": built.len() == 1,
        // SHRINCSnet only executes 0xc2/0xc4 leaves: anyone can spend a 0xc0 one there.
        "c0_leaves": built.iter().filter(|(ver, _)| *ver == 0xc0).count(),
    }))
}

/// Script pubkey of an address: witness programs (`tb1z…` P2MR, `tb1q…`, v0…v16).
fn spk_from_address(a: &str) -> Result<Vec<u8>, String> {
    let (hrp, version, program) =
        bitcoin::bech32::segwit::decode(a).map_err(|e| format!("address: {e}"))?;
    let hrp = hrp.to_string();
    if hrp != "tb" && hrp != "bcrt" && hrp != "bc" {
        return Err(format!("address prefix {hrp}: expected tb… or bcrt…"));
    }
    let version = version.to_u8();
    if version > 16 || program.len() < 2 || program.len() > 40 {
        return Err("address: not a witness address".into());
    }
    let mut spk = vec![if version == 0 { 0x00 } else { 0x50 + version }];
    shorproof::script::push_data(&mut spk, &program);
    Ok(spk)
}

/// Minimal base64, for the RPC `Authorization` header (no extra dependency).
fn base64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// One JSON-RPC call to the local node (cookie authentication), for relaying.
fn node_rpc(datadir: &Path, method: &str, params: Value) -> Result<Value, String> {
    use std::io::{Read, Write};
    let cookie_path = datadir.join("signet").join(".cookie");
    let cookie = std::fs::read_to_string(&cookie_path).map_err(|e| {
        format!(
            "{}: {e} (is a SHRINCSnet node running with this datadir?)",
            cookie_path.display()
        )
    })?;
    let auth = base64(cookie.trim().as_bytes());
    let body = json!({"jsonrpc": "1.0", "id": "shorproof-ui", "method": method, "params": params})
        .to_string();
    let mut c = std::net::TcpStream::connect("127.0.0.1:38332")
        .map_err(|e| format!("node RPC on 127.0.0.1:38332: {e}"))?;
    c.set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .ok();
    write!(
        c,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|e| e.to_string())?;
    let mut raw = String::new();
    c.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let v: Value = serde_json::from_str(body.trim()).map_err(|_| {
        format!(
            "node RPC: unexpected reply: {}",
            body.chars().take(200).collect::<String>()
        )
    })?;
    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
        return Err(format!("the node refused it: {e}"));
    }
    v.get("result").cloned().ok_or("node RPC: no result".into())
}

/// Builds and signs a P2MR spend of one output, with the key of the page.
fn api_spend(ui: &Ui, v: &Value) -> Result<Value, String> {
    let name = key_name(v)?;
    let leaves = v
        .get("leaves")
        .and_then(Value::as_array)
        .ok_or("missing field `leaves`")?;
    if leaves.is_empty() {
        return Err("no leaf: build the address first".into());
    }
    let tree = Tree::balanced(
        leaves
            .iter()
            .enumerate()
            .map(|(i, l)| {
                leaf_script(ui, l).map(|(ver, s)| {
                    let _ = i;
                    Tree::leaf_with_version(ver, s)
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
    )
    .ok_or("could not build the tree")?;
    let spk = p2mr::script_pubkey(&tree.hash());

    // The leaf we can sign: the 0xc2 one holding this key.
    let sk = read_seckey(&ui.keys_dir.join(format!("{name}.key")))?;
    let pk = shrincs::pubkey_from_seckey(&sk);
    let wanted: Vec<u8> = [
        &[0x31, shorproof::interpreter::P2MR_PQC_KEY_SHRINCS][..],
        &pk,
        &[shorproof::opcodes::OP_CHECKSIG],
    ]
    .concat();
    let (idx, leaf_version, leaf_script) = tree
        .leaves()
        .iter()
        .enumerate()
        .find(|(_, (ver, s))| *ver & 0xfe == 0xc2 && *s == wanted.as_slice())
        .map(|(i, (ver, s))| (i, *ver, s.to_vec()))
        .ok_or_else(|| format!("key `{name}` is not in any 0xc2 leaf of this tree"))?;

    let txid_hex = str_field(v, "txid")?.trim();
    if txid_hex.len() != 64 || !txid_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("txid: 64 hex characters".into());
    }
    let vout: u32 = v
        .get("vout")
        .and_then(Value::as_u64)
        .ok_or("missing field `vout`")? as u32;
    let spent_sats: u64 = v
        .get("sats")
        .and_then(Value::as_u64)
        .ok_or("missing field `sats`")?;
    let dest = str_field(v, "dest")?.trim();
    let dest_spk = if dest.bytes().all(|b| b.is_ascii_hexdigit()) && dest.len() % 2 == 0 {
        hexd(dest)?
    } else {
        spk_from_address(dest)?
    };
    if dest_spk.is_empty() || dest_spk[0] == 0x6a {
        return Err("destination: not a spendable script".into());
    }
    let fee_sats: u64 = v.get("fee_sats").and_then(Value::as_u64).unwrap_or(2000);
    let dest_sats = spent_sats
        .checked_sub(fee_sats)
        .ok_or("the fee is larger than the amount spent")?;

    // The transaction: one P2MR input, one output, no change.
    let mut txid_bytes = hexd(txid_hex)?;
    txid_bytes.reverse(); // display order -> internal byte order
    use bitcoin::hashes::Hash;
    let txid = bitcoin::Txid::from_slice(&txid_bytes).unwrap();
    let spent = vec![TxOut {
        value: Amount::from_sat(spent_sats),
        script_pubkey: ScriptBuf::from_bytes(spk.clone()),
    }];
    let mut tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint { txid, vout },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(dest_sats),
            script_pubkey: ScriptBuf::from_bytes(dest_spk),
        }],
    };

    let leaf_hash = Tree::leaf_with_version(leaf_version, leaf_script.clone()).hash();
    let spend = shorproof::sighash::TaprootSpend {
        annex_hash: None,
        script_path: Some((leaf_hash, 0xffff_ffff)),
    };
    let hash_type = shorproof::sighash::SIGHASH_ALL as u8;
    let msg = {
        let txdata = shorproof::sighash::TxData::new(&tx, spent.clone());
        shorproof::sighash::taproot_sighash_with_key_version(
            &tx,
            0,
            hash_type,
            &spend,
            shorproof::interpreter::P2MR_PQC_KEY_SHRINCS,
            &txdata,
        )
        .ok_or("could not compute the sighash")?
    };

    // Sign: the state counter is consumed here, once.
    let key_path = ui.keys_dir.join(format!("{name}.key"));
    let last = last_counter([sk[64], sk[65]]).unwrap_or(0);
    let mut signer =
        Signer::open(sk, key_path.with_extension("state")).map_err(|e| format!("{e:?}"))?;
    let before = signer.state();
    let counter = match before {
        SignerState::Next(n) => Some(n),
        _ => None,
    };
    let mut sig = signer.sign(&msg, b"").map_err(|e| format!("{e:?}"))?;
    sig.push(hash_type);
    let sig_bytes = sig.len();

    let cb = tree.control_blocks()?.swap_remove(idx);
    tx.input[0].witness = bitcoin::Witness::from_slice(&[sig, leaf_script, cb]);

    // shorproof itself must accept what it just built.
    let flags = flags::MANDATORY | flags::P2MR | flags::SHRINCSNET;
    shorproof::verify_transaction(&tx, &spent, flags)
        .map_err(|e| format!("shorproof rejects its own spend: {e}"))?;
    let raw = bitcoin::consensus::serialize(&tx);
    Ok(json!({
        "tx_hex": hexe(&raw),
        "txid": tx.compute_txid().to_string(),
        "bytes": raw.len(),
        "vsize": tx.vsize(),
        "fee_sats": fee_sats,
        "sent_sats": dest_sats,
        "signature_bytes": sig_bytes,
        "leaf": idx,
        "counter": counter,
        "state": state_json(signer.state(), last),
        "script_pubkey": hexe(&spk),
        "can_broadcast": ui.node_datadir.is_some(),
    }))
}

fn api_broadcast(ui: &Ui, v: &Value) -> Result<Value, String> {
    let datadir = ui
        .node_datadir
        .as_ref()
        .ok_or("no node configured: start the interface with --node-datadir")?;
    let tx_hex = str_field(v, "tx_hex")?.trim();
    if tx_hex.is_empty() || !tx_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("tx_hex: hexadecimal".into());
    }
    let txid = node_rpc(datadir, "sendrawtransaction", json!([tx_hex]))?;
    Ok(json!({ "txid": txid }))
}

fn rules(v: &Value) -> Result<Config, String> {
    let toml = match v.get("toml").and_then(Value::as_str) {
        Some(t) if !t.trim().is_empty() => t.to_string(),
        _ => {
            let preset = v.get("preset").and_then(Value::as_str).unwrap_or("bitcoin");
            PRESETS
                .iter()
                .find(|(n, _)| *n == preset)
                .map(|(_, t)| t.to_string())
                .ok_or(format!("unknown preset {preset}"))?
        }
    };
    Config::from_toml(&toml)
}

fn api_flags(v: &Value) -> Result<Value, String> {
    let c = rules(v)?;
    let h = v.get("height").and_then(Value::as_u64).unwrap_or(0) as u32;
    Ok(json!({
        "consensus": flag_names(c.consensus_flags(h)),
        "policy": flag_names(c.policy_flags(h)),
        "warnings": c.warnings(h),
    }))
}

fn api_verify(v: &Value) -> Result<Value, String> {
    let c = rules(v)?;
    let h = v.get("height").and_then(Value::as_u64).unwrap_or(0) as u32;
    let policy = v.get("policy").and_then(Value::as_bool).unwrap_or(false);
    let tx: Transaction =
        deserialize(&hexd(str_field(v, "tx")?)?).map_err(|e| format!("transaction: {e}"))?;
    let prevouts = v
        .get("prevouts")
        .and_then(Value::as_array)
        .ok_or("missing field `prevouts`")?;
    let spent: Vec<TxOut> = prevouts
        .iter()
        .map(|p| -> Result<TxOut, String> {
            Ok(TxOut {
                value: Amount::from_sat(
                    p.get("sats")
                        .and_then(Value::as_u64)
                        .ok_or("prevout without `sats`")?,
                ),
                script_pubkey: ScriptBuf::from_bytes(hexd(str_field(p, "script_pubkey")?)?),
            })
        })
        .collect::<Result<_, _>>()?;
    let f = if policy {
        c.policy_flags(h)
    } else {
        c.consensus_flags(h)
    };
    let inputs: Vec<Value> = tx
        .input
        .iter()
        .zip(&spent)
        .map(|(i, o)| {
            let spk = o.script_pubkey.as_bytes();
            if spk.len() == 34 && spk[0] == 0x52 && spk[1] == 0x20 {
                let w: Vec<&[u8]> = i.witness.iter().collect();
                let annex = w.len() >= 3 && w.last().is_some_and(|e| e.first() == Some(&0x50));
                match w.len().checked_sub(1 + annex as usize).map(|k| w[k]) {
                    Some(cb) if !cb.is_empty() => {
                        json!({"type": "p2mr", "leaf": format!("{:#04x}", cb[0] & 0xfe),
                        "depth": (cb.len() - 1) / 32, "sats": o.value.to_sat()})
                    }
                    _ => json!({"type": "p2mr", "sats": o.value.to_sat()}),
                }
            } else if spk.len() == 34 && spk[0] == 0x51 {
                json!({"type": "p2tr", "sats": o.value.to_sat()})
            } else {
                json!({"type": "other", "sats": o.value.to_sat()})
            }
        })
        .collect();
    let (ok, error) = match shorproof::check_transaction(&tx) {
        Err(e) => (false, Some(format!("CheckTransaction: {e:?}"))),
        // SHRINCSnet's relay rules (standardness) with its policy flags.
        Ok(()) if policy && c.forks.shrincsnet => {
            match shorproof::policy::check(&tx, &spent, h >= c.activation.shrincsnet, false) {
                Ok(()) => (true, None),
                Err(e) => (false, Some(format!("non-standard: {e}"))),
            }
        }
        Ok(()) => match shorproof::verify_transaction(&tx, &spent, f) {
            Ok(()) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        },
    };
    Ok(json!({
        "ok": ok,
        "error": error,
        "txid": tx.compute_txid().to_string(),
        "inputs": inputs,
        "mode": if policy { "policy" } else { "consensus" },
        "flags": flag_names(f),
    }))
}
