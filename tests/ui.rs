//! `shorproof ui`: start the real binary on a free port and drive its API
//! over HTTP, as the page does.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};
use shorproof::shrincs;

struct Server {
    child: Child,
    addr: String,
    token: String,
    dir: std::path::PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start() -> Server {
    // One directory per server: tests in this file run in parallel.
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("shorproof-ui-test-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut child = Command::new(env!("CARGO_BIN_EXE_shorproof"))
        .args(["ui", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let url = line
        .trim()
        .strip_prefix("Shorproof UI: http://")
        .unwrap()
        .to_string();
    let (addr, token) = url.split_once("/?t=").unwrap();
    Server {
        child,
        addr: addr.to_string(),
        token: token.to_string(),
        dir,
    }
}

/// Minimal HTTP client: returns (status, body).
fn http(s: &Server, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
    let (st, _, b) = http_full(s, method, path, token, body);
    (st, b)
}

fn http_full(
    s: &Server,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, String, String) {
    let mut c = TcpStream::connect(&s.addr).unwrap();
    let tok = token
        .map(|t| format!("X-Shorproof-Token: {t}\r\n"))
        .unwrap_or_default();
    write!(
        c,
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{tok}Content-Length: {}\r\n\r\n{body}",
        s.addr,
        body.len()
    )
    .unwrap();
    let mut resp = String::new();
    c.read_to_string(&mut resp).unwrap();
    let status = resp[9..12].parse().unwrap();
    let (head, body) = resp
        .split_once("\r\n\r\n")
        .map(|(h, b)| (h.to_string(), b.to_string()))
        .unwrap_or_default();
    (status, head, body)
}

fn api(s: &Server, name: &str, body: Value) -> (u16, Value) {
    let (st, b) = http(
        s,
        "POST",
        &format!("/api/{name}"),
        Some(&s.token),
        &body.to_string(),
    );
    (st, serde_json::from_str(&b).unwrap())
}

#[test]
fn ui_end_to_end() {
    let s = start();
    // Page, with security headers; API refuses requests without the token.
    let (st, head, page) = http_full(&s, "GET", "/", None, "");
    assert_eq!(st, 200);
    assert!(page.contains("<title>Shorproof</title>"));
    assert!(page.contains("Test networks only") && page.contains("Réseaux de test uniquement"));
    for h in [
        "Content-Security-Policy: default-src 'none'",
        "X-Frame-Options: DENY",
        "Referrer-Policy: no-referrer",
    ] {
        assert!(head.contains(h), "missing header {h}");
    }
    assert_eq!(http(&s, "POST", "/api/info", None, "{}").0, 403);
    assert_eq!(
        http(
            &s,
            "POST",
            "/api/info",
            Some("00112233445566778899aabbccddeeff"),
            "{}"
        )
        .0,
        403
    );
    assert_eq!(http(&s, "GET", "/api/info", Some(&s.token), "").0, 405);

    // Keys: create, refuse duplicates and bad names, files are owner-only.
    let (st, k) = api(&s, "keygen", json!({"name": "alice", "depth": 2}));
    assert_eq!(st, 200, "{k}");
    let pk = hex::decode(k["pubkey"].as_str().unwrap()).unwrap();
    assert_eq!(pk.len(), 48);
    assert_eq!(k["state"], json!({"kind": "next", "next": 0, "left": 3}));
    assert_eq!(
        api(&s, "keygen", json!({"name": "alice", "depth": 2})).0,
        422
    );
    assert_eq!(
        api(&s, "keygen", json!({"name": "../evil", "depth": 2})).0,
        422
    );
    assert_eq!(
        api(
            &s,
            "keygen",
            json!({"name": "big", "depth": 17, "balanced": true})
        )
        .0,
        422
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(s.dir.join("keys/alice.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600);
    }

    // Signing goes through the stateful signer: counters 0, 1, 2, then stateless.
    for (i, want) in [Some(0), Some(1), Some(2), None].into_iter().enumerate() {
        let msg = format!("{i:02x}");
        let (st, r) = api(&s, "sign", json!({"name": "alice", "message": msg}));
        assert_eq!(st, 200, "{r}");
        assert_eq!(r["counter"].as_u64(), want);
        let sig = hex::decode(r["signature"].as_str().unwrap()).unwrap();
        assert!(shrincs::verify(&hex::decode(&msg).unwrap(), &sig, b"", &pk));
    }
    let (_, info) = api(&s, "info", json!({}));
    assert_eq!(info["keys"][0]["state"]["kind"], "exhausted");

    // Address from one of the keys + a raw leaf; mainnet refused.
    let leaves = json!([{"version": "c2", "kind": "checksig", "data": "key:alice"}, {"version": "c0", "kind": "raw", "data": "51"}]);
    let (st, a) = api(
        &s,
        "address",
        json!({"network": "regtest", "leaves": leaves}),
    );
    assert_eq!(st, 200, "{a}");
    assert!(a["address"].as_str().unwrap().starts_with("bcrt1z"));
    assert_eq!(
        a["leaves"][0]["script"].as_str().unwrap(),
        format!("3101{}ac", hex::encode(&pk))
    );
    assert_eq!(
        api(
            &s,
            "address",
            json!({"network": "mainnet", "leaves": leaves})
        )
        .0,
        422
    );

    // Verify a transaction mined on SHRINCSnet, and a tampered copy.
    let d: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/shrincsnet/mined_sample.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let t = &d["txs"][0];
    let prevouts: Vec<Value> = t["prevouts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| json!({"script_pubkey": p["spk"], "sats": p["value"]}))
        .collect();
    let (st, v) = api(
        &s,
        "verify",
        json!({"tx": t["tx"], "prevouts": prevouts, "preset": "shrincsnet"}),
    );
    assert_eq!((st, v["ok"].as_bool()), (200, Some(true)), "{v}");
    assert_eq!(v["inputs"][0]["type"], "p2mr");
    // Relayed on SHRINCSnet, so standard under its relay policy too.
    let (_, v) = api(
        &s,
        "verify",
        json!({"tx": t["tx"], "prevouts": prevouts, "preset": "shrincsnet", "policy": true, "height": 1483}),
    );
    assert_eq!(
        (v["ok"].as_bool(), v["mode"].as_str()),
        (Some(true), Some("policy")),
        "{v}"
    );
    let mut bad = t["tx"].as_str().unwrap().to_string();
    let i = bad.len() - 200;
    bad.replace_range(i..i + 2, if &bad[i..i + 2] == "00" { "01" } else { "00" });
    let (_, v) = api(
        &s,
        "verify",
        json!({"tx": bad, "prevouts": prevouts, "preset": "shrincsnet"}),
    );
    assert_eq!(v["ok"].as_bool(), Some(false), "{v}");

    // Rules: presets and custom TOML, inconsistent configs refused.
    let (_, f) = api(&s, "flags", json!({"preset": "shrincsnet"}));
    assert!(
        f["consensus"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "SHRINCSNET")
    );
    let (st, e) = api(
        &s,
        "flags",
        json!({"toml": "[forks]\nbip360 = true\nshrincsnet = true\nchecksigmux = true\n"}),
    );
    assert_eq!(st, 422, "{e}");
}

#[test]
fn ui_rejects_non_ascii_hex_without_panicking() {
    let s = start();
    // "aéa" has an even byte length; slicing it two bytes at a time would
    // split the "é" and panic the request thread.
    for data in ["a\u{e9}a", "\u{e9}\u{e9}", "zz"] {
        let leaves = json!([{"version": "c0", "kind": "raw", "data": data}, {"version": "c0", "kind": "raw", "data": "51"}]);
        let (st, r) = api(
            &s,
            "address",
            json!({"network": "regtest", "leaves": leaves}),
        );
        assert_eq!(st, 422, "{data:?}: {r}");
    }
    assert_eq!(api(&s, "info", json!({})).0, 200);
}

/// Starts `shorproof ui --token-file FILE` with stdout piped (as under a
/// service manager). Returns the server, or the error printed on refusal.
fn start_with_token_file(dir: &std::path::Path, file: &std::path::Path) -> Result<Server, String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_shorproof"))
        .args(["ui", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(dir)
        .arg("--token-file")
        .arg(file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    if line.is_empty() {
        let mut e = String::new();
        child.stderr.take().unwrap().read_to_string(&mut e).unwrap();
        let _ = child.wait();
        return Err(e);
    }
    // Piped stdout = a log: the token must not be printed, only where it is.
    assert!(
        line.contains(&format!("<token in {}>", file.display())),
        "{line}"
    );
    let addr = line
        .trim()
        .strip_prefix("Shorproof UI: http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
    let token = std::fs::read_to_string(file).unwrap().trim().to_string();
    assert!(!line.contains(&token), "token leaked to stdout: {line}");
    Ok(Server {
        child,
        addr,
        token,
        dir: dir.to_path_buf(),
    })
}

#[test]
fn ui_token_file_is_stable_private_and_validated() {
    let base = std::env::temp_dir().join(format!("shorproof-ui-tokfile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let file = base.join("ui.token");

    // First start creates an owner-only token file; the API accepts it.
    let s = start_with_token_file(&base.join("d1"), &file).unwrap();
    let token = s.token.clone();
    assert_eq!(token.len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o600);
    }
    assert_eq!(api(&s, "info", json!({})).0, 200);
    drop(s);

    // Restart: same token.
    let s = start_with_token_file(&base.join("d2"), &file).unwrap();
    assert_eq!(s.token, token);
    assert_eq!(api(&s, "info", json!({})).0, 200);
    assert_eq!(
        http(&s, "POST", "/api/info", Some(&"0".repeat(32)), "{}").0,
        403
    );
    drop(s);

    // A token file other users can read is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = start_with_token_file(&base.join("d3"), &file)
            .err()
            .unwrap();
        assert!(e.contains("chmod 600"), "{e}");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // A malformed or too short token is refused.
    for bad in ["short", "zz", &"g".repeat(40)] {
        std::fs::write(&file, bad).unwrap();
        let e = start_with_token_file(&base.join("d4"), &file)
            .err()
            .unwrap();
        assert!(e.contains("32 to 128 hex"), "{bad}: {e}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn ui_address_names_the_bad_leaf_and_counts_c0_leaves() {
    let s = start();
    // The error says which leaf is wrong.
    let leaves = json!([{"version": "c2", "kind": "raw", "data": "51"}, {"version": "c4", "kind": "checksig", "data": ""}]);
    let (st, r) = api(
        &s,
        "address",
        json!({"network": "signet", "leaves": leaves}),
    );
    assert_eq!(st, 422, "{r}");
    assert!(r["error"].as_str().unwrap().starts_with("leaf 2: "), "{r}");

    // c0 leaves are counted, so the page can warn that SHRINCSnet leaves
    // them unexecuted (anyone can spend).
    for (leaves, want) in [
        (
            json!([{"version": "c2", "kind": "raw", "data": "51"}, {"version": "c2", "kind": "raw", "data": "5151"}]),
            0,
        ),
        (
            json!([{"version": "c2", "kind": "raw", "data": "51"}, {"version": "c0", "kind": "raw", "data": "5151"}]),
            1,
        ),
        (
            json!([{"version": "c0", "kind": "raw", "data": "51"}, {"version": "c0", "kind": "raw", "data": "5151"}]),
            2,
        ),
    ] {
        let (st, r) = api(
            &s,
            "address",
            json!({"network": "signet", "leaves": leaves}),
        );
        assert_eq!(st, 200, "{r}");
        assert_eq!(r["c0_leaves"], want, "{r}");
        assert_eq!(r["single_leaf"], false);
    }
}

#[test]
fn ui_survives_a_closed_stdout() {
    // `shorproof ui | head -1`, or a reader that stops after the link: the
    // server must keep running when its start-up messages cannot be written.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = std::env::temp_dir().join(format!("shorproof-ui-closed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut child = Command::new(env!("CARGO_BIN_EXE_shorproof"))
        .args(["ui", "--listen", &format!("127.0.0.1:{port}"), "--data-dir"])
        .arg(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdout.take()); // nobody reads stdout from now on
    let mut ok = false;
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            let mut r = String::new();
            if c.read_to_string(&mut r).is_ok() && r.starts_with("HTTP/1.1 200") {
                ok = true;
                break;
            }
        }
    }
    let exited = child.try_wait().unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ok, "server not answering (exit status: {exited:?})");
}

#[test]
fn ui_spend_takes_several_inputs_and_returns_change() {
    let s = start();
    let (st, k) = api(&s, "keygen", json!({"name": "spender", "depth": 2}));
    assert_eq!(st, 200, "{k}");
    let leaves = json!([
        {"version": "c2", "kind": "checksig", "data": "key:spender"},
        {"version": "c2", "kind": "checksig", "data": "02".to_string() + &"11".repeat(48)},
    ]);
    let (st, a) = api(
        &s,
        "address",
        json!({"network": "signet", "leaves": leaves}),
    );
    assert_eq!(st, 200, "{a}");
    let spk = a["script_pubkey"].as_str().unwrap().to_string();
    let (st, d) = api(
        &s,
        "address",
        json!({"network": "signet", "leaves": [
            {"version": "c2", "kind": "raw", "data": "51"},
            {"version": "c2", "kind": "raw", "data": "5151"}]}),
    );
    assert_eq!(st, 200, "{d}");
    let dest_addr = d["address"].as_str().unwrap().to_string();

    // The older single-output form still works: everything but the fee is sent.
    let (st, r) = api(
        &s,
        "spend",
        json!({"name": "spender", "txid": "ab".repeat(32), "vout": 1,
               "sats": 10_000_000u64, "dest": dest_addr, "fee_sats": 2000u64,
               "leaves": leaves}),
    );
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["sent_sats"], 9_998_000u64);
    assert_eq!(r["change_sats"], 0);
    assert_eq!(r["counters"][0], 0);

    // Two outputs of 10,000 sats each; send 15,000 with a fee rate: the rest
    // comes back as change on the same address.
    let (st, r) = api(
        &s,
        "spend",
        json!({"name": "spender", "dest": dest_addr, "dest_sats": 15_000u64,
               "fee_rate": 2u64, "leaves": leaves,
               "inputs": [{"txid": "cd".repeat(32), "vout": 0, "sats": 10_000u64},
                          {"txid": "cd".repeat(32), "vout": 1, "sats": 10_000u64}]}),
    );
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["inputs"], 2);
    assert_eq!(r["input_sats"], 20_000u64);
    assert_eq!(r["sent_sats"], 15_000u64);
    assert!(r["change_sats"].as_u64().unwrap() > 0, "{r}");
    assert_eq!(
        r["change_sats"].as_u64().unwrap() + r["fee_sats"].as_u64().unwrap(),
        5_000
    );
    // The rate asked for is the rate paid, at or above.
    let rate = r["fee_rate"].as_f64().unwrap();
    assert!(rate >= 2.0, "paid {rate} sat/vB for a request of 2");
    // One stateful counter per input, and they move forward.
    assert_eq!(r["counters"], json!([1, 2])); // counter 0 went to the spend above

    // What it built passes consensus and the relay policy, from the hex alone.
    let flags = shorproof::flags::MANDATORY | shorproof::flags::P2MR | shorproof::flags::SHRINCSNET;
    let tx: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(r["tx_hex"].as_str().unwrap()).unwrap())
            .unwrap();
    let o = bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(10_000),
        script_pubkey: bitcoin::ScriptBuf::from_bytes(hex::decode(&spk).unwrap()),
    };
    let spent = vec![o.clone(), o];
    assert_eq!(shorproof::verify_transaction(&tx, &spent, flags), Ok(()));
    assert_eq!(shorproof::policy::check(&tx, &spent, true, false), Ok(()));
    assert_eq!(tx.output.len(), 2, "payment and change");
    assert_eq!(tx.compute_txid().to_string(), r["txid"].as_str().unwrap());

    // Change too small to exist is absorbed into the fee, and said so. An exact
    // fee keeps this independent of how large the signatures have become.
    let (st, r2) = api(
        &s,
        "spend",
        json!({"name": "spender", "dest": dest_addr, "dest_sats": 10_200u64,
               "fee_sats": 50u64, "leaves": leaves,
               "inputs": [{"txid": "ef".repeat(32), "vout": 0, "sats": 10_000u64},
                          {"txid": "ef".repeat(32), "vout": 1, "sats": 300u64}]}),
    );
    assert_eq!(st, 200, "{r2}");
    assert_eq!(r2["change_sats"], 0);
    assert_eq!(r2["dust_absorbed"], true);
    // The 50 sat of change below dust became fee, and the reply says so.
    assert_eq!(r2["fee_sats"].as_u64().unwrap(), 100);

    // A key that exists but is not in this tree.
    let (st, e) = api(&s, "keygen", json!({"name": "other", "depth": 2}));
    assert_eq!(st, 200, "{e}");

    // Refusals.
    for (body, want) in [
        (
            json!({"name": "spender", "dest": dest_addr, "dest_sats": 25_000u64,
                "inputs": [{"txid": "cd".repeat(32), "vout": 0, "sats": 10_000u64}],
                "leaves": leaves}),
            "send between 1 and",
        ),
        (
            json!({"name": "spender", "dest": dest_addr, "dest_sats": 1_000u64,
                "inputs": [{"txid": "cd".repeat(32), "vout": 0, "sats": 10_000u64},
                           {"txid": "cd".repeat(32), "vout": 0, "sats": 10_000u64}],
                "leaves": leaves}),
            "same output twice",
        ),
        (
            json!({"name": "spender", "dest": dest_addr, "dest_sats": 1_000u64, "fee_rate": 0u64,
                "inputs": [{"txid": "cd".repeat(32), "vout": 0, "sats": 10_000u64}],
                "leaves": leaves}),
            "at least 1 sat/vB",
        ),
        (
            json!({"name": "spender", "dest": "6a00", "dest_sats": 1_000u64,
                "inputs": [{"txid": "cd".repeat(32), "vout": 0, "sats": 10_000u64}],
                "leaves": leaves}),
            "not a spendable script",
        ),
        (
            json!({"name": "other", "dest": dest_addr, "dest_sats": 1_000u64,
                "inputs": [{"txid": "cd".repeat(32), "vout": 0, "sats": 10_000u64}],
                "leaves": leaves}),
            "not in any 0xc2 leaf",
        ),
    ] {
        let (st, e) = api(&s, "spend", body);
        if st != 422 {
            eprintln!("attendu 422, reçu {st}: {e}");
        }
        assert_eq!(st, 422, "{e}");
        assert!(e["error"].as_str().unwrap().contains(want), "{e}");
    }

    // Broadcasting still needs a node.
    let (st, e) = api(&s, "broadcast", json!({"tx_hex": r["tx_hex"]}));
    assert_eq!(st, 422, "{e}");
    assert!(e["error"].as_str().unwrap().contains("--node-datadir"));
}

#[test]
fn ui_rules_warn_about_the_switch_without_a_spec() {
    let s = start();
    // Published BIPs: no warning.
    let (st, r) = api(
        &s,
        "flags",
        json!({"toml": "[forks]\nbip360 = true\nbip119 = true\n"}),
    );
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["warnings"].as_array().unwrap().len(), 0, "{r}");

    // csfs_pq is shorproof's own idea: the page must say it out loud.
    let (st, r) = api(
        &s,
        "flags",
        json!({"toml": "[forks]\nbip360 = true\nshrincsnet = true\ncsfs_pq = true\n"}),
    );
    assert_eq!(st, 200, "{r}");
    let w: Vec<&str> = r["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert!(
        w.iter()
            .any(|x| x.contains("csfs_pq") && x.contains("NO DRAFT")),
        "{w:?}"
    );
    assert!(w.iter().any(|x| x.contains("shrincsnet")), "{w:?}");
}
