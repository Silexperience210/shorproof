# Installing shorproof

> **En bref (FR)** — Sur Linux ou macOS : `git clone https://github.com/Silexperience210/shorproof && cd shorproof && ./scripts/install.sh`.
> Le script vérifie Rust et le compilateur C, compile, lance les tests, puis installe la commande `shorproof`.
> Interface graphique : `shorproof ui`, puis ouvre dans ton navigateur le lien affiché.
> Nœud SHRINCSnet : `shorproof node` (télécharge et vérifie chaque bloc ; voir « Run a SHRINCSnet node »).
> Code expérimental : **uniquement regtest ou signet, jamais de vrais fonds.**

## 1. Requirements

| What | Why | How to get it |
|---|---|---|
| Linux or macOS (Windows: use WSL2) | tested on Linux x86-64 | |
| `git` | to clone | `sudo apt install git` / `xcode-select --install` |
| A C compiler | libsecp256k1 is built from C | `sudo apt install build-essential` / `xcode-select --install` |
| Rust **1.85 or newer** | edition 2024 | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| ~2 GB of disk, 2+ cores | build + tests | |

Optional:

* Python 3 to re-check transactions from SHRINCSnet (§7).
* Nightly Rust and `cargo-fuzz` for fuzzing (§9). The install script sets
  them up with `--with-fuzz`.

## 2. Prebuilt binaries (fastest)

Each [release](https://github.com/Silexperience210/shorproof/releases)
carries archives for Linux x86-64, Linux ARM64 (Raspberry Pi 4/5, 64-bit OS)
and macOS on Apple silicon. Each archive holds the `shorproof` binary and the
docs.

```sh
tar xzf shorproof-<version>-<target>.tar.gz
shasum -a 256 -c shorproof-<version>-<target>.tar.gz.sha256   # must print OK
./shorproof-<version>-<target>/shorproof --help
```

Replace `<version>` with the release you downloaded (for example `v0.1.0`)
and `<target>` with your machine. `shorproof ui` is in v0.1.1 and later.

Building from source (below) also runs the test suite on your machine.

## 3. One-command install

```sh
git clone https://github.com/Silexperience210/shorproof
cd shorproof
./scripts/install.sh            # build + full test suite + install the CLI
```

The script stops at the first problem, with a message saying what to do.
Options:

| Option | Effect |
|---|---|
| `--no-test` | skip the test suite (it takes a few minutes) |
| `--no-install` | build and test only; the binary stays in `target/release/` |
| `--install-rust` | install Rust with rustup if it is missing |
| `--with-fuzz` | also install nightly Rust and `cargo-fuzz` |

The script never touches anything outside the repository, except for
`~/.cargo/bin/shorproof` and, with `--install-rust`, the rustup install.

## 4. Manual install (what the script does)

```sh
cargo build --release --locked
cargo test --release --locked --features parallel   # expect "0 failed" on every line
cargo install --path . --locked                      # puts `shorproof` in ~/.cargo/bin
shorproof --help
```

Uninstall: `cargo uninstall shorproof`.

## 5. Check that it works

```sh
shorproof flags --config forks.example.toml
shorproof shrincs-keygen --depth 2 --seed 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
```

The second command must print a `public key:` line and a ready-made `c2`
leaf. With this fixed seed the output is always the same (for tests only,
**never use a fixed seed for a real key**).

## 6. Use it

### Choose your rules

Copy `forks.example.toml` and switch on what you want. Everything is **off**
by default, which means today's Bitcoin rules.

```toml
[forks]
bip360 = true        # P2MR outputs
# pick ONE dialect for P2MR leaf 0xc2:
shrincsnet = true    # as run on the public SHRINCSnet signet (SHRINCS, P-521, hybrids, Tripwire)
# checksigmux = true # or the pqc-workgroup CHECKSIGMUX draft
# shrincs = true     #   + SHRINCS as a CHECKSIGMUX scheme
csfs_pq = false      # experimental post-quantum CSFS (needs shrincsnet)
bip119 = true        # CTV
bip348 = true        # CSFS (tapscript)

[activation]         # block height from which each rule applies (default 0)
bip360 = 0
shrincsnet = 0
```

The tool refuses inconsistent configs. For example, `shrincsnet` and
`checksigmux` define leaf 0xc2 differently, so they cannot both be on.

### Graphical interface (easiest)

```sh
shorproof ui
```

It prints a link such as `http://127.0.0.1:8521/?t=…`; open it in your
browser. The page offers four tabs:

* create SHRINCS keys and sign with them;
* build P2MR addresses;
* verify transactions under any rule set ("Load a real SHRINCSnet
  transaction" shows one);
* see what each rule set switches on.

Options:

* `--listen 127.0.0.1:PORT` changes the port.
* `--data-dir DIR` changes where keys are stored (default `~/.shorproof`).
* On a headless Raspberry Pi, keep the default address and reach it from
  your computer with an SSH tunnel:

  ```sh
  ssh -L 8521:127.0.0.1:8521 pi@raspberrypi
  ```

  Then open the link on your computer. Listening on another address is
  possible, but then anyone on the network who has the link controls your
  test keys.
* `--token-file FILE` keeps the same link across restarts. The token is
  read from FILE, or created there (mode 600) on first start; a file other
  users can read is refused. When the output is not a terminal (a service),
  the token is not printed. Delete the file and restart to change it.

#### As a service, reachable from your phone (Tailscale)

The interface stays on 127.0.0.1; Tailscale carries it, over HTTPS, to the
devices of your own tailnet only. Nothing is opened to the internet.

```ini
# ~/.config/systemd/user/shorproof-ui.service
[Unit]
Description=shorproof ui (test networks only)

[Service]
ExecStart=%h/.cargo/bin/shorproof ui --listen 127.0.0.1:8521 --token-file %h/.shorproof/ui.token
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload && systemctl --user enable --now shorproof-ui
tailscale serve --bg --https=8521 http://127.0.0.1:8521   # tailnet only; never `tailscale funnel`
echo "https://$(tailscale status --json | python3 -c 'import sys,json;print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))'):8521/?t=$(cat ~/.shorproof/ui.token)"
```

Open the printed link on the phone, with the Tailscale app connected. The
link is a password to your test keys: do not share it.

### Command line

```sh
# A post-quantum (SHRINCS) key: secret key in an owner-only file, state counter file
shorproof shrincs-keygen --depth 8 --key-out my.key --state my.state
# Sign 32 bytes (hex); uses a stateful leaf while it is safe, then stateless
shorproof shrincs-sign --key my.key --state my.state --msg <64-hex-chars>
# Build a P2MR address from leaves (c2: PQC leaf, c4: ECC leaf, c0: tapscript)
shorproof p2mr --hrp bcrt c2:<leaf-hex> c4:<leaf-hex>
# Validate a transaction against the outputs it spends
shorproof verify --tx <tx-hex> --spent <scriptPubKey-hex>:<sats> --config my-forks.toml [--policy]
# Large transactions (over ~64 kB): read them from files, or "-" for standard input
shorproof verify --tx-file tx.hex --spent-file spent.txt --config my-forks.toml
```

`spent.txt` holds one `<scriptPubKey-hex>:<sats>` per line, in input order
(`#` comments allowed). Every input has a file form: `--tx-file`,
`--spent-file`, `--leaves-file`, `--seed-file`, `--msg-file`, `--ctx-file`.
Any hex value also accepts `@FILE`. Prefer `--seed-file` to `--seed`: command
lines are visible to other users in `ps`.

**Never copy, back up or restore a state file** (`my.state`). Reusing a SHRINCS
state counter lets others forge signatures. If the state file is lost, the
signer falls back to larger stateless signatures by itself.

Next to it, `my.state.log` lists every state written. On open, a state file
that is *behind* that log (a restored backup, the usual accident) is treated as
untrusted and only stateless signatures are made. Copying both files together
to another machine still escapes this check: nothing on a plain disk can stop a
rollback.

### Run a SHRINCSnet node

```sh
shorproof node                       # syncs from shrincsnet.com:38333, then follows new blocks
```

It downloads every SHRINCSnet block and checks it: proof of work, the
signer's signature, every transaction and script, and the Tripwire. Leave it
running; Ctrl+C stops it, and the next start reloads the chain from
`~/.shorproof/shrincsnet/blocks.dat` in a few seconds. It needs about 1.6 GB
of disk (December 2026) and outbound TCP to port 38333.

* `status.json` in the same folder tells scripts where it is:
  `cat ~/.shorproof/shrincsnet/status.json`.
* If a block spends the Tripwire output, the node prints
  `TRIPWIRE TRIPPED …` and refuses 0xc4 (P-521) spends from then on.
* A rejected block prints `REJECTED block …` with Core's reason, and the
  node stays on the valid chain. Please report it: either the block or
  shorproof is wrong.
* `--connect HOST:PORT` uses another peer, e.g. your own SHRINCSnet Core
  node (`--connect 127.0.0.1:38333`).
* `--import ~/.bitcoin/signet/blocks/blk00000.dat` validates a SHRINCSnet
  Core node's block files without the network (repeat `--import` for each
  file; the `xor.dat` next to them is applied).
* `--data-dir DIR` stores the chain elsewhere.

As a service, like the interface above:

```ini
# ~/.config/systemd/user/shorproof-node.service
[Unit]
Description=shorproof node (SHRINCSnet, test network)

[Service]
ExecStart=%h/.cargo/bin/shorproof node
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload && systemctl --user enable --now shorproof-node
journalctl --user -u shorproof-node -f      # its log
```

### As a Rust library

```toml
[dependencies]
shorproof = { git = "https://github.com/Silexperience210/shorproof" }
```

```rust
let cfg = shorproof::forks::Config::from_toml(&std::fs::read_to_string("my-forks.toml")?)?;
shorproof::verify_transaction(&tx, &spent_outputs, cfg.consensus_flags(height))?;
```

## 7. Re-check real SHRINCSnet transactions yourself

The node above does it for every block. Without it:

```sh
python3 scripts/fetch_shrincsnet_sample.py sample.json      # ~6000 txs from the public explorer
cargo run --release --example verify_blocks -- sample.json shrincsnet
```

Expected output: every transaction accepted ("0 rejected"), and every
tampered copy rejected ("N/N").

## 8. Inside the Floresta node

See [`integrations/floresta/README.md`](integrations/floresta/README.md). In
short:

1. Apply `0001-floresta-chain-add-shorproof-script-validation-backend.patch`
   on Floresta `29f8ea2` with `git am`.
2. Run the tests with:

```sh
cargo test -p floresta-chain --no-default-features --features shorproof,flat-chainstore,test-utils --release
```

All 225 tests should pass, including one that enforces `csfs_pq` through
Floresta. Floresta syncs only from Utreexo peers, which SHRINCSnet does not
have: to follow SHRINCSnet, use `shorproof node`.

## 9. Fuzzing (optional)

```sh
./scripts/install.sh --no-test --no-install --with-fuzz
cd fuzz
cargo run --release --example fuzz_seeds --manifest-path ../Cargo.toml   # seed inputs
cargo +nightly fuzz run -O -s none shrincs_mutate -- -max_total_time=600
```

Targets: `shrincs_verify`, `shrincs_mutate`, `checksigmux_softfork`,
`p521_mutate`, `shrincsnet_dialect`. A crash leaves a file in
`fuzz/artifacts/`. Please report it.

## 10. Troubleshooting

| Symptom | Fix |
|---|---|
| `rustc X is too old` / `requires rustc 1.85` | `rustup update stable` |
| `failed to run custom build command for secp256k1-sys` | install a C compiler (`build-essential`) |
| Tests seem stuck | they are slow in debug mode: always use `--release` |
| `shorproof: command not found` | add `~/.cargo/bin` to `PATH` (`. ~/.cargo/env`) |
| `Locked(...)` from `shrincs-sign` | another signer runs, or one crashed. Check that none runs, then delete the `.lock` file |
