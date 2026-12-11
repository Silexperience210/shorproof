# Instructions for AI agents working on shorproof

Read this before changing anything. Humans: see README.md and INSTALL.md.

## What this is

A Rust Bitcoin script engine, a port of Bitcoin Core's interpreter. It adds
post-quantum soft forks, each behind a `[forks]` switch: P2MR (BIP 360),
SHRINCS, P-521, the CHECKSIGMUX and SHRINCSnet dialects, an experimental
post-quantum CSFS, plus CTV and CSFS. On top of it: block validation and a
P2P node for SHRINCSnet (`chain`, `node`), and SHRINCSnet's relay policy
(`policy`). It is **consensus code**: a wrong answer can split a node from the
network or make coins stealable.

## Hard rules

1. **Test networks only.** Never use it, or tell anyone to use it, to
   secure real funds. Never point it at mainnet coins.
2. **Everything off by default.** With no config the engine must behave
   exactly like Bitcoin Core. Never turn a switch on by default.
3. **Never weaken a test to make it pass.** If a vector fails, the code is
   wrong until proven otherwise. Do not edit vector files under
   `tests/data/` that come from upstream (Core, bips, Inquisition, SHRINCS,
   SHRINCSnet). Regenerate shorproof's own vectors only with the documented
   commands, and only after the hand-written expectations agree.
4. **Do not execute third-party code you downloaded** (scripts from other
   repositories, reference implementations) without explicit human
   approval. Reading it is fine.
5. **Do not publish for the owner.** No posts (Delving, X, mailing lists),
   no crates.io release, no making things public, unless the human asks in
   so many words. Drafts are in `docs/announce/`.
6. **Never commit secrets**: no SHRINCS secret keys or state files from
   real use, no `.env`.
7. Label experimental choices as experimental: the SHRINCS cost, `csfs_pq`,
   and anything not in a draft. Keep README's "Design choices" and "Known
   limits" in sync with the code.

## Commands (all must succeed before a commit)

```sh
cargo build --release --locked
cargo test --release --features parallel        # every line "0 failed"
cargo clippy --all-targets --features parallel   # 0 warnings
cargo fmt --check
cargo +1.85 build --release --all-targets        # MSRV; do not raise it without asking
(cd diff && cargo clippy)                         # differential fuzzer against libbitcoinconsensus
(cd fuzz && cargo +nightly fuzz build -O -s none) # fuzz targets still compile
# signers stay constant time (needs valgrind; CI job `ctime` runs it):
RUSTFLAGS="--cfg shorproof_ctime" CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  cargo build --release --example ctime --target-dir target/ctime \
  && valgrind --error-exitcode=42 target/ctime/release/examples/ctime
```

Other commands:

* Regenerate the CHECKSIGMUX vectors after an intended rule change:
  `SHORPROOF_REGEN_VECTORS=1 cargo test --release --test checksigmux_vectors`
* Benchmarks: `cargo run --release --example shrincs_bench`
* Live-chain check: `python3 scripts/fetch_shrincsnet_sample.py s.json && cargo run --release --example verify_blocks -- s.json shrincsnet`
* Whole chain from a block file (`blk*.dat` layout): `cargo run --release --features parallel --example replay_chain -- FILE`
  (or `shorproof node --import FILE --offline`); relay policy on every
  mined transaction: `--example policy_scan -- FILE`.
* Differential fuzzing against Core: `(cd diff && cargo run --release -- random 300000)`.
  It must report 0 mismatches.

## Map

| Path | Content |
|---|---|
| `src/interpreter.rs` | the script interpreter; per-dialect checksig in `eval_checksig_mux` (CHECKSIGMUX) and `eval_checksig_p2mr` (SHRINCSnet); `verify_p2mr` |
| `src/flags.rs` | script flags (`u64`); bits 0–20 are Core's |
| `src/forks.rs` | `[forks]` config, dependencies between switches |
| `src/shrincs.rs`, `src/shrincs_signer.rs` | SHRINCS; stateful signer |
| `src/p521.rs` | P-521 Schnorr (SHRINCSnet spec), Tripwire key |
| `src/p2mr.rs` | P2MR trees, addresses, Tripwire output |
| `src/sighash.rs`, `src/ctv.rs`, `src/tx.rs` | signature hashes, CTV, transaction checks |
| `tests/` | Core/BIP/Inquisition/SHRINCS/SHRINCSnet vectors, end-to-end tests |
| `fuzz/`, `diff/` | coverage fuzzers; differential fuzzer against Core |
| `integrations/floresta/` | patch making Floresta use shorproof |
| `src/ui/` | `shorproof ui`: local HTTP server (`mod.rs`, std only) + embedded page (`index.html`, FR/EN); tested by `tests/ui.rs` |
| `src/chain/` | block validation for P2MR signets (Core's `CheckBlock`/`ContextualCheckBlock`/`ConnectBlock`), UTXO set, Tripwire, undo; `pow.rs` (retarget), `signet.rs` (BIP325), `sigops.rs`; tested by `tests/chain.rs` |
| `src/node.rs` | `shorproof node`: P2P client, header tree, reorgs, `blocks.dat` + `status.json`; tested by `tests/node.rs` (mock peer in `tests/common/`) |
| `src/policy.rs` | SHRINCSnet relay policy (standardness); tested by `tests/policy.rs` |
| `src/ct.rs`, `examples/ctime.rs` | constant-time annotations and the valgrind check |

## Invariants that are easy to break

* `shrincsnet` and `checksigmux` are mutually exclusive: both define leaf
  0xc2.
* New consensus rules must only **restrict**. Anything valid with a rule
  on must stay valid with it off; `fuzz/checksigmux_softfork` checks this.
* Policy ⊆ consensus. Anything accepted with `STANDARD` flags must be
  accepted without them.
* The `p521` crate stays at 0.13. Version 0.14 needs Rust 1.87 and would
  break the MSRV and Floresta.
* The Floresta patch passes 64-bit flags (`ScriptFlags`), so rules above
  bit 31 (`csfs_pq`) reach shorproof; keep Floresta's sigop accounting on
  the low bits.
* `shorproof ui`:
  * it binds to 127.0.0.1 by default;
  * every API call checks the start-up token;
  * mainnet addresses stay disabled;
  * the "test networks only" banner stays on every page;
  * no external scripts, fonts or CDNs (the CSP forbids them);
  * strings are translated client-side, so new text needs both `en` and
    `fr`.
* `chain` follows SHRINCSnet's Core (`d8b7845`): reject reasons are Core's
  strings, and the order of checks matters (context-free before UTXO, scripts
  last). The real-chain fixture `tests/data/shrincsnet/chain-0-555.blk` must
  stay valid.
* The node never connects a block it has not fully validated, and
  `blocks.dat` only ever holds the active chain (it is truncated on
  reorganisations).
* Signers (`shrincs::sign`, `p521::sign`) stay constant time: no branch or
  memory index on secret data. Declassify (`ct::declassify`) only values that
  the signature publishes, right where they become public.
* Every new consensus rule needs:
  * a test that it fails without the rule;
  * a mutation check: inject a bug and confirm a test catches it;
  * README documentation.

## Releases

Only the owner creates releases and tags: from the GitHub Releases page, or
with `gh release create vX.Y.Z --target main --notes-file docs/release-notes/vX.Y.Z.md`.
`.github/workflows/release.yml` then tests, builds and attaches binaries for
Linux x86-64, Linux ARM64 and macOS ARM64. Before a release:

* all the commands above pass;
* the CI is green on `main`;
* `docs/release-notes/vX.Y.Z.md` is written;
* the version in `Cargo.toml` is bumped (semver; 0.x until reviewed).

## Workflow

Small commits, each with passing checks and a message that says why.
Upstream references are pinned in the README (SHRINCSnet `d8b7845`,
CHECKSIGMUX `81bcdb2`, SHRINCS `4a01ad5`, BIP 360 0.13). When an upstream
moves, update deliberately: re-run its vectors, write down what changed.

## Open work (good next tasks)

1. Run `shorproof node` against the live network and fix whatever it
   rejects (the build machine has no P2P access; the whole chain was only
   checked by import).
2. Several peers at once, and serving headers/blocks to others.
3. Mempool rules beyond standardness (fees, TRUC, packages, RBF), if the
   node ever relays transactions.
4. Follow the drafts: a SHRINCS flag byte and cost from a BIP, and the
   CHECKSIGMUX vs SHRINCSnet key types.
