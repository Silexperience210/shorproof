# Instructions for AI agents working on shorproof

Read this before changing anything. Humans: see README.md and INSTALL.md.

## What this is

A Rust Bitcoin script engine, a port of Bitcoin Core's interpreter. It adds
post-quantum soft forks, each behind a `[forks]` switch: P2MR (BIP 360),
SHRINCS, P-521, the CHECKSIGMUX and SHRINCSnet dialects, an experimental
post-quantum CSFS, plus CTV and CSFS. It is **consensus code**: a wrong
answer can split a node from the network or make coins stealable.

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
```

Other commands:

* Regenerate the CHECKSIGMUX vectors after an intended rule change:
  `SHORPROOF_REGEN_VECTORS=1 cargo test --release --test checksigmux_vectors`
* Benchmarks: `cargo run --release --example shrincs_bench`
* Live-chain check: `python3 scripts/fetch_shrincsnet_sample.py s.json && cargo run --release --example verify_blocks -- s.json shrincsnet`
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

## Invariants that are easy to break

* `shrincsnet` and `checksigmux` are mutually exclusive: both define leaf
  0xc2.
* New consensus rules must only **restrict**. Anything valid with a rule
  on must stay valid with it off; `fuzz/checksigmux_softfork` checks this.
* Policy ⊆ consensus. Anything accepted with `STANDARD` flags must be
  accepted without them.
* The `p521` crate stays at 0.13. Version 0.14 needs Rust 1.87 and would
  break the MSRV and Floresta.
* The Floresta patch passes 32-bit flags. Rules above bit 31 (`csfs_pq`)
  are refused there.
* `shorproof ui`:
  * it binds to 127.0.0.1 by default;
  * every API call checks the start-up token;
  * mainnet addresses stay disabled;
  * the "test networks only" banner stays on every page;
  * no external scripts, fonts or CDNs (the CSP forbids them);
  * strings are translated client-side, so new text needs both `en` and
    `fr`.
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

1. Sync Floresta + shorproof as a full SHRINCSnet node: custom signet
   challenge, P2MR activation config, Tripwire watching.
2. Node-policy rules outside script flags, e.g. SHRINCSnet's
   witness-element limits.
3. Wire 64-bit flags (`csfs_pq`) into the Floresta patch.
4. Follow the drafts: a SHRINCS flag byte and cost from a BIP, and the
   CHECKSIGMUX vs SHRINCSnet key types.
