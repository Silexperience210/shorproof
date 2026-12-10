# shorproof inside Floresta

`0001-floresta-chain-add-shorproof-script-validation-backend.patch` adds an
`shorproof` Cargo feature to `floresta-chain`
([getfloresta/Floresta](https://github.com/vinteumorg/Floresta), tested on
`29f8ea2`, 7 Dec 2026). With it, Floresta validates input scripts with shorproof
instead of `libbitcoinkernel`. It is the first step from "script engine" to
"alternative client".

```sh
git clone https://github.com/vinteumorg/Floresta && cd Floresta
git checkout 29f8ea2
git am /path/to/0001-floresta-chain-add-shorproof-script-validation-backend.patch
# The shorproof GitHub repository uses SHA-256 object IDs, which Cargo cannot
# fetch yet (libgit2 says "unknown remote object format 'sha256'"). Clone it with
# git, then point the dependency at the checkout in crates/floresta-chain/Cargo.toml:
#   git clone https://github.com/Silexperience210/shorproof /path/to/shorproof
#   shorproof = { path = "/path/to/shorproof", optional = true }
cargo test -p floresta-chain --no-default-features \
    --features shorproof,flat-chainstore,test-utils --release
```

## What was checked

With `--features shorproof`, all **224** floresta-chain tests pass, including the
ones that were previously kernel-only:

* `test_validate_full_block` validates mainnet block **866,342** with every
  script checked by shorproof: 4,863 transactions and 7,972 inputs.
* `test_validate_many_inputs_block` does the same for mainnet block
  **367,891**: 419 transactions and 20,817 inputs.
* `test_reject_block_with_too_many_sigops` (mainnet block 783,426).
* Floresta's own harness over Core's `tx_valid.json` / `tx_invalid.json`.
* Script-limit tests and the Utreexo proof-malleation test.

As a sanity check, a deliberately broken shorproof build makes
`test_validate_full_block` fail, so the engine really is in the loop.

## Enabling the soft forks

`ChainParams` gains a `forks: shorproof::forks::Config` field. It is off by
default, which gives today's rules exactly. A node that sets it, for example
`bip119 = true` with an activation height, enforces CTV from that height.

**Warning:** enforcing rules the miners do not enforce can split your node
off the network. Wiring `forks` to a `florestad` command-line option is
deliberately left out until there is an agreed activation, or a signet that
runs these rules.
