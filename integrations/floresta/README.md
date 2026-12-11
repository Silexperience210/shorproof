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
# The patch depends on shorproof from GitHub; Cargo fetches it by itself.
# To work on a local checkout instead, in crates/floresta-chain/Cargo.toml:
#   shorproof = { path = "/path/to/shorproof", optional = true }
cargo test -p floresta-chain --no-default-features \
    --features shorproof,flat-chainstore,test-utils --release
```

## What was checked

With `--features shorproof`, all **225** floresta-chain tests pass, including the
ones that were previously kernel-only:

* `test_validate_full_block` validates mainnet block **866,342** with every
  script checked by shorproof: 4,863 transactions and 7,972 inputs.
* `test_validate_many_inputs_block` does the same for mainnet block
  **367,891**: 419 transactions and 20,817 inputs.
* `test_reject_block_with_too_many_sigops` (mainnet block 783,426).
* Floresta's own harness over Core's `tx_valid.json` / `tx_invalid.json`.
* Script-limit tests and the Utreexo proof-malleation test.
* `test_shorproof_csfs_pq_flag_reaches_engine`: with `csfs_pq` configured,
  a forged post-quantum `OP_CHECKSIGFROMSTACK` attestation in a SHRINCSnet
  leaf is rejected through Floresta; without it the opcode stays an
  OP_SUCCESS.

As a sanity check, a deliberately broken shorproof build makes
`test_validate_full_block` fail, so the engine really is in the loop; and
truncating the flags to 32 bits again makes the `csfs_pq` test fail.

## 64-bit script flags

With this backend, Floresta's script flags (`ScriptFlags`) are 64 bits wide,
like shorproof's, so soft forks above bit 31 reach the engine. Floresta's
sigop accounting only reads Core's low bits (P2SH, WITNESS). Without the
feature, `ScriptFlags` stays `u32` and nothing changes.

## Following SHRINCSnet

Floresta downloads blocks with Utreexo proofs, from Utreexo peers only.
SHRINCSnet's nodes are Bitcoin Core, so Floresta cannot sync it. To follow
SHRINCSnet, use `shorproof node` (see the main README).

## Enabling the soft forks

`ChainParams` gains a `forks: shorproof::forks::Config` field. It is off by
default, which gives today's rules exactly. A node that sets it, for example
`bip119 = true` with an activation height, enforces CTV from that height.

**Warning:** enforcing rules the miners do not enforce can split your node
off the network. Wiring `forks` to a `florestad` command-line option is
deliberately left out until there is an agreed activation, or a signet that
runs these rules.
