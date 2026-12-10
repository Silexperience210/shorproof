# shorproof — the opcodes, in the bag

> *"Happy to run an alternate implementation that just puts the opcodes in the bag."*
> — James O'Beirne, 10 Dec 2026

`shorproof` is a Bitcoin script engine in Rust. It ports Bitcoin Core's
interpreter and adds the two soft forks requested by the
[ctv-csfs.com](https://ctv-csfs.com) letter:

| BIP | Opcode | Where | Switch |
|-----|--------|-------|--------|
| [119](https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki) | `OP_CHECKTEMPLATEVERIFY` (was `OP_NOP4`, `0xb3`) | all script versions | `[forks] bip119` |
| [348](https://github.com/bitcoin/bips/blob/master/bip-0348.md) | `OP_CHECKSIGFROMSTACK` (was `OP_SUCCESS204`, `0xcc`) | tapscript only | `[forks] bip348` |
| [360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) | P2MR outputs: witness v2, tapscript tree, **no key path** | new output type | `[forks] bip360` |

P2MR keeps nothing quantum-attackable in the UTXO set, and its leaves are
ordinary tapscript. A leaf can still be `<secp256k1 key> OP_CHECKSIG`, which
is the "keep secp256k1 available" position, and CTV and CSFS work inside P2MR
leaves too. One output can hold a secp256k1 path, a CTV path and a
CTV+CSFS path (see `tests/p2mr.rs`).

Each fork is a separate switch with its own activation height, like
libbitcoin's [`[forks]` section](https://libbitcoin.org/configuration/forks.html).
**Both are off by default**: with no config, the engine is meant to behave
exactly like today's Bitcoin Core.

> ⚠️ **Experimental.** This is new consensus code that has had no
> independent review. A node that enforces rules miners don't enforce can be
> split off the network. Use regtest or signet. Do not secure real funds with it.

## What it matches

The semantics follow the reference implementations named in the letter:

* CTV: bitcoin/bitcoin PR [#31989](https://github.com/bitcoin/bitcoin/pull/31989) (James O'Beirne) @ `18d71b6`
* CSFS: bitcoin/bitcoin PR [#32247](https://github.com/bitcoin/bitcoin/pull/32247) @ `ae64dce`

Unlike those two PRs, which both use flag bit 21, the two forks have separate
flag bits here so they can be enabled independently or together.

## Testing

`cargo test --release` runs:

| Suite | Vectors | Source |
|---|---:|---|
| `script_tests.json` (CTV branch) | 1 210 | Core PR #31989 |
| `script_tests.json` (CSFS branch) | 1 211 | Core PR #32247 |
| `tx_valid.json` / `tx_invalid.json` (CTV branch) | 139 / 104 | Core PR #31989 |
| `tx_valid.json` / `tx_invalid.json` (CSFS branch) | 124 / 94 | Core PR #32247 |
| `sighash.json` (legacy sighash) | 500 | Core |
| BIP-119 `ctvhash.json` (template hashes) | 400 | bitcoin/bips |
| BIP-340 vectors run through `OP_CHECKSIGFROMSTACK` | 19 | bitcoin/bips |
| BIP-360 construction (trees, roots, `bc1z` addresses, control blocks) | 13 trees | bitcoin/bips |
| BIP-360 spends: valid inputs / sighashes / invalid spends (exact error) | 12 / 10 / 11 | bitcoin/bips |
| Bitcoin Inquisition 29.x `script_tests` / `tx_valid` / `tx_invalid` (CTV **and** CSFS on) | 1 208 / 143 / 105 | Inquisition |
| Crate tests (CSFS rules, sigops budget, CTV+CSFS, P2MR bag, config) | 11 | this repo |

[Bitcoin Inquisition](https://github.com/bitcoin-inquisition/bitcoin) is the
signet where CTV and CSFS already run. Its CTV and CSFS code is identical to
the two Core PRs. 29 of its vectors exercise OP_CAT or INTERNALKEY, which are
not part of the ctv-csfs.com request. They are reported as skipped, never
silently passed.

The harness re-implements Core's `transaction_tests.cpp` and
`script_tests.cpp`, including the checks that the listed flags are maximal and
minimal and the random flag combinations. Exact script error codes are
compared, not just pass or fail.

Core's unit vectors barely exercise CSFS signature validity, because the
reference PR tests it in Python functional tests. A CSFS that accepted *any*
signature, or skipped the sigops budget, would still pass all of Core's JSON
vectors. The crate tests close that gap. Eight bugs were injected on purpose
(CSFS accepting any signature, no sigops budget, hashing the message, CSFS
allowed in segwit v0, CTV ignoring scriptSigs or the input index, and two
activation bugs). The test suite catches all eight. Five more were injected
into P2MR: no control-byte low-bit check, an annex allowed with two elements,
depth 129, the annex left out of the sighash, and unknown leaf versions
failing. All five are caught.

### Differential fuzzing against Bitcoin Core

`diff/` is a separate crate that generates random scripts in four contexts:
bare, P2SH, P2WSH and tapscript. It also randomises consensus flags, version,
locktime and sequence. Each case runs through shorproof and through **Bitcoin
Core's own interpreter** (`libbitcoinconsensus` v26, built from Core's C++
sources), and any disagreement is reported:

```
cd diff && cargo run --release -- 1500000 2
```

Result so far: 7.2 million cases, **0 disagreements**. As a check, an injected
off-by-one in `OP_WITHIN` is caught within 300k cases.
(libbitcoinconsensus has no CTV/CSFS, so this checks the "forks off" baseline.)

Random scripts never carry a *valid* signature, so a second mode signs each
case with shorproof's own sighash code and asks Core to verify it:

```
cd diff && cargo run --release -- signed 250000 11
```

It covers legacy, P2SH, P2WSH, tapscript and taproot key path, with every
hash type (including non-standard legacy ones), `OP_CODESEPARATOR`,
FindAndDelete, the `SIGHASH_SINGLE` bug, high-S, uncompressed keys, annexes
and `CHECKSIGADD`. 35% of the cases are then mutated: byte flips, amounts,
sequences, hash types, other inputs' scripts. Result: 590,000 cases, **0
disagreements**, and Core accepted every unmutated ECDSA case. Injected
sighash bugs are caught: the annex left out, SINGLE/NONE sequences not
zeroed, the SINGLE "one" hash removed.

## Inside a real node: Floresta

`integrations/floresta/` holds a patch for
[Floresta](https://github.com/vinteumorg/Floresta) (Rust, Utreexo) that adds
an `shorproof` feature as an alternative to `libbitcoinkernel` for script
validation. With it, all 224 floresta-chain tests pass, including full
validation of **mainnet blocks 866,342 (7,972 inputs) and 367,891 (20,817
inputs)** with every script checked by shorproof. See
`integrations/floresta/README.md`.

## Performance

`cd diff && cargo run --release -- bench 4000`, on one core, in µs per input.
The verification work is the same, but libbitcoinconsensus also
deserializes the transaction on every call:

| | shorproof | Core (libbitcoinconsensus) |
|---|---:|---:|
| bare / P2SH / P2WSH (ECDSA) | 57 / 66 / 73 | 58 / 72 / 87 |
| tapscript / key path (Schnorr) | 80 / 38 | 84 / 44 |

With the `parallel` feature, `verify_transactions_parallel` spreads a batch's
inputs across threads, for example a block's transactions, and reports the
lowest failing transaction deterministically. It runs 1.75x faster on 2 cores.

## Using it

### Library

```rust
use shorproof::{forks::Config, verify_transaction};

let cfg = Config::from_toml(r#"
    [forks]
    bip119 = true
    bip348 = true
    bip360 = true
    [activation]
    bip119 = 0
    bip348 = 0
    bip360 = 0
"#)?;
verify_transaction(&tx, &spent_outputs, cfg.consensus_flags(height))?; // block validity
verify_transaction(&tx, &spent_outputs, cfg.policy_flags(height))?;    // mempool policy
```

### CLI

```
$ shorproof ctv-hash <tx-hex> [input-index]
$ shorproof verify --tx <tx-hex> --spent <spk-hex>:<sats> [--config forks.toml] [--height N] [--policy]
$ shorproof flags --config forks.toml
$ shorproof p2mr [--hrp bc|tb|bcrt] <leaf-script-hex>...   # P2MR address + control blocks
```

Example with a bare-CTV vector from Core PR #31989:

```
$ shorproof verify --tx 0200…0000 --spent 2010618b…27cab3:16600 --policy
INVALID: input 0: DISCOURAGE_UPGRADABLE_NOPS        # today's policy: NOP4 not relayed
$ shorproof verify --tx 0200…0000 --spent 2010618b…27cab3:16600 --policy --config forks.example.toml
OK (1 input(s), policy)
$ shorproof verify --tx <same tx, one output changed> … --config forks.example.toml
INVALID: input 0: TEMPLATE_MISMATCH
```

## Design notes

* **Template hash.** A single SHA256, as in BIP-119, not a double SHA256. The
  scriptSigs hash is omitted when every scriptSig is empty. The
  variable-length parts are computed once per transaction (`TxData`), which
  BIP-119 requires to avoid quadratic hashing.
* **CSFS.** The message is not hashed (BIP-340 accepts any length). A 32-byte
  key is checked with BIP-340. An empty signature is a soft `false`. A bad
  signature makes the script fail. An unknown key type succeeds, but is
  non-standard. Every non-empty signature consumes 50 units of the BIP-342
  validation budget.
* **Policy before activation.** `OP_NOP4` is discouraged by
  `DISCOURAGE_CHECKTEMPLATEVERIFY` and `0xcc` by `DISCOURAGE_CHECKSIGFROMSTACK`,
  as in the two PRs. `flags::from_core_policy` translates a flag set written
  for today's Core, where the generic `DISCOURAGE_UPGRADABLE_NOPS` and
  `DISCOURAGE_OP_SUCCESS` flags cover these opcodes.
* After activation, CTV arguments that are not 32 bytes stay NOP-like for
  future template types, and policy keeps them non-standard.
* **P2MR** follows BIP-360's "Script Validation" text literally: at least
  two witness elements, an annex only with three or more, control block
  `1 + 32m` with `m ≤ 128`, and the control byte's low bit set to 1. The
  leaf runs under BIP-342 rules with the BIP-342 sighash. Core has no P2MR
  error codes, so the two new failures are named `P2MR_WITNESS_TOO_SHORT`
  and `P2MR_INVALID_CONTROL_BYTE`. Before activation, witness v2 stays
  anyone-can-spend, and today's policy refuses to relay it.
* **Not included:** the SHRINCS / P-521 leaf versions from the Delving
  "cryptography upgrade" design. There are no BIP drafts or vectors for them
  yet. P2MR is the base layer they would plug into.

## What this is not (yet)

shorproof on its own is a script/transaction validation engine. The node parts
(P2P, UTXO set, block checks) come from the host node. The Floresta patch
above provides them. Still to do: wire `forks` to a `florestad` option, and
sync a node against Bitcoin Inquisition's signet. Neither can be done from
this build environment, which has no P2P network access.

## License

MIT. The interpreter is a port of Bitcoin Core (MIT, © The Bitcoin Core
developers). Test vectors are from Bitcoin Core and bitcoin/bips.

---

### En bref (FR)

Moteur de script Bitcoin en Rust : c'est l'interpréteur de Bitcoin Core porté,
plus CTV (BIP-119), CSFS (BIP-348) et les sorties P2MR (BIP-360, sans clé
exposée, avec secp256k1 toujours utilisable dans les feuilles). Chacun
s'active séparément dans la section `[forks]`, et tous sont désactivés par
défaut. Il passe tous les vecteurs officiels de Core et des BIP. Il a aussi
tourné sur 7,2 millions de cas aléatoires et 590 000 cas signés comparés à
l'interpréteur de Core, sans aucune divergence. Il est compatible avec les
vecteurs de Bitcoin Inquisition (le signet où CTV et CSFS tournent). Un patch
pour Floresta le branche dans un vrai nœud, qui valide deux blocs mainnet
complets. C'est expérimental : à utiliser uniquement sur regtest ou signet.
