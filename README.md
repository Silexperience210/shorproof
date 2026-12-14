# shorproof — Bitcoin script, out of Shor's reach

`shorproof` is a Bitcoin script engine in Rust, built for **protecting Bitcoin
against quantum computers** — that is, protecting the outputs you receive
through the new rules, not the coins that already exist: read
[docs/threat-model.md](docs/threat-model.md) first, it says what this does and
does not do. It ports Bitcoin Core's interpreter and adds,
each behind a `[forks]` switch, the pieces of the current post-quantum
proposals:

| Switch | What | Spec |
|---|---|---|
| `bip360` | **P2MR** outputs: witness v2, script tree, **no key path**, so no public key sits in the UTXO set waiting for Shor's algorithm | [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) |
| `checksigmux` | **Leaf version 0xc2** in P2MR: each public key starts with a *scheme flag byte*; flag `0x02` = BIP-340 Schnorr | pqc-workgroup drafts "CHECKSIG Multiplexer" and "Multi-Scheme Flag 0x02" |
| `shrincs` | **SHRINCS** post-quantum signatures (hash-based, SHA-256 only) as a 0xc2 scheme | [SHRINCS draft BIP](https://github.com/SHRINCS/shrincs-bip) — flag byte and cost are **experimental** (see below) |
| `shrincsnet` | **The SHRINCSnet dialect** of the Delving ["Design for a Bitcoin cryptography upgrade"](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338) (Poinsot, Wuille et al.), as run on the public [SHRINCSnet](https://shrincsnet.com) signet. PQC leaf 0xc2 has SHRINCS, SHRINCS+P-521 and SHRINCS+P-521+secp256k1 keys. ECC leaf 0xc4 has **P-521 Schnorr** keys. The **Tripwire** can switch the ECC leaf off | [shrincsnet/bitcoin-dev `doc/p2mr-pqc.md`](https://github.com/shrincsnet/bitcoin-dev/blob/26-12-08-p2mr-shrincs-p521/doc/p2mr-pqc.md) |
| `checkshrincs` | **`OP_CHECKSHRINCS*` in tapscript** (leaf 0xc0): Hashcover's proposal — three opcodes carved out of `OP_SUCCESS210`–`212`, a bare 48-byte SHRINCS key, `key_version` 0x03, and stack elements up to 6 000 bytes in those scripts | [Hashcover `bip-checkshrincs`](https://github.com/bitcoin-hashcover/bips/blob/checkshrincs-clarifications/bip-checkshrincs.md) — draft, and its code and text disagree (see the status table) |
| `csfs_pq` | **Post-quantum `OP_CHECKSIGFROMSTACK`** in SHRINCSnet leaves: BIP-348 carried over to SHRINCS, the hybrids and P-521, e.g. for oracles whose attestations survive a quantum computer | **shorproof proposal, no draft yet** (see below) |
| `bip119` | `OP_CHECKTEMPLATEVERIFY` | [BIP-119](https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki) |
| `bip348` | `OP_CHECKSIGFROMSTACK` (tapscript 0xc0) | [BIP-348](https://github.com/bitcoin/bips/blob/master/bip-0348.md) |

### What has a spec, and what does not

| Status | Switches | What it means |
|---|---|---|
| **BIP number** | `bip360`, `bip119`, `bip348` | A published BIP. The rules here follow it; disagreements are bugs. |
| **Draft** | `checksigmux`, `shrincs`, `shrincsnet` | A draft or a running dialect, pinned to a commit (versions below). May change; the pin is in this README. |
| **Draft, code and text disagreeing** | `checkshrincs` | Hashcover's `bip-checkshrincs` is a draft whose branch settles two points its text leaves open: the weight is 75 per stateful and 750 per stateless check (the text says "500 (provisional)"), and the 6 000-byte element limit applies to pushes and copies too (the text says large elements may be consumed but never produced). This engine follows the **code**, because the proposal's own 90 test vectors encode it, and warns whenever the switch is on. |
| **No draft — research** | `csfs_pq` | **Nobody has proposed this.** It is shorproof's own idea, written down to be discussed: a post-quantum `OP_CHECKSIGFROMSTACK` so that an oracle's attestations survive a quantum computer. It is off by default, it has no BIP, no reviewer and no test network running it, and the `flags` command prints a warning whenever it is enabled. Treat it as an experiment, not as a proposal to deploy. |

It started from James O'Beirne's *"Happy to run an alternate implementation
that just puts the opcodes in the bag"* (10 Dec 2026). The idea is the same:
every proposal is a switch with its own activation height, like libbitcoin's
[`[forks]` section](https://libbitcoin.org/configuration/forks.html). **Everything
is off by default**: with no config, the engine behaves exactly like today's
Bitcoin Core.

> ⚠️ **Experimental.** New consensus code, no independent review, and the
> post-quantum BIPs are still drafts. A node that enforces rules miners don't
> enforce can be split off the network. Use regtest or signet. Do not secure
> real funds with it.

**Install:** see [INSTALL.md](INSTALL.md) (one command: `./scripts/install.sh`).
AI agents working on this repository: read [AGENTS.md](AGENTS.md) first.

**New to this?** [`docs/demo/index.html`](docs/demo/index.html) is an
interactive explainer, in English and French, with no keys and no server. Open
the file in a browser. It shows what Shor's algorithm can attack, how a P2MR
tree hides its unused scripts, how SHRINCS signature sizes change as a key is
used, how hybrid keys hold up when a scheme breaks, and what the Tripwire does.

## What a quantum-safe output looks like

One P2MR output, several leaves, nothing exposed until spend:

```
leaf 0xc2:  <0x01‖SHRINCS key> OP_CHECKSIG                                   post-quantum only
leaf 0xc2:  <0x02‖Schnorr key> OP_CHECKSIGVERIFY <0x01‖SHRINCS key> OP_CHECKSIG   hybrid: both required
leaf 0xc2:  <0x02‖Schnorr> OP_CHECKSIG <0x01‖SHRINCS> OP_CHECKSIGADD 1 OP_NUMEQUAL   either one
leaf 0xc2:  <template> OP_CTV OP_DROP <0x01‖SHRINCS key> OP_CHECKSIG           covenant + PQ key
leaf 0xc0:  <x-only key> OP_CHECKSIG                                         today's tapscript
```

The **hybrid** leaf is the conservative choice: if secp256k1 breaks, the
SHRINCS half still holds; if SHRINCS had a flaw, the Schnorr half still holds.
All five shapes are spent end to end in `tests/checksigmux.rs`.

These are the CHECKSIGMUX-dialect shapes (`checksigmux` + `shrincs`). In the
SHRINCSnet dialect (`shrincsnet`), a hybrid is a single key instead: type
0x03 (SHRINCS + P-521) or 0x07 (+ secp256k1), checked with one signature
made of the parts. P-521 keys go in 0xc4 leaves, and every check costs 50
units.

SHRINCS is stateful for small signatures, with a stateless fallback:

| Signature | Size (+1 hash_type byte) | Verify (1 core, SHA-NI) | Sigops cost |
|---|---:|---:|---:|
| BIP-340 Schnorr | 64 | 28.5 µs | 50 |
| SHRINCS stateful, leaf at depth *d* | 548 + 16(*d*−1) | 17–22 µs | 150 + *d* |
| SHRINCS stateless (state lost or exhausted) | 5 777 | ~110 µs | 1 500 |

(`cargo run --release --example shrincs_bench`.) Every SHRINCS signature,
even the smallest (549 bytes with its hash_type), exceeds today's 520-byte
element limit. That is why leaf 0xc2 raises it to 6 000.

## Compatible with SHRINCSnet, checked on its real chain

With `shrincsnet = true`, shorproof validates P2MR exactly like the
SHRINCSnet node (`shrincsnet/bitcoin-dev` @ `d8b7845`). That node is the
prototype that SeedSigner, ZeusLN and other wallets already sign for.

| Check | Result |
|---|---|
| Their SHRINCS vectors (draft `f6ec72b`; shorproof follows the newer `4a01ad5`) | 41/41 |
| Their P-521 Schnorr vectors | 64/64 |
| Their `feature_p2mr.py` spends, under consensus, policy and a tripped Tripwire | 152/152 |
| Their secp256k1-hybrid vectors: keys re-derived from the secret keys, sighash with `key_version`, each signature part, full spend | 8/8 |
| Tripwire key, derived independently | identical |
| **Transactions mined on SHRINCSnet** (5 blocks sampled across the chain, up to height 1,483): 766 PQC-leaf and 3 P-521-leaf inputs | **771 accepted, 0 rejected** |
| The same transactions with one signature byte changed | 769/769 rejected |
| **The whole SHRINCSnet chain**, genesis to height 1,768 (1.53 GB), as a node checks it: proof of work, the signer's signature, UTXO set, all 462,892 inputs (444,680 PQC-leaf and 8,591 ECC-leaf P2MR spends) | **every block valid**, same tip as mempool.shrincsnet.com, 30 s |
| Every one of those 462,314 mined transactions through SHRINCSnet's relay policy (`shorproof::policy`) | **all standard** |

31 of those mined transactions are kept in `tests/data/shrincsnet/` as a
regression test, and so are its first 556 blocks (`chain-0-555.blk`).
`examples/verify_blocks.rs` re-checks a fresh sample, `examples/replay_chain.rs`
a whole chain file, `examples/policy_scan.rs` the relay policy.

P-521 Schnorr follows SHRINCSnet's spec: BIP-340 carried over, with 66-byte
keys, 132-byte signatures and SHA-512 tagged hashes. It is built on
RustCrypto's `p521` crate (`src/p521.rs`).

**Validation cost.** SHRINCSnet charges 50 budget units per signature, as
BIP 342 does, for every scheme, and its doc notes that the rule ignores the
difference. Measured here (`examples/shrincs_bench.rs`, one core):

* P-521 Schnorr: 1.6 ms per check with RustCrypto, about 42× a secp256k1
  Schnorr check. SHRINCSnet's C++ takes 0.9 ms.
* SHRINCS: 0.02 ms (stateful) to 0.11 ms (stateless).

At 50 units per check, a block can hold roughly 80,000 checks. That is
70–130 s of single-core CPU if they are P-521, against about 3 s for
secp256k1. Per-scheme costs, as in CHECKSIGMUX, would close that gap.

Where the dialects differ:

* **Single-leaf trees.** SHRINCSnet follows BIP 360 0.12: they are
  anyone-can-spend. The `bip360` switch alone follows 0.13 (executed).
* **Leaf 0xc0.** SHRINCSnet leaves it undefined in P2MR; BIP 360 runs it as
  tapscript.
* **Key types.** SHRINCSnet's 0xc2 key types are a bitmask (0x01 SHRINCS,
  0x02 P-521, 0x04 secp256k1). In the CHECKSIGMUX draft, 0x02 is secp256k1
  Schnorr. The two cannot both define 0xc2, so the config refuses
  `shrincsnet` together with `checksigmux`.

## A validating SHRINCSnet node

`shorproof node` follows SHRINCSnet over the Bitcoin P2P protocol and checks
every block with shorproof's own code (`src/chain/`, a port of Core's
`CheckBlock`, `ContextualCheckBlock` and `ConnectBlock`):

* proof of work, difficulty retargets, timestamps, block version;
* the block signer's signature (BIP325 signet challenge);
* merkle root (with the CVE-2012-2459 check), witness commitment, weight,
  sigops;
* every transaction against the node's own UTXO set: amounts, coinbase
  maturity, BIP30, BIP34, absolute and relative lock times (BIP68);
* every script, with P2MR in the SHRINCSnet dialect;
* **the Tripwire.** When a block spends the Tripwire output, the node prints
  an alert and rejects ECC-leaf (0xc4) spends from the next block on, as
  SHRINCSnet's Core does. Undoing that block (reorganisation) re-enables
  them.

```
$ shorproof node
shorproof node: shrincsnet (test network only), data in ~/.shorproof/shrincsnet
connected to …:38333
block 500 00000123…  (1 txs, 0 P2MR inputs)
…
```

The valid chain goes to `~/.shorproof/shrincsnet/blocks.dat` (Core's block
file layout); `status.json` next to it holds the height, tip, sync state and
Tripwire state. Restarting reloads it in about 4 s. Options:

* `--connect HOST:PORT`: another peer, e.g. your own SHRINCSnet Core node;
* `--import FILE`: validate block files, e.g. a Core node's
  `blocks/blk00000.dat` (its `xor.dat` key is applied);
* `--reverify`: re-run the scripts of stored blocks;
* `--exit-when-synced`, `--offline`.

It handles reorganisations up to 288 blocks deep and talks to one peer at a
time. It does not relay transactions, serve blocks, keep a mempool or a
wallet. Tests (`tests/chain.rs`, `tests/node.rs`): the real first 556 blocks,
one test per consensus rule, the Tripwire, a P2P sync against a mock peer
that replays real blocks, a restart, a reorganisation and an invalid block.
19 bugs injected on purpose (15 in block validation, 4 in the node) were all
caught.

**Not yet run against the live network.** The machine that built it cannot
open P2P connections, so the whole chain was checked by importing it (table
above). The first live `shorproof node` run is yours; please report any
rejected block.

Floresta, the other way to run shorproof in a node (below), downloads blocks
only from Utreexo peers, and SHRINCSnet has none.

## Relay policy

`shorproof::policy` ports SHRINCSnet's standardness rules: P2MR outputs are
standard, a P2MR spend must not carry an annex, ECC-leaf witness items are at
most 197 bytes, and the script flags gain P2MR (and `P2MR_ECC_DISABLED` once
the Tripwire is tripped). Around them it ports Core's `IsStandardTx`,
`ValidateInputsStandardness`, `IsWitnessStandard`, the sigops limit and the
dust rules. `shorproof verify --policy` with `shrincsnet = true`, and the
interface's policy box, use it. Fees, TRUC, packages and RBF are mempool
rules and are not ported. `tests/policy.rs` checks each rejection, each time
on a transaction that consensus accepts; 7 injected bugs were caught.

## Post-quantum `OP_CHECKSIGFROMSTACK` (experimental proposal)

BIP-348 only defines CSFS for tapscript (0xc0), with secp256k1 keys. So an
oracle, a delegation or a vault that relies on CSFS loses its security when
secp256k1 falls. With `csfs_pq = true`, opcode 0xcc in SHRINCSnet leaves
(0xc2, 0xc4) becomes `OP_CHECKSIGFROMSTACK` over those leaves' key types:

* `<sig> <msg> <pubkey>`, with `msg` of any length;
* no hash type byte, since there is no transaction digest;
* a hybrid key's parts come weakest first, each signing `msg` followed by
  the previous signature bytes. This is the same sequential combiner as
  `OP_CHECKSIG`, with `msg` in place of the signature hash.
* 50 budget units per non-empty signature; an empty signature pushes false;
  unknown key types succeed and are non-standard; a malformed known type
  fails.

Before activation, 0xcc stays `OP_SUCCESS204` there, so this is a soft fork.
As in BIP-348, nothing separates these signatures from `OP_CHECKSIG` ones.
An oracle key must therefore not also guard coins, and every stateful
SHRINCS signature uses up a state counter. `tests/csfs_pq.rs` spends a
post-quantum oracle + owner script. Nobody has proposed this yet: it is here
to be discussed.

## How it is checked

`cargo test --release` runs:

| Suite | Vectors | Source |
|---|---:|---|
| **SHRINCS `keygen.csv` / `signatures_valid.csv`**, rebuilt byte for byte and matched against the official SHA-256 fingerprints | 6 keys / 6 signatures | SHRINCS repo @ `4a01ad5` |
| **CHECKSIGMUX + SHRINCS end-to-end spends** (stateful, stateless, hybrid, 1-of-2, CTV, activation, policy, 6000-byte limit, sigops budget) | 8 tests | this repo |
| **Stateful signer** (`shrincs_signer`): no leaf reuse, persist-before-return, restart, no reset, lost/corrupt state → stateless, wrong key, lock, failed write signs nothing; 6 injected bugs caught | 6 tests | this repo |
| **Shareable CHECKSIGMUX vectors** `tests/data/checksigmux/vectors.json`: signed transactions + flags + expected result, for other implementations (the drafts list theirs as TBD) | 24 cases | this repo |
| BIP-360 construction (trees, roots, `bc1z` addresses, control blocks) | 13 trees | bitcoin/bips |
| BIP-360 spends: valid inputs / sighashes / invalid spends (exact error) | 12 / 10 / 11 | bitcoin/bips |
| `script_tests.json` (CTV branch / CSFS branch) | 1 210 / 1 211 | Core PRs #31989 / #32247 |
| `tx_valid.json` / `tx_invalid.json` (CTV / CSFS branches) | 139+124 / 104+94 | Core PRs |
| `sighash.json` (legacy sighash) | 500 | Core |
| BIP-119 `ctvhash.json` | 400 | bitcoin/bips |
| BIP-340 vectors through `OP_CHECKSIGFROMSTACK` | 19 | bitcoin/bips |
| Bitcoin Inquisition 29.x `script_tests` / `tx_valid` / `tx_invalid` | 1 208 / 143 / 105 | Inquisition |
| **`bitcoin-hashcover/shrincs-native` corpus**: 21 vectors accepted, then their negative harness ported as-is — 565 altered signatures, public keys, messages and contexts, plus 5 malformed API inputs, all rejected | 591 checks | shrincs-native @ `60891bd4` |

**SHRINCS without running the reference.** The SHRINCS repository publishes
only the SHA-256 fingerprints of its vector files. shorproof's Rust SHRINCS,
written from the specification, regenerates both files (same inputs, same CSV
format) and gets **exactly the published fingerprints**. That means its key
generation, both signing paths and its encoding are bit-for-bit identical to
the reference, and its own verifier accepts all of them.

**Rejecting what must be rejected.** The SHRINCS vectors above are all *valid*
signatures: they show the verifier accepts. `bitcoin-hashcover/shrincs-native`
publishes a corpus with a negative harness — bytes flipped at critical
positions of the signature, a signature truncated by one byte then extended by
one, `pk_seed` / `sl_root` / `sf_root` altered, message and context changed,
48-byte public keys turned into 47 and 49, a 256-byte context, an empty
signature, a leaf index outside the tree. The harness is ported as-is
(`tests/shrincs_native_corpus.rs`) and counts **591 checks**, the exact total
shrincs-native reports for its own suite: 21 valid vectors accepted (10
stateful, 11 stateless), 565 alterations rejected, 5 malformed inputs
rejected. Both implementations therefore reject the same inputs, item for
item.

**Mutation testing.** Bugs are injected on purpose to prove the tests would
notice. All of them were caught:

* 8 in CHECKSIGMUX:
  * the wrong `key_version`
  * SIGHASH_DEFAULT accepted
  * the 520-byte limit kept
  * reserved flags failing
  * bad signatures ignored
  * a stateless cost of 50
  * budget checked after the signature result
  * 0xc2 enforced before activation
* 5 in P2MR
* 8 in CTV/CSFS
* 3 in sighash
* 15 in block validation, 4 in the node, 7 in relay policy (see above)

**Constant-time signers.** `examples/ctime.rs` runs SHRINCS key generation and
signing (stateful and stateless) and P-521 signing under valgrind, with the
secret keys marked as undefined memory. Memcheck then reports any branch or
memory access that depends on a secret; it reports none (CI job `ctime`). Only
values a signature publishes are declassified (`src/ct.rs`). An injected
branch on the nonce's parity is caught. This is libsecp256k1's method; it
checks the code this compiler produces for x86-64, not every target. Copies of
secret keys made while signing are wiped.

**Coverage-guided fuzzing (libFuzzer, `fuzz/`).** Three targets, 0 crashes
and 0 property violations:

* `shrincs_verify`: arbitrary bytes into SHRINCS verification, no panic
  (13.4 million runs).
* `shrincs_mutate`: valid stateful and stateless signatures, edited by the
  fuzzer. Edits can touch the signature, message, key or context, and the
  signature can be truncated or extended. Verification must accept *only*
  the untouched signature: no malleability, no false acceptance (15.3 million
  runs).
* `checksigmux_softfork`: random 0xc2 scripts with real Schnorr and SHRINCS
  signatures. Two properties are checked:
  * policy ⊆ consensus;
  * each new rule only *restricts*. Anything valid with SHRINCS defined is
    valid with flag 0x01 reserved, then with no scheme defined, then with
    0xc2 unknown. This is the soft-fork property (3.8 million runs; the
    corpus holds valid spends at every level).

Two more cover the SHRINCSnet code, with no crash and no violation:

* `p521_mutate`: P-521 Schnorr signatures, arbitrary or edited; only the
  untouched one verifies (549,000 runs).
* `shrincsnet_dialect`: random 0xc2/0xc4 scripts over every key type (valid,
  malformed, unknown), with real SHRINCS, hybrid and P-521 signatures.
  Policy ⊆ consensus; the Tripwire only blocks 0xc4 spends and never makes
  anything valid (620,000 runs).

Run them with `cargo +nightly fuzz run -O -s none <target>`. The seeds come
from `cargo run --release --example fuzz_seeds`.

**Differential fuzzing against Bitcoin Core.** `diff/` runs every case through
shorproof and through Core's own C++ interpreter (`libbitcoinconsensus` v26):

* random scripts in bare, P2SH, P2WSH and tapscript: 7.2 million cases
* correctly signed cases with mutations: 590,000 cases

There were **0 disagreements**. Core has no P2MR or CTV, so this checks the
"forks off" baseline that everything else builds on.

Script flags are 64-bit since `csfs_pq` (bit 32). The Floresta patch passes
64-bit flags through, so `csfs_pq` is enforced there too
(`integrations/floresta/`, 225 floresta-chain tests).

**Inside a real node.** `integrations/floresta/` patches
[Floresta](https://github.com/vinteumorg/Floresta) (Rust, Utreexo) to use
shorproof for script validation. All 225 floresta-chain tests pass, including
full validation of **mainnet blocks 866,342 (7,972 inputs) and 367,891
(20,817 inputs)**. Script flags are 64 bits wide there, so `csfs_pq` is
enforced inside Floresta too (a test checks it).

## Verification cost

What a verifier costs decides whether a quantum-safe output is usable at all.
Measured on an **Intel i7-8750H** (2018, AVX2, no SHA-NI), pinned to core 2,
median of 200 samples — the same machine, the same minute, the methodology of
shrincs-native's own `bench_verify`:

| Implementation | Stateful (548 B) | Stateless (5 777 B) |
|---|---:|---:|
| shorproof (Rust) | 72.9 µs | 449 µs |
| shrincs-native `scalar` (C11) | 69.3 µs | 454 µs |
| shrincs-native `avx2` (assembly) | 13.2 µs | 88.3 µs |

The portable Rust verifier holds its own against shrincs-native's portable C
(5% slower stateful, 1% faster stateless). The 5× gap to their `avx2` backend
is vectorised SHA-256 (8 chains per YMM register) — a separate piece of work,
not a difference in the algorithm. On a Zen 5 core with AVX-512 and SHA-NI
they publish 1.73 µs and 11.98 µs, faster than `libsecp256k1`'s BIP-340
Schnorr verification (21.8 µs) for the stateful case.

Reproduce with `taskset -c 2 cargo run --release --example shrincs_verify_bench`
and, on the other side, `make all && ./build/bench_verify --backend avx2 --core 2`
in a clone of [shrincs-native](https://github.com/bitcoin-hashcover/shrincs-native).

## Design choices and open questions

The post-quantum drafts leave gaps. These are shorproof's choices, so that
reviewers can disagree with something precise:

1. **SHRINCS flag byte: `0x01`**, the value implementations of the CHECKSIGMUX
   draft use (and SHRINCSnet's SHRINCS bit). No BIP assigns one yet. It is a
   placeholder (`interpreter::MUX_FLAG_SHRINCS`) and will follow the BIP.
2. **SHRINCS sigops cost: 150 + depth (stateful), 1 500 (stateless).** The
   cost is a pure function of the signature's first byte, as CHECKSIGMUX
   requires. It is sized from the worst-case number of SHA-256 compressions,
   at about 2 per unit (a Schnorr check is 50), so it holds on CPUs without
   SHA extensions. Every SHRINCS signature is larger than its own cost, so it
   always brings enough budget to pay for itself.
3. **The two 0xc2 drafts disagree on 64-byte Schnorr signatures.** The parent
   says `signature = data ‖ hash_type` and the hash_type byte is mandatory. The
   0x02 draft also accepts 64 bytes. shorproof follows the parent: in 0xc2,
   every signature ends with a hash_type byte, never 0x00.
4. **SHRINCS context string: empty.** The message is the BIP-341/342
   signature hash. It is already domain-separated by the `TapSighash` tag,
   the leaf hash, and `key_version` = scheme flag.
5. **`OP_CHECKSIGFROMSTACK` in CHECKSIGMUX 0xc2 leaves: still
   `OP_SUCCESS204`.** BIP-348 only defines it for 0xc0, and the 0xc2 draft
   leaves that open. In SHRINCSnet leaves, the experimental `csfs_pq` switch
   defines a post-quantum CSFS (see above).
6. **0xc2 only inside P2MR.** P2TR's key path exposes a key to Shor anyway.
7. **Policy:** a reserved flag byte is refused for relay even with an empty
   signature, like unknown key types in 0xc0. Before activation, 0xc2 leaves
   are refused by `DISCOURAGE_UPGRADABLE_TAPROOT_VERSION`.
8. **Why not a bigger elliptic curve?** Curves such as secp384k1 or
   secp512k1 ("Finney") raise classical security, but Shor's algorithm breaks
   every discrete logarithm, whatever the size. Only hash-based (or other
   post-quantum) signatures help. That is why SHRINCS is used here.

Other rules, unchanged from the earlier work: the CTV template hash is a
single SHA256, computed once per transaction. CSFS charges 50 budget units per
signature. Before activation, the new opcodes are discouraged by dedicated
policy flags. P2MR follows BIP-360's "Script Validation" text step by step.

## Using it

### Graphical interface

```
$ shorproof ui
Shorproof UI: http://127.0.0.1:8521/?t=…   ← open this link in your browser
```

The page is in French or English and has four tabs:

* **Keys**: SHRINCS keys and their stateful signer.
* **P2MR address**: build an address from 0xc2, 0xc4 or 0xc0 leaves.
* **Verify**: check a transaction under any rule set. It includes a real
  SHRINCSnet transaction to try.
* **Rules**: presets, TOML, and the flags they produce.

The server listens on 127.0.0.1 only. Its API needs the random token printed
at start-up, and keys stay in `~/.shorproof/keys/` (owner-only files).
Mainnet addresses are disabled.

![shorproof ui](docs/img/ui.png)

### Library

```rust
use shorproof::{forks::Config, verify_transaction};

let cfg = Config::from_toml(r#"
    [forks]
    bip360 = true
    checksigmux = true
    shrincs = true
"#)?;                                   // checksigmux needs bip360, shrincs needs checksigmux
verify_transaction(&tx, &spent_outputs, cfg.consensus_flags(height))?; // block validity
verify_transaction(&tx, &spent_outputs, cfg.policy_flags(height))?;    // mempool policy
```

SHRINCS on its own: `shorproof::shrincs::{keygen, sign, verify}` (raw
functions: the caller supplies the state counter) and
`shorproof::shrincs_signer::Signer`, which manages the counter the way the
SHRINCS spec's "On Managing State" requires:

* the counter is written to disk (fsync, atomic rename) **before** a stateful
  signature is returned, and the last leaf is marked *exhausted* first;
* a missing, damaged or out-of-range state file means **stateless only**,
  never "start again at 0"; `Signer::create` refuses to overwrite a state file;
* the state file is bound to its public key, and a lock file stops two
  signers from using it at once.

A plain file cannot stop someone from restoring an old backup or copying it
to another machine. The spec forbids both, so don't. Signing is constant time
(checked under valgrind, see "How it is checked"); none of it is audited.

Blocks and relay: `shorproof::chain::Chain` validates and connects blocks of a
signet such as `chain::Params::shrincsnet()`; `shorproof::policy::check`
applies SHRINCSnet's relay rules to a transaction; `shorproof::node::run`
runs the P2P node.

### CLI

```
$ shorproof ui                                  # graphical interface in your browser
$ shorproof ui --token-file ~/.shorproof/ui.token --node-datadir ~/.shorproof/shrincsnet  # as a service, able to relay a spend
$ shorproof node                                # validating SHRINCSnet node (P2P)
$ shorproof shrincs-keygen --depth 8 --key-out k.key --state k.state   # EXPERIMENTAL post-quantum key + c2 leaf + state file
$ shorproof shrincs-sign --key k.key --state k.state --msg <hex>   # stateful while it is safe, then stateless
$ shorproof p2mr --hrp bcrt c2:<leaf-hex> c4:<leaf-hex> <c0-leaf-hex>…   # P2MR address + control blocks
$ shorproof verify --tx <tx-hex> --spent <spk-hex>:<sats> [--config forks.example.toml] [--height N] [--policy]
$ shorproof verify --tx-file tx.hex --spent-file spent.txt --config forks.example.toml   # large transactions
$ shorproof flags --config forks.example.toml
$ shorproof ctv-hash <tx-hex> [input-index]
```

Every input can come from a file instead of the command line. Linux caps one
argument at 128 KiB, so a transaction over about 64 kB cannot be passed as
`--tx <hex>`, and arguments are visible to other users in `ps`.

* `--tx-file`, `--spent-file` (one `<spk-hex>:<sats>` per line, in input
  order, `#` comments allowed), `--leaves-file` (one leaf per line),
  `--seed-file`, `--msg-file`, `--ctx-file`;
* `-` as FILE reads standard input (one option per run), e.g.
  `bitcoin-cli getrawtransaction <txid> | shorproof verify --tx-file - --spent-file spent.txt`;
* every hex value also accepts `@FILE`, e.g. `c2:@leaf.hex`;
* hex in a file may be split over several lines;
* error messages never print the input back (it may be a seed).

## Known limits and next steps

* **Not reviewed, not audited.** The signers are constant time on the
  valgrind check above, which is not an audit.
* **Drafts move.** The SHRINCSnet dialect follows `shrincsnet/bitcoin-dev`
  @ `d8b7845`; CHECKSIGMUX follows the pqc-workgroup drafts @ `81bcdb2`;
  SHRINCS follows the draft @ `4a01ad5`. Any of them may change.
* **The node** has not run against the live network yet (see above). It uses
  one peer at a time, relays nothing, and cannot undo more than 288 blocks.
* **Mempool rules** beyond standardness (fees, TRUC, packages, RBF) are not
  ported.
* **Upstreaming.** The CHECKSIGMUX vectors could be offered to the
  pqc-workgroup drafts once the SHRINCS flag byte and cost are settled there.

## License

MIT. The interpreter is a port of Bitcoin Core (MIT, © The Bitcoin Core
developers). Test vectors are from Bitcoin Core, bitcoin/bips, Bitcoin
Inquisition, the SHRINCS repository and shrincsnet/bitcoin-dev (MIT);
`tests/data/shrincsnet/mined_sample.json` and `chain-0-555.blk` hold
transactions and blocks mined on the SHRINCSnet signet.

---

### En bref (FR)

**Shorproof protège Bitcoin contre l'ordinateur quantique**, en Rust :

* **sorties P2MR** (BIP-360), où aucune clé publique n'est exposée
* **feuilles 0xc2** (CHECKSIGMUX), où chaque clé annonce son schéma de
  signature
* **signatures SHRINCS** post-quantiques, à base de hachage, utilisables seules
  ou **en hybride avec Schnorr**
* **le dialecte SHRINCSnet** : les règles du réseau de test public SHRINCSnet
  (SHRINCS, **P-521**, clés hybrides, Tripwire). Shorproof valide les vraies
  transactions minées sur ce réseau.
* **un CSFS post-quantique** expérimental (proposition, pas encore de BIP)

CTV et CSFS sont aussi présents. Chaque règle s'active séparément dans
`[forks]`, et tout est désactivé par défaut. Installation : voir
[INSTALL.md](INSTALL.md). Interface graphique : `shorproof ui`, puis ouvre
le lien affiché dans ton navigateur. **Nœud SHRINCSnet** : `shorproof node`
télécharge et vérifie chaque bloc du réseau (signature du signataire, UTXO,
scripts, Tripwire). Il a validé toute la chaîne, du bloc 0 au bloc 1 768. Pour
comprendre sans rien installer : ouvre
[`docs/demo/index.html`](docs/demo/index.html) dans un navigateur (page
interactive en français et en anglais).

**Fiabilité.** Le SHRINCS de Shorproof reproduit **à l'octet près** les
fichiers de test officiels. Il passe tous les vecteurs de Core, des BIP et
d'Inquisition. Comparé à l'interpréteur de Core sur des millions de cas, il
n'a montré aucune divergence. Enfin, il valide des blocs mainnet complets
dans Floresta.

Les signatures SHRINCS et P-521 sont en **temps constant**, ce que vérifie
valgrind.

**Limites.** L'octet de schéma de SHRINCS (0x01) et son coût sont des choix
expérimentaux, en attendant un BIP. Le nœud n'a pas encore tourné sur le
réseau en direct. À utiliser uniquement sur regtest ou signet.
