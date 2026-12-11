**Shorproof: an independent Rust implementation of P2MR + SHRINCS + P-521, checked against SHRINCSnet's chain**

Following @jamesob's "happy to run an alternate implementation that just puts the opcodes in the bag", I've been building one: https://github.com/Silexperience210/shorproof

It is a Rust script engine, a port of Bitcoin Core's interpreter. Each proposal is a `[forks]` switch with its own activation height, in the spirit of libbitcoin's `[forks]` section. With every switch off, it agrees with Core: 0 mismatches over 7.8M differential-fuzzing cases against `libbitcoinconsensus`, and Core's script/tx vectors pass. It also runs inside Floresta, a Rust Utreexo node, as its script backend. All of this design's pieces are in it, alongside CTV and CSFS.

### Compatibility with SHRINCSnet

With `shrincsnet = true` it validates P2MR the way `shrincsnet/bitcoin-dev` @ `d8b7845` does. The SHRINCS, P-521 Schnorr, hybrid and Tripwire code was written separately in Rust; the P-521 arithmetic comes from RustCrypto's `p521` crate.

- SHRINCSnet's own vectors all agree:
  - SHRINCS: 41/41
  - P-521 Schnorr: 64/64
  - `feature_p2mr.py` spends: 152/152, under consensus, under policy and with the Tripwire tripped
  - secp256k1 hybrids: 8/8, with the sighash, each signature part and its message checked
- **Mined SHRINCSnet transactions.** I sampled 5 blocks across the chain, up to height 1,483: 771 transactions with 769 P2MR inputs (766 PQC leaf, 3 ECC leaf). None were rejected. Changing one signature byte in each got 769/769 rejected.
- SHRINCS also regenerates the draft's official `keygen.csv` / `signatures_valid.csv` byte for byte (matching the published fingerprints, draft `4a01ad5`). It agrees with SHRINCSnet's vectors from `f6ec72b`.
- Fuzzing (cargo-fuzz, ~34M runs, nothing found):
  - SHRINCS and P-521 verify only the untouched signature;
  - policy stays a subset of consensus;
  - each new rule only restricts;
  - the Tripwire only ever blocks 0xc4 spends.

### Observations and questions

1. **Validation weight vs P-521 cost.** Every scheme costs 50 units per check here, as in BIP 342. P-521 verification measures 1.6 ms with RustCrypto and 0.9 ms with SHRINCSnet's C++, roughly 30–40× a secp256k1 Schnorr check. At 50 units per check, a block can hold ~80,000 checks: 70–130 s of single-core CPU if they are P-521, against ~3 s for secp256k1. SHRINCS is cheap by comparison (~0.02 ms stateful, ~0.11 ms stateless). Should P-521 get a larger per-check cost, as CHECKSIGMUX does per scheme?

2. **Differences from BIP 360 as it stands.** SHRINCSnet makes single-leaf trees anyone-can-spend, which is BIP 360 0.12. BIP 360 0.13 restored execution for them. SHRINCSnet also leaves 0xc0 undefined inside P2MR, whereas BIP 360 runs it as tapscript. Are both choices intended for the final design?

3. **Key type bytes.** The CHECKSIGMUX companion draft gives 0x02 to secp256k1 BIP-340. SHRINCSnet's 0xc2 types are a bitmask in which 0x02 is the P-521 bit, and 0x02 alone is unknown. Both agree on 0x01 = SHRINCS. It would help to converge before any BIP. In shorproof the two cannot be enabled together.

4. **A post-quantum `OP_CHECKSIGFROMSTACK`?** BIP-348 only covers 0xc0 with secp256k1. Oracles, delegation and vaults built on CSFS would lose their security along with secp256k1. As a strawman, shorproof has an experimental `csfs_pq` switch. In SHRINCSnet leaves, 0xcc becomes CSFS over the same key types: `<sig> <msg> <pubkey>`, no hash type byte, and hybrid parts weakest first, each signing `msg || previous parts`. That is the sequential combiner with `msg` in place of the sighash. Before activation it stays OP_SUCCESS204. Is this worth a draft, or should CSFS wait for a separate leaf version?

5. **Stateful signing.** `shrincs_signer` implements the draft's "On Managing State" rules:
   - the counter is persisted before a signature is returned;
   - exhaustion is recorded before the last leaf is used;
   - a missing or corrupt state means stateless only, never a reset;
   - the state file is bound to its key and protected by a lock.

   Plain files obviously cannot stop backup restores. Feedback on what a reference signer should guarantee is welcome.

There are also 24 JSON test vectors for CHECKSIGMUX 0xc2 leaves (flag 0x02 Schnorr, 0x01 SHRINCS), since the drafts list theirs as TBD: `tests/data/checksigmux/vectors.json`. Happy to adapt them to whatever format the workgroup prefers.

Caveats: unreviewed, experimental, test networks only. The repo's README lists every choice the drafts leave open. Built with help from Claude (AI); all claims above are backed by tests in the repo.
