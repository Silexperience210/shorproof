# Threat model: what shorproof protects, and what it does not

Shorproof is experimental consensus code for test networks. This page exists so
that nobody reads more into it than it does. Its one-line pitch — protecting
Bitcoin from quantum computers — is about **new outputs that opt in**, not about
Bitcoin as it stands today.

## What it does protect

A P2MR output (`witness v2`, `bc1z…`/`tb1z…`) spends through an explicit script
tree, and no public key is revealed until the spend. With a `0xc2` leaf holding
a SHRINCS key (or a hybrid SHRINCS + P-521 + secp256k1 key), the spend does not
depend on elliptic curves at all:

* the signature verifies with SHA-256 only, so Shor's algorithm has nothing to
  attack;
* the transaction that spends it does not leak a key that a future quantum
  computer could use, because the leaf is chosen at spend time;
* the hybrid shapes keep working if only one of the schemes breaks.

That is the whole of the guarantee: **coins received on such an output, and
spent through such a leaf, are not exposed to an ECC break.**

## What it does not protect

* **Coins that already exist.** A quantum computer attacking secp256k1 needs a
  public key. Every Taproot (P2TR) output with a key path has one in its
  output; every address that has ever spent has revealed one. No soft fork can
  retract that: those coins have to be *moved*, which reveals the key again.
  P2MR protects what you receive after you start using it.
* **Address reuse.** Reusing a P2MR address is not the leak that reusing a P2TR
  address is, but a spent leaf is public from then on. Treat a leaf like a key:
  use it once.
* **The rest of the network.** With `bip360` on, old (non-P2MR) outputs still
  spend with secp256k1, and miners still enforce today's rules. A node that
  enforces rules miners do not enforce can be split off the chain: this is a
  test-network tool, not something to run against mainnet peers.
* **The migration itself.** Whatever the proposal, the hard part is social and
  operational: deciding who moves first, how long the old rules stay valid, and
  what happens to coins whose keys are already exposed.
* **Your key management.** The interface stores SHRINCS secret keys as files
  readable by your user only, unencrypted. There is no hardware wallet, no
  passphrase, no backup scheme.

## The state counter is not a detail

SHRINCS is stateful for its small signatures. Reusing a counter lets anyone
forge a signature for that key. So:

* never copy, back up, restore, or clone a `.state` file;
* never run two signers on the same state;
* if the state is lost, the signer falls back to the large stateless signature
  by itself — that is slower but safe.

The stateful path is only safe if that rule is never broken. Any use beyond a
test network needs a state store that cannot be rolled back, which no file can
guarantee.

## The Tripwire depends on a test network

The Tripwire (a SHRINCSnet rule: the block that spends its output disables the
ECC leaf for all later blocks) is watched by `shorproof node`. It exists on
SHRINCSnet, not on Bitcoin, and no such rule has been proposed for mainnet.
P-521 is where the risk concentrates: it is a classical curve, and its
verification is the expensive one (1.6 ms per check measured here).

## Cost and policy limits that are still open

* SHRINCSnet charges 50 sigops units per signature, whatever the scheme. That
  hides a real gap: 17–22 µs for a stateful SHRINCS check, 110 µs stateless,
  28.5 µs for Schnorr, 1.6 ms for P-521.
* A SHRINCS signature, even the smallest, exceeds today's 520-byte stack
  element limit; leaf `0xc2` raises it to 6,000 in this implementation.
* On SHRINCSnet, a single-leaf tree and any leaf version other than `0xc2`/`0xc4`
  are anyone-can-spend. Use at least two leaves and no `c0` leaf there.

## One switch has no spec at all

`csfs_pq` is shorproof's own idea, not a proposal: a post-quantum
`OP_CHECKSIGFROMSTACK`, so that an oracle's or a vault's attestations survive a
quantum computer. No BIP describes it, nobody has reviewed it, and no test
network runs it. It stays in the tree to be discussed, off by default;
`shorproof flags` and the Rules tab print a warning whenever it is enabled.
Nothing should be built on it.

## Status

Not reviewed, not audited. Signing is not constant time in every path (the
constant-time checks cover the SHRINCS and P-521 signers under valgrind, and
`ct` documents what is measured). The proposals it follows are drafts and may
change. Test networks only, never real funds.
