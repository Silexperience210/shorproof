# Review request: Shorproof (draft — to be sent by the owner, nowhere published by the agent)

Two versions below: a message for James O'Beirne and the SHRINCS / SHRINCSnet
authors, and a three-line version for a DM or a reply. Nothing here asks for an
endorsement, a link or a repost: it asks for corrections.

---

## Long version (email, Delving message, or GitHub issue)

Subject: An independent implementation of P2MR + SHRINCS — could you tell me
what is wrong with it?

Hello,

I built an independent implementation of P2MR and SHRINCS, and of the wider
SHRINCSnet dialect, in Rust: https://github.com/Silexperience210/shorproof

It exists to be a testbed, not a product. My reason for writing is not to
announce it. It is to ask people who understand this better than I do to point
at what is wrong, and I would rather hear it now than after anyone relies on it.

**What it can show so far.** With `shrincsnet = true` it validates the SHRINCSnet
chain the way your `bitcoin-dev` branch does: every SHRINCS, P-521, hybrid and
Tripwire vector of yours agrees; every mined transaction I have replayed is
accepted (203,801 transactions from blocks 1,092–1,652, 0 rejected, and the
tampered copies all rejected); and `shorproof node --reverify`, run from genesis
to height 1,843 with every script re-checked, ends on the same tip hash and the
same number of unspent outputs as your Core node at that height.

**What it is not.** It is not reviewed, not audited, and not something I would
put a satoshi behind. It was written mostly by an AI coding agent under my
direction, which is exactly why I am asking for a human read: the failure mode
of that kind of code is to be plausible and self-consistent. Please assume it is
wrong until someone here says otherwise. `docs/threat-model.md` is my own list of
what it does not protect — including the obvious one, that it protects newly
received outputs and cannot retract a key already in the UTXO set.

**Three places where I had to guess, and may well have guessed wrong.**

1. Validation cost. Every scheme costs 50 units per check, as in BIP 342. I
   measure 1.6 ms for P-521 against 28.5 µs for a Schnorr check, so a block of
   P-521 checks would be 70–130 s of single-core CPU. Should P-521 cost more, as
   CHECKSIGMUX charges per scheme?
2. Single-leaf trees and leaf `0xc0`. SHRINCSnet makes single-leaf trees
   anyone-can-spend (BIP 360 0.12) and leaves `0xc0` undefined inside P2MR;
   BIP 360 0.13 executes both. Is that intended to stay as it is?
3. Key type bytes. CHECKSIGMUX gives `0x02` to secp256k1 Schnorr; SHRINCSnet's
   bitmask uses `0x02` for the P-521 bit. In shorproof the two dialects cannot be
   enabled together. Is one of them going to move?

**What I am asking for.** Fifteen minutes of someone's attention on those three
points, and any correction you feel like sending. I will run any test you want on
it. I am not asking for an endorsement or a link, and if the right answer is
"stop, this is not useful", that is a useful answer too.

If it helps: with only `bip360`, `checksigmux` and `shrincs` on, it applies P2MR
and SHRINCS and nothing else, which is the pair Hashcover proposes — so it can be
used to measure that proposal's cost without any of the other switches.

Thank you for the drafts; they are unusually readable.

---

## Short version (DM or reply)

Built an independent implementation of P2MR + SHRINCS (and the SHRINCSnet
dialect) as a testbed: github.com/Silexperience210/shorproof. Unreviewed,
AI-assisted, test networks only — I am not asking for a link. I would value a
correction on three things: whether P-521 should cost more than 50 units per
check (I measure 1.6 ms against 28.5 µs for Schnorr), whether single-leaf trees
and `0xc0` should stay anyone-can-spend, and who moves between CHECKSIGMUX's
`0x02` and SHRINCSnet's `0x02`.
