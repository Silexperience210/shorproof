//! Script verification flags.
//!
//! Bits 0..=20 are identical to Bitcoin Core's `SCRIPT_VERIFY_*`. The bits above
//! are the soft forks this crate adds. They are distinct from each other, so CTV
//! and CSFS can be switched on independently (unlike the two Core PRs, which both
//! claim bit 21).

pub type Flags = u64;

pub const NONE: Flags = 0;
pub const P2SH: Flags = 1 << 0;
pub const STRICTENC: Flags = 1 << 1;
pub const DERSIG: Flags = 1 << 2;
pub const LOW_S: Flags = 1 << 3;
pub const NULLDUMMY: Flags = 1 << 4;
pub const SIGPUSHONLY: Flags = 1 << 5;
pub const MINIMALDATA: Flags = 1 << 6;
pub const DISCOURAGE_UPGRADABLE_NOPS: Flags = 1 << 7;
pub const CLEANSTACK: Flags = 1 << 8;
pub const CHECKLOCKTIMEVERIFY: Flags = 1 << 9;
pub const CHECKSEQUENCEVERIFY: Flags = 1 << 10;
pub const WITNESS: Flags = 1 << 11;
pub const DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM: Flags = 1 << 12;
pub const MINIMALIF: Flags = 1 << 13;
pub const NULLFAIL: Flags = 1 << 14;
pub const WITNESS_PUBKEYTYPE: Flags = 1 << 15;
pub const CONST_SCRIPTCODE: Flags = 1 << 16;
pub const TAPROOT: Flags = 1 << 17;
pub const DISCOURAGE_UPGRADABLE_TAPROOT_VERSION: Flags = 1 << 18;
pub const DISCOURAGE_OP_SUCCESS: Flags = 1 << 19;
pub const DISCOURAGE_UPGRADABLE_PUBKEYTYPE: Flags = 1 << 20;

/// BIP-119 consensus rule: OP_NOP4 becomes OP_CHECKTEMPLATEVERIFY.
pub const CHECKTEMPLATEVERIFY: Flags = 1 << 21;
/// Policy: reject CTV with a non-32-byte argument (reserved for future upgrades).
pub const DISCOURAGE_UPGRADABLE_CHECKTEMPLATEVERIFY: Flags = 1 << 22;
/// Policy: reject any use of OP_CHECKTEMPLATEVERIFY (pre-activation).
pub const DISCOURAGE_CHECKTEMPLATEVERIFY: Flags = 1 << 23;
/// BIP-348 consensus rule: OP_SUCCESS204 becomes OP_CHECKSIGFROMSTACK in tapscript.
pub const CHECKSIGFROMSTACK: Flags = 1 << 24;
/// Policy: reject any use of OP_CHECKSIGFROMSTACK (pre-activation).
pub const DISCOURAGE_CHECKSIGFROMSTACK: Flags = 1 << 25;
/// BIP-360 consensus rule: witness v2 32-byte programs are P2MR outputs
/// (tapscript Merkle tree, no key path). Before activation they are
/// anyone-can-spend, and today's policy already refuses them through
/// DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM.
pub const P2MR: Flags = 1 << 26;
/// CHECKSIGMUX (pqc-workgroup draft, leaf version 0xc2) inside P2MR: public
/// keys carry a scheme flag byte, signatures a mandatory hash_type byte,
/// stack elements may reach 6000 bytes, sigops are charged per scheme.
/// Before activation 0xc2 is an unknown leaf version (anyone-can-spend,
/// refused by DISCOURAGE_UPGRADABLE_TAPROOT_VERSION).
pub const CHECKSIGMUX: Flags = 1 << 27;
/// CHECKSIGMUX scheme flag 0x02 = BIP-340 Schnorr is defined.
pub const MUX_SCHNORR: Flags = 1 << 28;
/// CHECKSIGMUX scheme flag [`crate::interpreter::MUX_FLAG_SHRINCS`] = SHRINCS
/// (post-quantum, hash-based) is defined. **Experimental**: no BIP assigns
/// this flag yet.
pub const MUX_SHRINCS: Flags = 1 << 29;
/// P2MR as run by SHRINCSnet (the prototype of the Delving "Design for a
/// Bitcoin cryptography upgrade"): leaf 0xc2 = PQC (SHRINCS, SHRINCS+P-521,
/// SHRINCS+P-521+secp256k1 keys), leaf 0xc4 = ECC (P-521, P-521+secp256k1),
/// every other leaf version (0xc0 included) and single-leaf trees are
/// anyone-can-spend. Requires [`P2MR`]; replaces [`CHECKSIGMUX`] in P2MR.
pub const SHRINCSNET: Flags = 1 << 30;
/// SHRINCSnet Tripwire tripped: every spend through leaf 0xc4 fails. A node
/// sets it from the block after one that spends the Tripwire output
/// ([`crate::p2mr::shrincsnet_tripwire_script_pubkey`]).
pub const P2MR_ECC_DISABLED: Flags = 1 << 31;
/// **Experimental, shorproof proposal (no draft exists):** in SHRINCSnet
/// leaves (0xc2, 0xc4), opcode 0xcc becomes `OP_CHECKSIGFROMSTACK` over the
/// leaf's key types (SHRINCS, hybrids, P-521): a post-quantum CSFS. Before
/// activation 0xcc stays OP_SUCCESS204 there. Requires [`SHRINCSNET`].
pub const CSFS_PQ: Flags = 1 << 32;

/// Hashcover's `OP_CHECKSHRINCS*` in tapscript (bip-checkshrincs).
pub const CHECKSHRINCS: Flags = 1 << 33;

/// Name ↔ flag table (names as used in Core's JSON vectors).
pub const NAMES: &[(&str, Flags)] = &[
    ("P2SH", P2SH),
    ("STRICTENC", STRICTENC),
    ("DERSIG", DERSIG),
    ("LOW_S", LOW_S),
    ("SIGPUSHONLY", SIGPUSHONLY),
    ("MINIMALDATA", MINIMALDATA),
    ("NULLDUMMY", NULLDUMMY),
    ("DISCOURAGE_UPGRADABLE_NOPS", DISCOURAGE_UPGRADABLE_NOPS),
    ("CLEANSTACK", CLEANSTACK),
    ("MINIMALIF", MINIMALIF),
    ("NULLFAIL", NULLFAIL),
    ("CHECKLOCKTIMEVERIFY", CHECKLOCKTIMEVERIFY),
    ("CHECKSEQUENCEVERIFY", CHECKSEQUENCEVERIFY),
    ("WITNESS", WITNESS),
    (
        "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM",
        DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,
    ),
    ("WITNESS_PUBKEYTYPE", WITNESS_PUBKEYTYPE),
    ("CONST_SCRIPTCODE", CONST_SCRIPTCODE),
    ("TAPROOT", TAPROOT),
    (
        "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
        DISCOURAGE_UPGRADABLE_PUBKEYTYPE,
    ),
    ("DISCOURAGE_OP_SUCCESS", DISCOURAGE_OP_SUCCESS),
    (
        "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION",
        DISCOURAGE_UPGRADABLE_TAPROOT_VERSION,
    ),
    ("CHECKTEMPLATEVERIFY", CHECKTEMPLATEVERIFY),
    (
        "DISCOURAGE_UPGRADABLE_CHECKTEMPLATEVERIFY",
        DISCOURAGE_UPGRADABLE_CHECKTEMPLATEVERIFY,
    ),
    (
        "DISCOURAGE_CHECKTEMPLATEVERIFY",
        DISCOURAGE_CHECKTEMPLATEVERIFY,
    ),
    ("CHECKSIGFROMSTACK", CHECKSIGFROMSTACK),
    ("DISCOURAGE_CHECKSIGFROMSTACK", DISCOURAGE_CHECKSIGFROMSTACK),
    ("P2MR", P2MR),
    ("CHECKSIGMUX", CHECKSIGMUX),
    ("MUX_SCHNORR", MUX_SCHNORR),
    ("MUX_SHRINCS", MUX_SHRINCS),
    ("SHRINCSNET", SHRINCSNET),
    ("P2MR_ECC_DISABLED", P2MR_ECC_DISABLED),
    ("CSFS_PQ", CSFS_PQ),
    ("CHECKSHRINCS", CHECKSHRINCS),
];

/// Parse a comma-separated flag list (`"P2SH,WITNESS"`, `"NONE"` or `""`).
pub fn parse(s: &str) -> Result<Flags, String> {
    let mut out = 0;
    if s.is_empty() || s == "NONE" {
        return Ok(0);
    }
    for w in s.split(',') {
        let f = NAMES
            .iter()
            .find(|(n, _)| *n == w)
            .map(|(_, f)| *f)
            .ok_or_else(|| format!("unknown flag {w}"))?;
        out |= f;
    }
    Ok(out)
}

/// Consensus rules that are buried on mainnet today (P2SH .. Taproot).
pub const MANDATORY: Flags =
    P2SH | DERSIG | NULLDUMMY | CHECKLOCKTIMEVERIFY | CHECKSEQUENCEVERIFY | WITNESS | TAPROOT;

/// Translate a flag set written for today's Bitcoin Core into this engine.
///
/// Core discourages OP_NOP4 through `DISCOURAGE_UPGRADABLE_NOPS` and
/// OP_SUCCESS204 through `DISCOURAGE_OP_SUCCESS`. Here, like in the two
/// reference PRs, each of those opcodes has a dedicated policy flag, so the
/// generic flags imply them.
pub fn from_core_policy(mut f: Flags) -> Flags {
    if f & DISCOURAGE_UPGRADABLE_NOPS != 0 && f & CHECKTEMPLATEVERIFY == 0 {
        f |= DISCOURAGE_CHECKTEMPLATEVERIFY;
    }
    if f & DISCOURAGE_OP_SUCCESS != 0 && f & CHECKSIGFROMSTACK == 0 {
        f |= DISCOURAGE_CHECKSIGFROMSTACK;
    }
    f
}

/// Relay policy equivalent to Core's `STANDARD_SCRIPT_VERIFY_FLAGS` today
/// (new opcodes not active, hence discouraged).
pub const STANDARD: Flags =
    STANDARD_CORE | DISCOURAGE_CHECKTEMPLATEVERIFY | DISCOURAGE_CHECKSIGFROMSTACK;

/// Core's `STANDARD_SCRIPT_VERIFY_FLAGS`, bit for bit.
pub const STANDARD_CORE: Flags = MANDATORY
    | STRICTENC
    | MINIMALDATA
    | DISCOURAGE_UPGRADABLE_NOPS
    | CLEANSTACK
    | MINIMALIF
    | NULLFAIL
    | LOW_S
    | DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM
    | WITNESS_PUBKEYTYPE
    | CONST_SCRIPTCODE
    | DISCOURAGE_UPGRADABLE_TAPROOT_VERSION
    | DISCOURAGE_OP_SUCCESS
    | DISCOURAGE_UPGRADABLE_PUBKEYTYPE;
