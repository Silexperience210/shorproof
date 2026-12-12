//! `[forks]` configuration, in the spirit of libbitcoin's `bs` server: every
//! soft fork this crate adds is a switch, with its own activation height.
//!
//! ```toml
//! [forks]
//! bip119 = true   # OP_CHECKTEMPLATEVERIFY
//! bip348 = true   # OP_CHECKSIGFROMSTACK
//! bip360 = true   # P2MR outputs
//! checksigmux = true  # leaf 0xc2 in P2MR, scheme 0x02 = Schnorr
//! shrincs = true      # scheme flag for SHRINCS post-quantum signatures (experimental)
//!
//! [activation]
//! bip119 = 0      # height from which the rule is enforced
//! bip348 = 0
//! bip360 = 0
//! checksigmux = 0
//! shrincs = 0
//! ```
//!
//! Both default to **off**: an unconfigured node behaves exactly like today's
//! Bitcoin Core.

use serde::Deserialize;

use crate::flags::{self, Flags};

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Forks {
    /// BIP-119 OP_CHECKTEMPLATEVERIFY.
    #[serde(default)]
    pub bip119: bool,
    /// BIP-348 OP_CHECKSIGFROMSTACK.
    #[serde(default)]
    pub bip348: bool,
    /// BIP-360 Pay-to-Merkle-Root outputs.
    #[serde(default)]
    pub bip360: bool,
    /// CHECKSIGMUX leaf version 0xc2 inside P2MR, with scheme flag 0x02
    /// (BIP-340 Schnorr). Requires `bip360`.
    #[serde(default)]
    pub checksigmux: bool,
    /// SHRINCS post-quantum signatures as a CHECKSIGMUX scheme.
    /// Experimental cost. Requires `checksigmux`.
    #[serde(default)]
    pub shrincs: bool,
    /// P2MR as run by SHRINCSnet (Delving "Design for a Bitcoin cryptography
    /// upgrade" prototype): PQC leaf 0xc2 (SHRINCS, SHRINCS+P-521,
    /// SHRINCS+P-521+secp256k1), ECC leaf 0xc4 (P-521), Tripwire flag.
    /// Requires `bip360`; cannot be combined with `checksigmux`.
    #[serde(default)]
    pub shrincsnet: bool,
    /// EXPERIMENTAL shorproof proposal: post-quantum `OP_CHECKSIGFROMSTACK`
    /// in SHRINCSnet leaves. Requires `shrincsnet`.
    #[serde(default)]
    pub csfs_pq: bool,
    /// hashcover `bip-checkshrincs`: `OP_CHECKSHRINCS*` in tapscript (0xc0).
    #[serde(default)]
    pub checkshrincs: bool,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Activation {
    #[serde(default)]
    pub bip119: u32,
    #[serde(default)]
    pub bip348: u32,
    #[serde(default)]
    pub bip360: u32,
    #[serde(default)]
    pub checksigmux: u32,
    #[serde(default)]
    pub shrincs: u32,
    #[serde(default)]
    pub shrincsnet: u32,
    #[serde(default)]
    pub csfs_pq: u32,
    #[serde(default)]
    pub checkshrincs: u32,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub forks: Forks,
    #[serde(default)]
    pub activation: Activation,
}

impl Config {
    pub fn from_toml(s: &str) -> Result<Self, String> {
        let c: Config = toml::from_str(s).map_err(|e| e.to_string())?;
        c.check()?;
        Ok(c)
    }

    /// Dependencies between switches: a scheme needs its leaf version, the
    /// leaf version needs its output type.
    pub fn check(&self) -> Result<(), String> {
        let (f, a) = (&self.forks, &self.activation);
        if f.checksigmux && (!f.bip360 || a.checksigmux < a.bip360) {
            return Err("checksigmux requires bip360, activated no later".into());
        }
        if f.shrincs && (!f.checksigmux || a.shrincs < a.checksigmux) {
            return Err("shrincs requires checksigmux, activated no later".into());
        }
        if f.shrincsnet && (!f.bip360 || a.shrincsnet < a.bip360) {
            return Err("shrincsnet requires bip360, activated no later".into());
        }
        if f.csfs_pq && (!f.shrincsnet || a.csfs_pq < a.shrincsnet) {
            return Err("csfs_pq requires shrincsnet, activated no later".into());
        }
        if f.shrincsnet && f.checksigmux {
            return Err("shrincsnet and checksigmux define leaf 0xc2 differently: pick one".into());
        }
        Ok(())
    }

    /// Only the flags of the soft forks added by this crate that are active at
    /// `height`. For nodes that already compute the historical flags themselves.
    pub fn fork_flags(&self, height: u32) -> Flags {
        self.consensus_flags(height) & !flags::MANDATORY
    }

    /// Consensus flags for a block at `height`: the buried rules (P2SH … Taproot)
    /// plus every configured fork whose activation height is reached.
    pub fn consensus_flags(&self, height: u32) -> Flags {
        let mut f = flags::MANDATORY;
        if self.forks.bip119 && height >= self.activation.bip119 {
            f |= flags::CHECKTEMPLATEVERIFY;
        }
        if self.forks.bip348 && height >= self.activation.bip348 {
            f |= flags::CHECKSIGFROMSTACK;
        }
        if self.forks.bip360 && height >= self.activation.bip360 {
            f |= flags::P2MR;
        }
        if self.forks.checksigmux && height >= self.activation.checksigmux {
            f |= flags::CHECKSIGMUX | flags::MUX_SCHNORR;
        }
        if self.forks.shrincs && height >= self.activation.shrincs {
            f |= flags::MUX_SHRINCS;
        }
        if self.forks.shrincsnet && height >= self.activation.shrincsnet {
            f |= flags::SHRINCSNET;
        }
        if self.forks.csfs_pq && height >= self.activation.csfs_pq {
            f |= flags::CSFS_PQ;
        }
        if self.forks.checkshrincs && height >= self.activation.checkshrincs {
            f |= flags::CHECKSHRINCS;
        }
        f
    }

    /// What a human must know before trusting the rules that are on at
    /// `height`. Empty when everything enabled has a published spec.
    pub fn warnings(&self, height: u32) -> Vec<&'static str> {
        let mut w = Vec::new();
        if self.forks.csfs_pq && height >= self.activation.csfs_pq {
            w.push(
                "csfs_pq: NO DRAFT, NO REVIEW. Post-quantum OP_CHECKSIGFROMSTACK is shorproof's \
                 own idea, written down to be discussed; no BIP proposes it and no network runs it. \
                 Do not deploy this anywhere that matters.",
            );
        }
        if (self.forks.shrincs && height >= self.activation.shrincs)
            || (self.forks.checksigmux && height >= self.activation.checksigmux)
        {
            w.push(
                "SHRINCS: the draft leaves the scheme flag byte and the validation cost open; \
                 the values here are shorproof's (see README, \"Design choices\").",
            );
        }
        if self.forks.checkshrincs && height >= self.activation.checkshrincs {
            w.push(
                "checkshrincs: this dialect follows Hashcover's draft (bip-checkshrincs) and \
                 its branch, whose code and text disagree on the validation weight (75/750 in \
                 the code, \"500 provisional\" in the BIP) and on the large-element rule.",
            );
        }
        if self.forks.shrincsnet && height >= self.activation.shrincsnet {
            w.push(
                "shrincsnet: this dialect follows the SHRINCSnet prototype (commit d8b7845), \
                 not a BIP. Its P-521 and Tripwire rules may change with that prototype.",
            );
        }
        w
    }

    /// Mempool policy flags for a transaction that would be mined at `height`.
    /// Before activation the new opcodes are *discouraged* (not relayed), as
    /// recommended by both BIPs; after activation BIP-119's "future template
    /// sizes" stay non-standard.
    pub fn policy_flags(&self, height: u32) -> Flags {
        let consensus = self.consensus_flags(height);
        let mut f = flags::STANDARD | consensus;
        if consensus & flags::CHECKTEMPLATEVERIFY != 0 {
            f &= !flags::DISCOURAGE_CHECKTEMPLATEVERIFY;
            f |= flags::DISCOURAGE_UPGRADABLE_CHECKTEMPLATEVERIFY;
        }
        if consensus & flags::CHECKSIGFROMSTACK != 0 {
            f &= !flags::DISCOURAGE_CHECKSIGFROMSTACK;
        }
        f
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_flag_what_has_no_spec() {
        // Nothing on: nothing to warn about.
        assert!(Config::default().warnings(1_000_000).is_empty());
        // csfs_pq has no draft: it must say so, and only when it is on.
        let mut c = Config::default();
        c.forks.bip360 = true;
        c.forks.shrincsnet = true;
        assert!(!c.warnings(0).iter().any(|w| w.contains("csfs_pq")));
        c.forks.csfs_pq = true;
        let w = c.warnings(0);
        assert!(
            w.iter()
                .any(|x| x.contains("csfs_pq") && x.contains("NO DRAFT")),
            "{w:?}"
        );
        // The SHRINCSnet dialect and the open SHRINCS constants are stated too.
        assert!(w.iter().any(|x| x.contains("shrincsnet")), "{w:?}");
        // Activation height respected: not on before it.
        c.activation.csfs_pq = 10;
        assert!(!c.warnings(9).iter().any(|x| x.contains("csfs_pq")));
        assert!(c.warnings(10).iter().any(|x| x.contains("csfs_pq")));
        // The published BIPs never warn.
        let mut b = Config::default();
        b.forks.bip360 = true;
        b.forks.bip119 = true;
        b.forks.bip348 = true;
        assert!(b.warnings(0).is_empty(), "{:?}", b.warnings(0));
    }

    #[test]
    fn default_is_todays_bitcoin() {
        let c = Config::default();
        assert_eq!(c.consensus_flags(1_000_000), flags::MANDATORY);
    }

    #[test]
    fn parses_forks_section() {
        let c = Config::from_toml(
            "[forks]\nbip119 = true\nbip348 = true\n[activation]\nbip119 = 100\n",
        )
        .unwrap();
        assert!(c.forks.bip119 && c.forks.bip348);
        assert_eq!(c.consensus_flags(99) & flags::CHECKTEMPLATEVERIFY, 0);
        assert_ne!(c.consensus_flags(100) & flags::CHECKTEMPLATEVERIFY, 0);
        assert_ne!(c.consensus_flags(0) & flags::CHECKSIGFROMSTACK, 0);
    }

    #[test]
    fn quantum_switches_and_dependencies() {
        let c = Config::from_toml(
            "[forks]\nbip360 = true\nchecksigmux = true\nshrincs = true\n\
             [activation]\nbip360 = 10\nchecksigmux = 20\nshrincs = 30\n",
        )
        .unwrap();
        assert_eq!(c.consensus_flags(15) & flags::CHECKSIGMUX, 0);
        assert_ne!(c.consensus_flags(20) & flags::MUX_SCHNORR, 0);
        assert_eq!(c.consensus_flags(29) & flags::MUX_SHRINCS, 0);
        assert_ne!(c.consensus_flags(30) & flags::MUX_SHRINCS, 0);
        assert!(Config::from_toml("[forks]\nchecksigmux = true\n").is_err());
        assert!(Config::from_toml("[forks]\nbip360 = true\nshrincs = true\n").is_err());
        assert!(
            Config::from_toml(
                "[forks]\nbip360 = true\nchecksigmux = true\n[activation]\nbip360 = 5\n"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::from_toml("[forks]\nbip999 = true\n").is_err());
    }
}
