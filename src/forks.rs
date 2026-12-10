//! `[forks]` configuration, in the spirit of libbitcoin's `bs` server: every
//! soft fork this crate adds is a switch, with its own activation height.
//!
//! ```toml
//! [forks]
//! bip119 = true   # OP_CHECKTEMPLATEVERIFY
//! bip348 = true   # OP_CHECKSIGFROMSTACK
//! bip360 = true   # P2MR outputs
//!
//! [activation]
//! bip119 = 0      # height from which the rule is enforced
//! bip348 = 0
//! bip360 = 0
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
        toml::from_str(s).map_err(|e| e.to_string())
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
        f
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
    fn rejects_unknown_keys() {
        assert!(Config::from_toml("[forks]\nbip999 = true\n").is_err());
    }
}
