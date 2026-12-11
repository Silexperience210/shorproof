//! BIP-360 Pay-to-Merkle-Root: building outputs and control blocks.
//!
//! A P2MR output is `OP_2 <32-byte Merkle root>`, a script tree with **no key
//! path**: nothing quantum-attackable sits in the UTXO set. Leaves are ordinary
//! tapscripts, so a leaf can still be `<secp256k1 key> OP_CHECKSIG`; leaves
//! with version 0xc2 (CHECKSIGMUX) can also hold SHRINCS post-quantum keys.
//! Validation lives in the interpreter, behind [`crate::flags::P2MR`].

use bitcoin::address::{Address, KnownHrp};
use bitcoin::{WitnessProgram, WitnessVersion};

use crate::interpreter::{
    TAPROOT_CONTROL_MAX_NODE_COUNT, TAPROOT_LEAF_TAPSCRIPT, tapbranch_hash, tapleaf_hash,
};

/// A binary script tree, as in BIP-341/360 test vectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tree {
    Leaf { version: u8, script: Vec<u8> },
    Branch(Box<Tree>, Box<Tree>),
}

impl Tree {
    pub fn leaf(script: Vec<u8>) -> Self {
        Tree::Leaf {
            version: TAPROOT_LEAF_TAPSCRIPT,
            script,
        }
    }

    /// A leaf with an explicit leaf version, e.g.
    /// [`crate::interpreter::TAPROOT_LEAF_CHECKSIGMUX`] for post-quantum keys.
    pub fn leaf_with_version(version: u8, script: Vec<u8>) -> Self {
        Tree::Leaf { version, script }
    }

    pub fn branch(a: Tree, b: Tree) -> Self {
        Tree::Branch(Box::new(a), Box::new(b))
    }

    /// Balanced tree over `leaves` (left half / right half, recursively).
    pub fn balanced(mut leaves: Vec<Tree>) -> Option<Self> {
        match leaves.len() {
            0 => None,
            1 => leaves.pop(),
            n => {
                let right = leaves.split_off(n / 2);
                Some(Tree::branch(
                    Tree::balanced(leaves)?,
                    Tree::balanced(right)?,
                ))
            }
        }
    }

    pub fn hash(&self) -> [u8; 32] {
        match self {
            Tree::Leaf { version, script } => tapleaf_hash(version & 0xfe, script),
            Tree::Branch(a, b) => tapbranch_hash(&a.hash(), &b.hash()),
        }
    }

    /// Leaves in declaration order.
    pub fn leaves(&self) -> Vec<(u8, &[u8])> {
        match self {
            Tree::Leaf { version, script } => vec![(*version, script.as_slice())],
            Tree::Branch(a, b) => {
                let mut v = a.leaves();
                v.extend(b.leaves());
                v
            }
        }
    }

    /// Control blocks for every leaf, in declaration order:
    /// `(leaf_version | 1) || sibling hashes from the leaf up`.
    pub fn control_blocks(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut out = Vec::new();
        self.collect(&mut Vec::new(), &mut out)?;
        Ok(out)
    }

    fn collect(&self, path: &mut Vec<[u8; 32]>, out: &mut Vec<Vec<u8>>) -> Result<(), String> {
        match self {
            Tree::Leaf { version, .. } => {
                if path.len() > TAPROOT_CONTROL_MAX_NODE_COUNT {
                    return Err(format!(
                        "leaf at depth {} exceeds the 128 limit",
                        path.len()
                    ));
                }
                let mut cb = vec![version | 1];
                for node in path.iter().rev() {
                    cb.extend_from_slice(node);
                }
                out.push(cb);
            }
            Tree::Branch(a, b) => {
                path.push(b.hash());
                a.collect(path, out)?;
                path.pop();
                path.push(a.hash());
                b.collect(path, out)?;
                path.pop();
            }
        }
        Ok(())
    }
}

/// `OP_2 OP_PUSHBYTES_32 <root>`.
pub fn script_pubkey(root: &[u8; 32]) -> Vec<u8> {
    let mut s = vec![0x52, 0x20];
    s.extend_from_slice(root);
    s
}

/// bech32m address (`bc1z…` on mainnet).
pub fn address(root: &[u8; 32], hrp: KnownHrp) -> String {
    let program = WitnessProgram::new(WitnessVersion::V2, root).expect("32-byte v2 program");
    Address::from_witness_program(program, hrp).to_string()
}

/// SHRINCSnet's Tripwire output for a P-521 key (normally
/// [`crate::p521::tripwire_key`], whose secret nobody knows): a P2MR tree of
/// two identical 0xc4 leaves `<key> OP_CHECKSIG`. A transaction spending it
/// proves that someone can break P-521; nodes then set
/// [`crate::flags::P2MR_ECC_DISABLED`] from the next block on.
pub fn shrincsnet_tripwire_script_pubkey(p521_pubkey: &[u8; 66]) -> Vec<u8> {
    let mut leaf = Vec::with_capacity(68);
    crate::script::push_data(&mut leaf, p521_pubkey);
    leaf.push(crate::opcodes::OP_CHECKSIG);
    let lh = crate::interpreter::tapleaf_hash(crate::interpreter::P2MR_LEAF_ECC, &leaf);
    script_pubkey(&crate::interpreter::tapbranch_hash(&lh, &lh))
}
