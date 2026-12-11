//! BIP325 signet block solutions (Core's `signet.cpp`), checked with this
//! crate's own script interpreter.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::{Decodable, Encodable};
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut, Witness,
};

use crate::flags;
use crate::interpreter::{Checker, verify_script};
use crate::opcodes::*;
use crate::script::{get_op, push_data};
use crate::sighash::TxData;

pub const SIGNET_HEADER: [u8; 4] = [0xec, 0xc7, 0xda, 0xa2];

/// Core's `GetWitnessCommitmentIndex`: the last output that carries a
/// BIP141 witness commitment.
pub fn witness_commitment_index(coinbase: &Transaction) -> Option<usize> {
    coinbase.output.iter().rposition(|o| {
        let s = o.script_pubkey.as_bytes();
        s.len() >= 38 && s[..6] == [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]
    })
}

/// Core's `FetchAndClearCommitmentSection`.
fn fetch_and_clear(header: &[u8], commitment: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut replacement = Vec::new();
    let mut found = None;
    let mut pc = 0;
    while pc < commitment.len() {
        let Some(ins) = get_op(commitment, &mut pc) else {
            break;
        };
        if !ins.data.is_empty() {
            let mut data = ins.data.to_vec();
            if found.is_none() && data.len() > header.len() && data.starts_with(header) {
                found = Some(data.split_off(header.len()));
            }
            push_data(&mut replacement, &data);
        } else {
            replacement.push(ins.opcode);
        }
    }
    if found.is_some() {
        *commitment = replacement;
    }
    found
}

/// Core's `ComputeMerkleRoot` with its mutation flag (CVE-2012-2459).
pub fn merkle_root(mut hashes: Vec<[u8; 32]>) -> ([u8; 32], bool) {
    let mut mutated = false;
    if hashes.is_empty() {
        return ([0; 32], false);
    }
    while hashes.len() > 1 {
        for pair in hashes.chunks_exact(2) {
            if pair[0] == pair[1] {
                mutated = true;
            }
        }
        if hashes.len() % 2 == 1 {
            hashes.push(*hashes.last().unwrap());
        }
        hashes = hashes
            .chunks_exact(2)
            .map(|p| {
                let mut b = [0u8; 64];
                b[..32].copy_from_slice(&p[0]);
                b[32..].copy_from_slice(&p[1]);
                sha256d::Hash::hash(&b).to_byte_array()
            })
            .collect();
    }
    (hashes[0], mutated)
}

/// The two virtual transactions of BIP325: `to_spend` pays the challenge,
/// `to_sign` spends it with the block's solution.
pub fn signet_txs(block: &Block, challenge: &[u8]) -> Option<(Transaction, Transaction)> {
    let coinbase = block.txdata.first()?;
    let mut modified = coinbase.clone();
    let idx = witness_commitment_index(coinbase)?;
    let mut spk = modified.output[idx].script_pubkey.to_bytes();
    let solution = fetch_and_clear(&SIGNET_HEADER, &mut spk);
    modified.output[idx].script_pubkey = ScriptBuf::from_bytes(spk);

    let mut to_sign = Transaction {
        version: Version(0),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![OP_RETURN]),
        }],
    };
    if let Some(sol) = solution {
        let mut r = sol.as_slice();
        let script_sig = ScriptBuf::consensus_decode(&mut r).ok()?;
        let witness = Witness::consensus_decode(&mut r).ok()?;
        if !r.is_empty() {
            return None;
        }
        to_sign.input[0].script_sig = script_sig;
        to_sign.input[0].witness = witness;
    }

    let mut leaves = vec![modified.compute_txid().to_byte_array()];
    leaves.extend(
        block.txdata[1..]
            .iter()
            .map(|t| t.compute_txid().to_byte_array()),
    );
    let (root, _) = merkle_root(leaves);

    let mut data = Vec::with_capacity(72);
    block.header.version.consensus_encode(&mut data).ok()?;
    block
        .header
        .prev_blockhash
        .consensus_encode(&mut data)
        .ok()?;
    TxMerkleNode::from_byte_array(root)
        .consensus_encode(&mut data)
        .ok()?;
    block.header.time.consensus_encode(&mut data).ok()?;
    let mut sig = vec![OP_0];
    push_data(&mut sig, &data);
    let to_spend = Transaction {
        version: Version(0),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(sig),
            sequence: Sequence(0),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(challenge.to_vec()),
        }],
    };
    to_sign.input[0].previous_output = OutPoint {
        txid: to_spend.compute_txid(),
        vout: 0,
    };
    Some((to_spend, to_sign))
}

/// Core's `CheckSignetBlockSolution` (the caller skips the genesis block).
pub fn check_block_solution(block: &Block, challenge: &[u8]) -> bool {
    let Some((to_spend, to_sign)) = signet_txs(block, challenge) else {
        return false;
    };
    let f = flags::P2SH | flags::WITNESS | flags::DERSIG | flags::NULLDUMMY;
    let spent = to_spend.output[0].clone();
    let txdata = TxData::new(&to_sign, vec![spent.clone()]);
    let checker = Checker {
        tx: &to_sign,
        n_in: 0,
        amount: 0,
        txdata: &txdata,
    };
    let witness: Vec<Vec<u8>> = to_sign.input[0]
        .witness
        .iter()
        .map(|w| w.to_vec())
        .collect();
    verify_script(
        to_sign.input[0].script_sig.as_bytes(),
        spent.script_pubkey.as_bytes(),
        &witness,
        f,
        &checker,
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_the_solution_like_core() {
        let mut c = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        c.extend([7u8; 32]);
        let mut push = SIGNET_HEADER.to_vec();
        push.extend([1, 2, 3]);
        push_data(&mut c, &push);
        let mut orig = c.clone();
        assert_eq!(
            fetch_and_clear(&SIGNET_HEADER, &mut orig),
            Some(vec![1, 2, 3])
        );
        let mut want = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        want.extend([7u8; 32]);
        want.extend([4]);
        want.extend(SIGNET_HEADER);
        assert_eq!(orig, want);
        // Only the header itself (no payload) is not a solution.
        let mut only = vec![0x6a];
        push_data(&mut only, &SIGNET_HEADER);
        assert_eq!(fetch_and_clear(&SIGNET_HEADER, &mut only), None);
    }

    #[test]
    fn merkle_mutation() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert!(!merkle_root(vec![a, b, a]).1);
        assert!(merkle_root(vec![a, b, a, a]).1);
        assert_eq!(merkle_root(vec![a]), (a, false));
    }
}
