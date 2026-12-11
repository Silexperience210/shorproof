//! Helpers for the chain and node tests: a test signet (challenge `OP_TRUE`,
//! regtest genesis and difficulty), a block builder, and a mock P2P peer.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::p2p::address::Address;
use bitcoin::p2p::message::{NetworkMessage, RawNetworkMessage};
use bitcoin::p2p::message_blockdata::Inventory;
use bitcoin::p2p::message_network::VersionMessage;
use bitcoin::p2p::{Magic, ServiceFlags};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Witness,
};
use shorproof::chain::Params;
use shorproof::chain::pow::{U256, check_proof_of_work};
use shorproof::opcodes::*;
use shorproof::p2mr::{self, Tree};

pub const BITS: u32 = 0x207fffff;

/// Spendable by anyone through leaf 0 (0xc2 `OP_1`) or leaf 1 (0xc4 `OP_1`).
pub fn anyone_tree() -> Tree {
    Tree::branch(
        Tree::leaf_with_version(0xc2, vec![OP_1]),
        Tree::leaf_with_version(0xc4, vec![OP_1]),
    )
}

pub fn anyone_spk() -> ScriptBuf {
    ScriptBuf::from_bytes(p2mr::script_pubkey(&anyone_tree().hash()))
}

/// The test network's Tripwire output: anyone can spend it (leaf 0xc2 `OP_2`).
pub fn tripwire_tree() -> Tree {
    Tree::branch(
        Tree::leaf_with_version(0xc2, vec![OP_1 + 1]),
        Tree::leaf_with_version(0xc2, vec![OP_1 + 2]),
    )
}

pub fn test_params() -> Params {
    let mut p = Params::signet("test", vec![OP_1], 150, 1);
    p.genesis = bitcoin::constants::genesis_block(Network::Regtest);
    let mut lim = [0xffu8; 32];
    lim[0] = 0x7f;
    p.pow_limit = U256::from_be_bytes(lim);
    p.tripwire_spk = p2mr::script_pubkey(&tripwire_tree().hash());
    p
}

/// Witness spending leaf `leaf` of `tree`.
pub fn leaf_witness(tree: &Tree, leaf: usize) -> Witness {
    let script = tree.leaves()[leaf].1.to_vec();
    let cb = tree.control_blocks().unwrap()[leaf].clone();
    Witness::from_slice(&[script, cb])
}

pub fn spend(inputs: &[(OutPoint, Witness)], outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .map(|(o, w)| TxIn {
                previous_output: *o,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: w.clone(),
            })
            .collect(),
        output: outputs,
    }
}

pub fn out(sats: u64, spk: ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: spk,
    }
}

/// A block on `prev` at `height` holding `txs`, whose coinbase pays
/// `coinbase_value` to [`anyone_spk`]. Mined for regtest difficulty.
pub fn make_block(
    prev: &Header,
    height: u32,
    txs: Vec<Transaction>,
    coinbase_value: u64,
    time: u32,
) -> Block {
    make_block_with(prev, height, txs, coinbase_value, time, BITS, |_| {})
}

pub fn make_block_with(
    prev: &Header,
    height: u32,
    txs: Vec<Transaction>,
    coinbase_value: u64,
    time: u32,
    bits: u32,
    tweak: impl FnOnce(&mut Block),
) -> Block {
    let mut sig = Vec::new();
    shorproof::script::push_int(&mut sig, height as i64);
    sig.push(OP_0);
    let cb = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(sig),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[[0u8; 32]]),
        }],
        output: vec![out(coinbase_value, anyone_spk())],
    };
    let mut block = Block {
        header: Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: prev.block_hash(),
            merkle_root: TxMerkleNode::all_zeros(),
            time,
            bits: CompactTarget::from_consensus(bits),
            nonce: 0,
        },
        txdata: std::iter::once(cb).chain(txs).collect(),
    };
    let wroot = block.witness_root().unwrap();
    let commitment = Block::compute_witness_commitment(&wroot, &[0u8; 32]);
    let mut spk = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    spk.extend_from_slice(commitment.as_byte_array());
    block.txdata[0]
        .output
        .push(out(0, ScriptBuf::from_bytes(spk)));
    tweak(&mut block);
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    grind(&mut block.header);
    block
}

pub fn grind(h: &mut Header) {
    let mut lim = [0xffu8; 32];
    lim[0] = 0x7f;
    let lim = U256::from_be_bytes(lim);
    while !check_proof_of_work(&h.block_hash(), h.bits.to_consensus(), &lim) {
        h.nonce += 1;
    }
}

/// `n` empty blocks on `prev` (heights `first..first + n`), 150 s apart.
pub fn empty_chain(prev: &Header, first: u32, n: u32) -> Vec<Block> {
    let mut v: Vec<Block> = Vec::new();
    for i in 0..n {
        let p = v.last().map(|b| b.header).unwrap_or(*prev);
        v.push(make_block(
            &p,
            first + i,
            vec![],
            50 * 100_000_000,
            p.time + 150,
        ));
    }
    v
}

/// A peer that serves `chain` (index = height, genesis first) to one
/// connection, answering `getheaders` and `getdata`.
pub fn serve(chain: Vec<Block>, magic: [u8; 4]) -> (String, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let h = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let _ = peer_loop(s, &chain, Magic::from_bytes(magic));
    });
    (addr, h)
}

fn send(s: &mut TcpStream, magic: Magic, m: NetworkMessage) -> std::io::Result<()> {
    s.write_all(&serialize(&RawNetworkMessage::new(magic, m)))
}

fn recv(s: &mut TcpStream) -> std::io::Result<NetworkMessage> {
    let mut head = [0u8; 24];
    s.read_exact(&mut head)?;
    let n = u32::from_le_bytes(head[16..20].try_into().unwrap()) as usize;
    let mut buf = head.to_vec();
    buf.resize(24 + n, 0);
    s.read_exact(&mut buf[24..])?;
    let raw: RawNetworkMessage = deserialize(&buf).unwrap();
    Ok(raw.into_payload())
}

fn peer_loop(mut s: TcpStream, chain: &[Block], magic: Magic) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    let a = s.peer_addr()?;
    let v = VersionMessage::new(
        ServiceFlags::NETWORK | ServiceFlags::WITNESS,
        0,
        Address::new(&a, ServiceFlags::NONE),
        Address::new(&a, ServiceFlags::NONE),
        7,
        "/mock/".into(),
        chain.len() as i32 - 1,
    );
    let index = |h: &BlockHash| chain.iter().position(|b| b.block_hash() == *h);
    loop {
        match recv(&mut s)? {
            NetworkMessage::Version(_) => {
                send(&mut s, magic, NetworkMessage::Version(v.clone()))?;
                send(&mut s, magic, NetworkMessage::Verack)?;
                send(&mut s, magic, NetworkMessage::Ping(1))?;
            }
            NetworkMessage::GetHeaders(g) => {
                let start = g.locator_hashes.iter().find_map(&index).unwrap_or(0);
                let hs: Vec<Header> = chain[start + 1..]
                    .iter()
                    .take(2000)
                    .map(|b| b.header)
                    .collect();
                send(&mut s, magic, NetworkMessage::Headers(hs))?;
            }
            NetworkMessage::GetData(items) => {
                for i in items {
                    if let Inventory::WitnessBlock(h) = i {
                        match index(&h) {
                            Some(k) => {
                                send(&mut s, magic, NetworkMessage::Block(chain[k].clone()))?
                            }
                            None => send(&mut s, magic, NetworkMessage::NotFound(vec![i]))?,
                        }
                    }
                }
            }
            NetworkMessage::Ping(n) => send(&mut s, magic, NetworkMessage::Pong(n))?,
            _ => {}
        }
    }
}

pub fn real_chain() -> Vec<Block> {
    let data = std::fs::read("tests/data/shrincsnet/chain-0-555.blk").unwrap();
    shorproof::chain::read_block_file(&data, Params::shrincsnet().magic).unwrap()
}
