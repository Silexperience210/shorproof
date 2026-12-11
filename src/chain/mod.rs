//! Block validation for signets that run P2MR, such as SHRINCSnet: a port of
//! the consensus checks of Bitcoin Core's `CheckBlock`,
//! `ContextualCheckBlockHeader`, `ContextualCheckBlock` and `ConnectBlock`
//! (as patched by `shrincsnet/bitcoin-dev` @ `d8b7845`), over an in-memory
//! UTXO set.
//!
//! Scripts are checked by this crate's interpreter with the block's flags:
//! today's buried rules, then P2MR in the SHRINCSnet dialect from its
//! activation height, then `P2MR_ECC_DISABLED` once the **Tripwire** is
//! tripped. The Tripwire is watched here: the block that spends an output
//! paying [`Params::tripwire_spk`] switches the ECC leaf version (0xc4) off
//! for every later block.
//!
//! Signets only: the buried soft forks are active from height 1 and the
//! block signer's challenge (BIP325) is checked on every block.

pub mod pow;
pub mod signet;
pub mod sigops;

use std::collections::{HashMap, VecDeque};

use bitcoin::block::Header;
use bitcoin::consensus::encode::{VarInt, deserialize};
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::{Block, BlockHash, Network, OutPoint, Transaction, TxOut};

use crate::flags::{self, Flags};
use crate::tx::{MAX_MONEY, check_transaction};
use pow::U256;

pub const MAX_BLOCK_WEIGHT: u64 = 4_000_000;
pub const MAX_BLOCK_SIGOPS_COST: u64 = 80_000;
pub const COINBASE_MATURITY: u32 = 100;
pub const MAX_FUTURE_BLOCK_TIME: u32 = 2 * 60 * 60;
/// How many recent blocks can be disconnected (undo data kept in memory).
pub const MAX_REORG_DEPTH: usize = 288;

const LOCKTIME_THRESHOLD: u32 = 500_000_000;
const SEQUENCE_FINAL: u32 = 0xffff_ffff;
const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;
const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;
const SEQUENCE_LOCKTIME_MASK: u32 = 0xffff;
const SEQUENCE_LOCKTIME_GRANULARITY: u32 = 9;

/// The rules of one signet.
#[derive(Debug, Clone)]
pub struct Params {
    pub name: String,
    /// The block signer's script (`-signetchallenge`).
    pub challenge: Vec<u8>,
    /// Network message start: the first 4 bytes of `sha256d(challenge)`.
    pub magic: [u8; 4],
    pub genesis: Block,
    pub pow_limit: U256,
    /// `-signetblocktime` (600 s on the default signet).
    pub pow_target_spacing: i64,
    pub pow_target_timespan: i64,
    /// First height where P2MR (BIP 360, SHRINCSnet dialect) is enforced;
    /// `u32::MAX` for never.
    pub p2mr_height: u32,
    /// scriptPubKey of the Tripwire output.
    pub tripwire_spk: Vec<u8>,
    /// Extra script flags to enforce (experiments such as `csfs_pq`). Empty
    /// on a real network: a node enforcing more than the miners splits off.
    pub extra_flags: Flags,
    pub default_port: u16,
    pub seeds: Vec<String>,
}

/// `sha256d(compact_size(len) || challenge)[..4]`, as Core.
pub fn signet_magic(challenge: &[u8]) -> [u8; 4] {
    let mut v = Vec::with_capacity(challenge.len() + 9);
    bitcoin::consensus::Encodable::consensus_encode(&VarInt(challenge.len() as u64), &mut v)
        .unwrap();
    v.extend_from_slice(challenge);
    let h = sha256d::Hash::hash(&v).to_byte_array();
    [h[0], h[1], h[2], h[3]]
}

impl Params {
    /// A signet with the given challenge, block spacing and P2MR activation
    /// height (the default signet's genesis block and proof-of-work limit).
    pub fn signet(name: &str, challenge: Vec<u8>, spacing: i64, p2mr_height: u32) -> Self {
        let mut limit = [0u8; 32];
        limit[..4].copy_from_slice(&[0x00, 0x00, 0x03, 0x77]);
        limit[4] = 0xae;
        Params {
            name: name.into(),
            magic: signet_magic(&challenge),
            challenge,
            genesis: bitcoin::constants::genesis_block(Network::Signet),
            pow_limit: U256::from_be_bytes(limit),
            pow_target_spacing: spacing,
            pow_target_timespan: 14 * 24 * 60 * 60,
            p2mr_height,
            tripwire_spk: crate::p2mr::shrincsnet_tripwire_script_pubkey(
                &crate::p521::tripwire_key(),
            ),
            extra_flags: 0,
            default_port: 38333,
            seeds: Vec::new(),
        }
    }

    /// SHRINCSnet, as published on shrincsnet.com: 1-of-1 signer, 150 s
    /// blocks, P2MR from height 1, seed node `shrincsnet.com:38333`.
    pub fn shrincsnet() -> Self {
        use bitcoin::hex::FromHex;
        let challenge = Vec::<u8>::from_hex(
            "512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae",
        )
        .unwrap();
        let mut p = Self::signet("shrincsnet", challenge, 150, 1);
        p.seeds = vec!["shrincsnet.com:38333".into()];
        p
    }

    pub fn difficulty_adjustment_interval(&self) -> u32 {
        (self.pow_target_timespan / self.pow_target_spacing) as u32
    }

    /// Consensus script flags of a block at `height`, given whether the
    /// Tripwire was tripped by an earlier block.
    pub fn script_flags(&self, height: u32, tripped: bool) -> Flags {
        let mut f = flags::MANDATORY | self.extra_flags;
        if height >= self.p2mr_height {
            f |= flags::P2MR | flags::SHRINCSNET;
            if tripped {
                f |= flags::P2MR_ECC_DISABLED;
            }
        }
        f
    }
}

/// An unspent output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coin {
    pub txout: TxOut,
    pub height: u32,
    pub coinbase: bool,
}

/// Why a block was rejected: Core's reject reason, and details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockError {
    pub reason: String,
    pub detail: String,
}

impl BlockError {
    fn new(reason: &str, detail: impl Into<String>) -> Self {
        BlockError {
            reason: reason.into(),
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for BlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{}", self.reason)
        } else {
            write!(f, "{} ({})", self.reason, self.detail)
        }
    }
}

impl std::error::Error for BlockError {}

fn bad(reason: &str, detail: impl Into<String>) -> Result<(), BlockError> {
    Err(BlockError::new(reason, detail))
}

/// What a connected block did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockStats {
    pub height: u32,
    pub txs: usize,
    pub inputs: usize,
    /// Inputs spending P2MR outputs, by leaf version (0xc0, 0xc2, 0xc4, other).
    pub p2mr_inputs: [usize; 4],
    pub fees: u64,
    /// This block spent the Tripwire output.
    pub tripped_tripwire: bool,
}

/// How much of a block to check.
#[derive(Debug, Clone, Copy)]
pub struct Checks {
    /// Run the scripts. Turn off only for blocks this node validated before
    /// (reloading its own block file).
    pub scripts: bool,
    /// Reject headers more than 2 hours ahead of this time (seconds since
    /// 1970). `None` skips the check (offline replays).
    pub now: Option<u32>,
}

impl Default for Checks {
    fn default() -> Self {
        Checks {
            scripts: true,
            now: None,
        }
    }
}

/// What connecting a block changes: undo data, the coins it creates, stats.
type Connected = (Undo, Vec<(OutPoint, Coin)>, BlockStats);

struct Undo {
    spent: Vec<(OutPoint, Coin)>,
    created: Vec<OutPoint>,
    tripped: bool,
}

/// The active chain and its UTXO set.
pub struct Chain {
    pub params: Params,
    headers: Vec<Header>,
    hashes: Vec<BlockHash>,
    work: Vec<U256>,
    index: HashMap<BlockHash, u32>,
    utxo: HashMap<OutPoint, Coin>,
    undo: VecDeque<Undo>,
    tripwire: Option<(u32, BlockHash)>,
}

/// Ancestor headers of a header being checked, by height (`get(h)` for
/// every height up to the parent's).
pub trait HeaderView {
    fn get(&self, height: u32) -> Header;
}

impl<F: Fn(u32) -> Header> HeaderView for F {
    fn get(&self, height: u32) -> Header {
        self(height)
    }
}

/// Median time of the 11 blocks ending at `height` (Core's
/// `GetMedianTimePast`).
pub fn median_time_past(view: &dyn HeaderView, height: u32) -> u32 {
    let lo = height.saturating_sub(10);
    let mut t: Vec<u32> = (lo..=height).map(|h| view.get(h).time).collect();
    t.sort_unstable();
    t[t.len() / 2]
}

/// `GetNextWorkRequired` for the block after `prev_height`.
pub fn next_work_required(params: &Params, view: &dyn HeaderView, prev_height: u32) -> u32 {
    let last = view.get(prev_height);
    let interval = params.difficulty_adjustment_interval();
    if (prev_height + 1) % interval != 0 {
        return last.bits.to_consensus();
    }
    let first = view.get(prev_height + 1 - interval);
    pow::calculate_next_work_required(
        last.bits.to_consensus(),
        last.time as i64,
        first.time as i64,
        params.pow_target_timespan,
        &params.pow_limit,
    )
}

/// Context-free header check (`CheckBlockHeader`): proof of work.
pub fn check_header_pow(params: &Params, header: &Header) -> Result<(), BlockError> {
    if !pow::check_proof_of_work(
        &header.block_hash(),
        header.bits.to_consensus(),
        &params.pow_limit,
    ) {
        return bad("high-hash", "proof of work failed");
    }
    Ok(())
}

/// `ContextualCheckBlockHeader` for a header at `prev_height + 1`.
pub fn check_header_contextual(
    params: &Params,
    view: &dyn HeaderView,
    prev_height: u32,
    header: &Header,
    now: Option<u32>,
) -> Result<(), BlockError> {
    if header.bits.to_consensus() != next_work_required(params, view, prev_height) {
        return bad("bad-diffbits", "incorrect proof of work");
    }
    if header.time <= median_time_past(view, prev_height) {
        return bad("time-too-old", "block's timestamp is too early");
    }
    if let Some(now) = now {
        if header.time > now.saturating_add(MAX_FUTURE_BLOCK_TIME) {
            return bad("time-too-new", "block timestamp too far in the future");
        }
    }
    // BIP34, BIP66 and BIP65 are active from height 1 on signets.
    if header.version.to_consensus() < 4 {
        return bad(
            &format!("bad-version(0x{:08x})", header.version.to_consensus()),
            "",
        );
    }
    Ok(())
}

fn is_final(tx: &Transaction, height: u32, cutoff: u32) -> bool {
    let lt = tx.lock_time.to_consensus_u32();
    if lt == 0 {
        return true;
    }
    let limit = if lt < LOCKTIME_THRESHOLD {
        height
    } else {
        cutoff
    };
    if (lt as i64) < limit as i64 {
        return true;
    }
    tx.input.iter().all(|i| i.sequence.0 == SEQUENCE_FINAL)
}

fn subsidy(height: u32) -> u64 {
    let halvings = height / 210_000;
    if halvings >= 64 {
        0
    } else {
        (50 * 100_000_000u64) >> halvings
    }
}

fn is_unspendable(spk: &[u8]) -> bool {
    (!spk.is_empty() && spk[0] == crate::opcodes::OP_RETURN) || spk.len() > 10_000
}

fn base_size(block: &Block) -> usize {
    80 + VarInt(block.txdata.len() as u64).size()
        + block.txdata.iter().map(|t| t.base_size()).sum::<usize>()
}

/// Whether `tx` spends through the ECC leaf version of P2MR (0xc4): what the
/// Tripwire disables. `spent[i]` is the output spent by input `i`.
pub fn spends_ecc_leaf(tx: &Transaction, spent: &[TxOut]) -> bool {
    tx.input
        .iter()
        .zip(spent)
        .any(|(i, o)| leaf_version(o, &i.witness) == Some(crate::interpreter::P2MR_LEAF_ECC))
}

/// The leaf version of a P2MR spend, from its control block.
fn leaf_version(spent: &TxOut, witness: &bitcoin::Witness) -> Option<u8> {
    let spk = spent.script_pubkey.as_bytes();
    if !(spk.len() == 34 && spk[0] == 0x52 && spk[1] == 0x20) {
        return None;
    }
    let w: Vec<&[u8]> = witness.iter().collect();
    let annex = w.len() >= 3 && w.last().is_some_and(|e| e.first() == Some(&0x50));
    let n = w.len().checked_sub(1 + annex as usize)?;
    if n == 0 {
        return None;
    }
    w[n].first().map(|b| b & 0xfe)
}

impl Chain {
    /// A chain holding only the genesis block (whose output is not
    /// spendable, as in Core).
    pub fn new(params: Params) -> Self {
        let g = params.genesis.header;
        let h = g.block_hash();
        Chain {
            headers: vec![g],
            hashes: vec![h],
            work: vec![pow::block_proof(g.bits.to_consensus())],
            index: HashMap::from([(h, 0)]),
            utxo: HashMap::new(),
            undo: VecDeque::new(),
            tripwire: None,
            params,
        }
    }

    pub fn height(&self) -> u32 {
        self.headers.len() as u32 - 1
    }

    pub fn tip_hash(&self) -> BlockHash {
        *self.hashes.last().unwrap()
    }

    pub fn tip_header(&self) -> Header {
        *self.headers.last().unwrap()
    }

    pub fn header(&self, height: u32) -> Option<Header> {
        self.headers.get(height as usize).copied()
    }

    pub fn hash(&self, height: u32) -> Option<BlockHash> {
        self.hashes.get(height as usize).copied()
    }

    /// Height of a block of the active chain.
    pub fn height_of(&self, hash: &BlockHash) -> Option<u32> {
        self.index.get(hash).copied()
    }

    /// Total work of the chain up to `height`.
    pub fn work(&self, height: u32) -> U256 {
        self.work[height as usize]
    }

    pub fn utxo_count(&self) -> usize {
        self.utxo.len()
    }

    pub fn utxo_total(&self) -> u64 {
        self.utxo.values().map(|c| c.txout.value.to_sat()).sum()
    }

    pub fn coin(&self, outpoint: &OutPoint) -> Option<&Coin> {
        self.utxo.get(outpoint)
    }

    /// Height and hash of the block that tripped the Tripwire, if any.
    pub fn tripwire(&self) -> Option<(u32, BlockHash)> {
        self.tripwire
    }

    /// How many blocks [`Chain::disconnect_tip`] can still undo.
    pub fn undo_depth(&self) -> usize {
        self.undo.len()
    }

    /// Consensus flags for the next block.
    pub fn next_block_flags(&self) -> Flags {
        self.params
            .script_flags(self.height() + 1, self.tripwire.is_some())
    }

    /// Median time past of the active chain at `height`.
    pub fn median_time_past(&self, height: u32) -> u32 {
        median_time_past(&|h: u32| self.headers[h as usize], height)
    }

    /// Block locator for `getheaders` (Core's `LocatorEntries`).
    pub fn locator(&self) -> Vec<BlockHash> {
        let mut v = Vec::new();
        let mut h = self.height() as i64;
        let mut step = 1;
        while h > 0 {
            v.push(self.hashes[h as usize]);
            if v.len() >= 10 {
                step *= 2;
            }
            h -= step;
        }
        v.push(self.hashes[0]);
        v
    }

    /// Check a header that would extend the chain of `view` at
    /// `prev_height + 1` (proof of work and contextual rules).
    pub fn check_header(
        &self,
        view: &dyn HeaderView,
        prev_height: u32,
        header: &Header,
        now: Option<u32>,
    ) -> Result<(), BlockError> {
        check_header_pow(&self.params, header)?;
        check_header_contextual(&self.params, view, prev_height, header, now)
    }

    /// Validate `block` on top of the tip and connect it.
    pub fn connect_block(
        &mut self,
        block: &Block,
        checks: Checks,
    ) -> Result<BlockStats, BlockError> {
        if block.header.prev_blockhash != self.tip_hash() {
            return Err(BlockError::new(
                "prev-blk-not-tip",
                "block does not extend the tip",
            ));
        }
        let height = self.height() + 1;
        let view = |h: u32| self.headers[h as usize];
        self.check_header(&view, height - 1, &block.header, checks.now)?;
        self.check_block(block)?;
        self.contextual_check_block(block, height)?;
        let (undo, created, stats) = self.connect_txs(block, height, checks)?;
        for (o, _) in &undo.spent {
            self.utxo.remove(o);
        }
        for (o, c) in created {
            self.utxo.insert(o, c);
        }
        let hash = block.block_hash();
        self.headers.push(block.header);
        self.hashes.push(hash);
        let w = pow::add(
            *self.work.last().unwrap(),
            pow::block_proof(block.header.bits.to_consensus()),
        );
        self.work.push(w);
        self.index.insert(hash, height);
        if undo.tripped {
            self.tripwire = Some((height, hash));
        }
        self.undo.push_back(undo);
        if self.undo.len() > MAX_REORG_DEPTH {
            self.undo.pop_front();
        }
        Ok(stats)
    }

    /// Undo the tip block (for reorganisations). Fails when its undo data
    /// is gone (more than [`MAX_REORG_DEPTH`] blocks back) or at genesis.
    pub fn disconnect_tip(&mut self) -> Result<(), BlockError> {
        if self.height() == 0 {
            return bad("disconnect-genesis", "");
        }
        let undo = self
            .undo
            .pop_back()
            .ok_or_else(|| BlockError::new("disconnect-too-deep", "no undo data"))?;
        for o in &undo.created {
            self.utxo.remove(o);
        }
        for (o, c) in undo.spent {
            self.utxo.insert(o, c);
        }
        if undo.tripped {
            self.tripwire = None;
        }
        let hash = self.hashes.pop().unwrap();
        self.headers.pop();
        self.work.pop();
        self.index.remove(&hash);
        Ok(())
    }

    /// `CheckBlock` without the header (checked before) and with the signet
    /// solution.
    fn check_block(&self, block: &Block) -> Result<(), BlockError> {
        if !signet::check_block_solution(block, &self.params.challenge) {
            return bad(
                "bad-signet-blksig",
                "signet block signature validation failure",
            );
        }
        let txids: Vec<[u8; 32]> = block
            .txdata
            .iter()
            .map(|t| t.compute_txid().to_byte_array())
            .collect();
        let (root, mutated) = signet::merkle_root(txids);
        if block.header.merkle_root.to_byte_array() != root {
            return bad("bad-txnmrklroot", "hashMerkleRoot mismatch");
        }
        if mutated {
            return bad("bad-txns-duplicate", "duplicate transaction");
        }
        if block.txdata.is_empty()
            || block.txdata.len() as u64 * 4 > MAX_BLOCK_WEIGHT
            || base_size(block) as u64 * 4 > MAX_BLOCK_WEIGHT
        {
            return bad("bad-blk-length", "size limits failed");
        }
        if !block.txdata[0].is_coinbase() {
            return bad("bad-cb-missing", "first tx is not coinbase");
        }
        if block.txdata[1..].iter().any(|t| t.is_coinbase()) {
            return bad("bad-cb-multiple", "more than one coinbase");
        }
        for (i, tx) in block.txdata.iter().enumerate() {
            if let Err(e) = check_transaction(tx) {
                return bad(tx_error_reason(e), format!("transaction {i}"));
            }
        }
        let legacy: u64 = block.txdata.iter().map(sigops::legacy_sig_op_count).sum();
        if legacy * 4 > MAX_BLOCK_SIGOPS_COST {
            return bad("bad-blk-sigops", "out-of-bounds SigOpCount");
        }
        Ok(())
    }

    fn contextual_check_block(&self, block: &Block, height: u32) -> Result<(), BlockError> {
        let cutoff = self.median_time_past(height - 1);
        for (i, tx) in block.txdata.iter().enumerate() {
            if !is_final(tx, height, cutoff) {
                return bad("bad-txns-nonfinal", format!("non-final transaction {i}"));
            }
        }
        let mut expect = Vec::new();
        crate::script::push_int(&mut expect, height as i64);
        if !block.txdata[0].input[0]
            .script_sig
            .as_bytes()
            .starts_with(&expect)
        {
            return bad("bad-cb-height", "block height mismatch in coinbase");
        }
        check_witness_commitment(block)?;
        if block.weight().to_wu() > MAX_BLOCK_WEIGHT {
            return bad("bad-blk-weight", "weight limit failed");
        }
        Ok(())
    }

    fn connect_txs(
        &self,
        block: &Block,
        height: u32,
        checks: Checks,
    ) -> Result<Connected, BlockError> {
        let tripped = self.tripwire.is_some();
        let p2mr_active = height >= self.params.p2mr_height;
        let f = self.params.script_flags(height, tripped);
        let prev_mtp = self.median_time_past(height - 1);
        // Changes of this block over the UTXO set: Some = created, None = spent.
        let mut overlay: HashMap<OutPoint, Option<Coin>> = HashMap::new();
        let mut undo = Undo {
            spent: Vec::new(),
            created: Vec::new(),
            tripped: false,
        };
        let mut stats = BlockStats {
            height,
            txs: block.txdata.len(),
            ..Default::default()
        };
        let mut fees: i64 = 0;
        let mut sigops: u64 = 0;
        let mut script_jobs: Vec<(usize, Vec<TxOut>)> = Vec::new();

        for (i, tx) in block.txdata.iter().enumerate() {
            let txid = tx.compute_txid();
            let mut spent: Vec<TxOut> = Vec::with_capacity(tx.input.len());
            if !tx.is_coinbase() {
                // CheckTxInputs
                let mut coins = Vec::with_capacity(tx.input.len());
                for inp in &tx.input {
                    let o = inp.previous_output;
                    let c = match overlay.get(&o) {
                        Some(c) => c.clone(),
                        None => self.utxo.get(&o).cloned(),
                    };
                    let c = c.ok_or_else(|| missing(i))?;
                    coins.push(c);
                }
                let mut value_in: i64 = 0;
                for c in &coins {
                    if c.coinbase && height - c.height < COINBASE_MATURITY {
                        return Err(BlockError::new(
                            "bad-txns-premature-spend-of-coinbase",
                            format!("transaction {i}"),
                        ));
                    }
                    let v = c.txout.value.to_sat() as i64;
                    value_in += v;
                    if !(0..=MAX_MONEY).contains(&v) || !(0..=MAX_MONEY).contains(&value_in) {
                        return Err(BlockError::new("bad-txns-inputvalues-outofrange", ""));
                    }
                }
                let value_out: i64 = tx.output.iter().map(|o| o.value.to_sat() as i64).sum();
                if value_in < value_out {
                    return Err(BlockError::new(
                        "bad-txns-in-belowout",
                        format!("transaction {i}"),
                    ));
                }
                let fee = value_in - value_out;
                if !(0..=MAX_MONEY).contains(&fee) {
                    return Err(BlockError::new("bad-txns-fee-outofrange", ""));
                }
                fees += fee;
                if !(0..=MAX_MONEY).contains(&fees) {
                    return Err(BlockError::new("bad-txns-accumulated-fee-outofrange", ""));
                }
                // BIP68
                if !self.sequence_locks_ok(tx, &coins, height, prev_mtp) {
                    return Err(BlockError::new(
                        "bad-txns-nonfinal",
                        format!("non-BIP68-final transaction {i}"),
                    ));
                }
                spent = coins.iter().map(|c| c.txout.clone()).collect();
                for (inp, c) in tx.input.iter().zip(coins) {
                    stats.inputs += 1;
                    match leaf_version(&c.txout, &inp.witness) {
                        Some(0xc0) => stats.p2mr_inputs[0] += 1,
                        Some(0xc2) => stats.p2mr_inputs[1] += 1,
                        Some(0xc4) => stats.p2mr_inputs[2] += 1,
                        Some(_) => stats.p2mr_inputs[3] += 1,
                        None => {}
                    }
                    if p2mr_active
                        && !tripped
                        && c.txout.script_pubkey.as_bytes() == self.params.tripwire_spk
                    {
                        undo.tripped = true;
                    }
                    let o = inp.previous_output;
                    if overlay.remove(&o).is_none() {
                        // From the UTXO set (not created in this block).
                        undo.spent.push((o, c));
                        overlay.insert(o, None);
                    }
                }
            }
            sigops += sigops::transaction_sig_op_cost(tx, &spent, f);
            if sigops > MAX_BLOCK_SIGOPS_COST {
                return Err(BlockError::new("bad-blk-sigops", "too many sigops"));
            }
            if !tx.is_coinbase() && checks.scripts {
                script_jobs.push((i, spent));
            }
            // AddCoins, with BIP30 (enforced on signets: their BIP34Hash is unset).
            for (n, out) in tx.output.iter().enumerate() {
                let o = OutPoint::new(txid, n as u32);
                let exists = match overlay.get(&o) {
                    Some(c) => c.is_some(),
                    None => self.utxo.contains_key(&o),
                };
                if exists {
                    return Err(BlockError::new(
                        "bad-txns-BIP30",
                        "tried to overwrite transaction",
                    ));
                }
                if is_unspendable(out.script_pubkey.as_bytes()) {
                    continue;
                }
                overlay.insert(
                    o,
                    Some(Coin {
                        txout: out.clone(),
                        height,
                        coinbase: i == 0,
                    }),
                );
            }
        }
        let reward = fees as u64 + subsidy(height);
        let cb_out: u64 = block.txdata[0]
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .sum();
        if cb_out > reward {
            return Err(BlockError::new(
                "bad-cb-amount",
                format!("coinbase pays too much (actual={cb_out} vs limit={reward})"),
            ));
        }
        verify_scripts(block, &script_jobs, f)?;
        stats.fees = fees as u64;
        stats.tripped_tripwire = undo.tripped;

        let created: Vec<(OutPoint, Coin)> = overlay
            .into_iter()
            .filter_map(|(o, c)| c.map(|c| (o, c)))
            .collect();
        undo.created = created.iter().map(|(o, _)| *o).collect();
        Ok((undo, created, stats))
    }

    fn sequence_locks_ok(
        &self,
        tx: &Transaction,
        coins: &[Coin],
        height: u32,
        prev_mtp: u32,
    ) -> bool {
        if tx.version.0 < 2 {
            return true;
        }
        let (mut min_height, mut min_time): (i64, i64) = (-1, -1);
        for (inp, c) in tx.input.iter().zip(coins) {
            let seq = inp.sequence.0;
            if seq & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
                continue;
            }
            let coin_height = c.height as i64;
            if seq & SEQUENCE_LOCKTIME_TYPE_FLAG != 0 {
                let at = (coin_height - 1).max(0) as u32;
                let coin_time = if at <= self.height() {
                    self.median_time_past(at)
                } else {
                    prev_mtp
                } as i64;
                min_time = min_time.max(
                    coin_time
                        + (((seq & SEQUENCE_LOCKTIME_MASK) as i64)
                            << SEQUENCE_LOCKTIME_GRANULARITY)
                        - 1,
                );
            } else {
                min_height =
                    min_height.max(coin_height + (seq & SEQUENCE_LOCKTIME_MASK) as i64 - 1);
            }
        }
        !(min_height >= height as i64 || min_time >= prev_mtp as i64)
    }
}

fn missing(i: usize) -> BlockError {
    BlockError::new(
        "bad-txns-inputs-missingorspent",
        format!("transaction {i}: inputs missing/spent"),
    )
}

fn tx_error_reason(e: crate::tx::TxError) -> &'static str {
    use crate::tx::TxError::*;
    match e {
        NoInputs => "bad-txns-vin-empty",
        NoOutputs => "bad-txns-vout-empty",
        Oversize => "bad-txns-oversize",
        NegativeOutput => "bad-txns-vout-negative",
        OutputTooLarge => "bad-txns-vout-toolarge",
        TotalTooLarge => "bad-txns-txouttotal-toolarge",
        DuplicateInputs => "bad-txns-inputs-duplicate",
        BadCoinbaseLength => "bad-cb-length",
        NullPrevout => "bad-txns-prevout-null",
    }
}

/// `CheckWitnessMalleation` with segwit active.
fn check_witness_commitment(block: &Block) -> Result<(), BlockError> {
    let cb = &block.txdata[0];
    if let Some(pos) = signet::witness_commitment_index(cb) {
        let w = &cb.input[0].witness;
        if w.len() != 1 || w.iter().next().map(|e| e.len()) != Some(32) {
            return bad(
                "bad-witness-nonce-size",
                "invalid witness reserved value size",
            );
        }
        let mut leaves = vec![[0u8; 32]];
        leaves.extend(
            block.txdata[1..]
                .iter()
                .map(|t| t.compute_wtxid().to_byte_array()),
        );
        let (root, _) = signet::merkle_root(leaves);
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&root);
        b[32..].copy_from_slice(w.iter().next().unwrap());
        let h = sha256d::Hash::hash(&b).to_byte_array();
        if cb.output[pos].script_pubkey.as_bytes()[6..38] != h {
            return bad(
                "bad-witness-merkle-match",
                "witness merkle commitment mismatch",
            );
        }
        return Ok(());
    }
    if block
        .txdata
        .iter()
        .any(|t| t.input.iter().any(|i| !i.witness.is_empty()))
    {
        return bad("unexpected-witness", "unexpected witness data found");
    }
    Ok(())
}

fn verify_scripts(block: &Block, jobs: &[(usize, Vec<TxOut>)], f: Flags) -> Result<(), BlockError> {
    let fail = |i: usize, e: crate::VerifyError| {
        BlockError::new(
            "block-script-verify-flag-failed",
            format!("transaction {i}: {e}"),
        )
    };
    #[cfg(feature = "parallel")]
    {
        let items: Vec<(&Transaction, &[TxOut])> = jobs
            .iter()
            .map(|(i, s)| (&block.txdata[*i], s.as_slice()))
            .collect();
        crate::tx::verify_transactions_parallel(&items, f).map_err(|(k, e)| fail(jobs[k].0, e))
    }
    #[cfg(not(feature = "parallel"))]
    {
        for (i, spent) in jobs {
            crate::tx::verify_transaction(&block.txdata[*i], spent, f).map_err(|e| fail(*i, e))?;
        }
        Ok(())
    }
}

/// Blocks stored in Core's `blk*.dat` layout (`magic`, `u32` LE size,
/// block), read one at a time. Zero padding at the end (Core preallocates
/// its files) ends the stream.
pub struct BlockReader<R> {
    r: R,
    magic: [u8; 4],
    offset: u64,
}

impl<R: std::io::Read> BlockReader<R> {
    pub fn new(r: R, magic: [u8; 4]) -> Self {
        BlockReader {
            r,
            magic,
            offset: 0,
        }
    }
}

impl<R: std::io::Read> Iterator for BlockReader<R> {
    type Item = Result<Block, String>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut head = [0u8; 8];
        let mut got = 0;
        while got < 8 {
            match self.r.read(&mut head[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) => return Some(Err(e.to_string())),
            }
        }
        if got == 0 || (head[..got].iter().all(|&b| b == 0)) {
            return None;
        }
        let at = self.offset;
        if got < 8 {
            return Some(Err(format!("truncated record at byte {at}")));
        }
        if head[..4] != self.magic {
            return Some(Err(format!("bad magic at byte {at}")));
        }
        let n = u32::from_le_bytes(head[4..].try_into().unwrap()) as usize;
        if n > 4_000_000 {
            return Some(Err(format!("oversized record at byte {at}")));
        }
        let mut raw = vec![0u8; n];
        if let Err(e) = self.r.read_exact(&mut raw) {
            return Some(Err(format!("truncated block at byte {at}: {e}")));
        }
        self.offset += 8 + n as u64;
        Some(deserialize(&raw).map_err(|e| format!("block at byte {at}: {e}")))
    }
}

/// Every block of a `blk*.dat`-style buffer.
pub fn read_block_file(data: &[u8], magic: [u8; 4]) -> Result<Vec<Block>, String> {
    BlockReader::new(data, magic).collect()
}

/// One `blk*.dat` record.
pub fn block_file_record(block: &Block, magic: [u8; 4]) -> Vec<u8> {
    let raw = bitcoin::consensus::serialize(block);
    let mut v = Vec::with_capacity(raw.len() + 8);
    v.extend_from_slice(&magic);
    v.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    v.extend_from_slice(&raw);
    v
}
