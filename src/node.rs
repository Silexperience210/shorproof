//! A validating SHRINCSnet node: downloads blocks from one peer over the
//! Bitcoin P2P protocol, checks them with [`crate::chain`] (every consensus
//! rule, every script, the signet signature, the Tripwire) and keeps the
//! valid chain in a data directory.
//!
//! What it does not do: relay transactions, serve blocks to other nodes,
//! keep a mempool or a wallet. It follows the network and tells you
//! whether every block is valid under shorproof's rules.
//!
//! Data directory: `blocks.dat` (the active chain from height 1, in Core's
//! `blk*.dat` record layout) and `status.json` (tip, Tripwire state).

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::block::Header;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::p2p::address::Address;
use bitcoin::p2p::message::{NetworkMessage, RawNetworkMessage};
use bitcoin::p2p::message_blockdata::{GetHeadersMessage, Inventory};
use bitcoin::p2p::message_network::VersionMessage;
use bitcoin::p2p::{Magic, ServiceFlags};
use bitcoin::{Block, BlockHash};

use crate::chain::pow::{self, U256};
use crate::chain::{
    BlockError, BlockReader, Chain, Checks, Params, block_file_record, check_header_contextual,
    check_header_pow,
};

const PROTOCOL_VERSION: u32 = 70016;
const MAX_MESSAGE: usize = 4_000_000 + 1024;
const MAX_HEADERS: usize = 2000;
const BLOCKS_IN_FLIGHT: usize = 16;
const STALL: Duration = Duration::from_secs(300);

/// How to run the node.
#[derive(Debug, Clone)]
pub struct Config {
    pub params: Params,
    /// Where `blocks.dat` and `status.json` live. `None`: memory only.
    pub data_dir: Option<PathBuf>,
    /// Peers to connect to, tried in turn (`host:port`).
    pub peers: Vec<String>,
    /// Block files (`blk*.dat` layout) to validate and add before going
    /// online, e.g. a SHRINCSnet Core node's `blocks/blk00000.dat`.
    pub import: Vec<PathBuf>,
    /// Re-run the scripts of blocks already in `blocks.dat`.
    pub reverify: bool,
    /// Return once the tip matches the peer's best header.
    pub exit_when_synced: bool,
    /// Do not connect to any peer (only load and import).
    pub offline: bool,
}

/// Where the node stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub height: u32,
    pub tip: BlockHash,
    pub tripwire: Option<(u32, BlockHash)>,
    /// Blocks rejected as invalid (hash, reason).
    pub rejected: Vec<(BlockHash, String)>,
}

fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn log(msg: &str) {
    // A closed stdout (piped into `head`, a stopped log viewer) must not
    // stop the node.
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{msg}");
    let _ = out.flush();
}

/// The active chain's blocks on disk.
struct Store {
    file: File,
    /// End offset of the record of each height (index 0 = genesis = 0).
    ends: Vec<u64>,
}

impl Store {
    fn append(&mut self, block: &Block, magic: [u8; 4]) -> std::io::Result<()> {
        let rec = block_file_record(block, magic);
        let end = *self.ends.last().unwrap();
        self.file.seek(SeekFrom::Start(end))?;
        self.file.write_all(&rec)?;
        self.file.flush()?;
        self.ends.push(end + rec.len() as u64);
        Ok(())
    }

    fn truncate_to(&mut self, height: u32) -> std::io::Result<()> {
        self.ends.truncate(height as usize + 1);
        self.file.set_len(*self.ends.last().unwrap())
    }
}

#[derive(Clone)]
struct Entry {
    header: Header,
    height: u32,
    work: U256,
}

/// Every valid header seen, the best one, and the blocks to fetch.
pub struct Node {
    pub chain: Chain,
    store: Option<Store>,
    data_dir: Option<PathBuf>,
    tree: HashMap<BlockHash, Entry>,
    invalid: HashSet<BlockHash>,
    best: BlockHash,
    /// The best header's branch, by height.
    best_chain: Vec<BlockHash>,
    in_flight: HashMap<BlockHash, Instant>,
    buffer: HashMap<BlockHash, Block>,
    pub rejected: Vec<(BlockHash, String)>,
    headers_done: bool,
    peer: String,
}

impl Node {
    pub fn new(params: Params) -> Self {
        let chain = Chain::new(params);
        let g = chain.tip_header();
        let h = chain.tip_hash();
        Node {
            tree: HashMap::from([(
                h,
                Entry {
                    header: g,
                    height: 0,
                    work: chain.work(0),
                },
            )]),
            best: h,
            best_chain: vec![h],
            chain,
            store: None,
            data_dir: None,
            invalid: HashSet::new(),
            in_flight: HashMap::new(),
            buffer: HashMap::new(),
            rejected: Vec::new(),
            headers_done: false,
            peer: String::new(),
        }
    }

    fn magic(&self) -> [u8; 4] {
        self.chain.params.magic
    }

    fn add_active_to_tree(&mut self) {
        let h = self.chain.height();
        let hash = self.chain.tip_hash();
        self.tree.insert(
            hash,
            Entry {
                header: self.chain.tip_header(),
                height: h,
                work: self.chain.work(h),
            },
        );
        if self.chain.work(h) > self.tree[&self.best].work {
            self.set_best(hash);
        }
    }

    fn set_best(&mut self, new: BlockHash) {
        self.best = new;
        let mut add = Vec::new();
        let mut h = new;
        loop {
            let e = &self.tree[&h];
            if self.best_chain.get(e.height as usize) == Some(&h) {
                self.best_chain.truncate(e.height as usize + 1);
                break;
            }
            add.push(h);
            h = e.header.prev_blockhash;
        }
        self.best_chain.extend(add.into_iter().rev());
    }

    /// Open (or create) the data directory and reload its blocks.
    pub fn open_store(&mut self, dir: &Path, reverify: bool) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join("blocks.dat");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut ends = vec![0u64];
        let magic = self.magic();
        let t0 = Instant::now();
        {
            file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            let r = BufReader::with_capacity(1 << 22, &mut file);
            for b in BlockReader::new(r, magic) {
                let Ok(b) = b else {
                    log("blocks.dat: unreadable record, dropping the rest");
                    break;
                };
                let checks = Checks {
                    scripts: reverify,
                    now: None,
                };
                if let Err(e) = self.chain.connect_block(&b, checks) {
                    log(&format!(
                        "blocks.dat: block {} no longer valid ({e}), dropping it and the rest",
                        self.chain.height() + 1
                    ));
                    break;
                }
                let rec = block_file_record(&b, magic).len() as u64;
                ends.push(ends.last().unwrap() + rec);
                self.add_active_to_tree();
            }
        }
        file.set_len(*ends.last().unwrap())
            .map_err(|e| e.to_string())?;
        if self.chain.height() > 0 {
            log(&format!(
                "loaded {} blocks from {} in {:.1?}{}",
                self.chain.height(),
                path.display(),
                t0.elapsed(),
                if reverify { ", scripts re-checked" } else { "" }
            ));
        }
        self.store = Some(Store { file, ends });
        self.data_dir = Some(dir.to_path_buf());
        Ok(())
    }

    /// Validate the blocks of a `blk*.dat`-style file and add those that
    /// extend the chain (in any order; others are ignored). A Core
    /// `xor.dat` next to the file is applied.
    pub fn import(&mut self, path: &Path) -> Result<u32, String> {
        let key = path
            .parent()
            .map(|d| d.join("xor.dat"))
            .and_then(|p| std::fs::read(p).ok())
            .filter(|k| k.len() == 8 && k.iter().any(|&b| b != 0));
        let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let r = XorReader {
            r: BufReader::with_capacity(1 << 22, f),
            key,
            pos: 0,
        };
        let mut orphans: HashMap<BlockHash, Block> = HashMap::new();
        let mut added = 0;
        for b in BlockReader::new(r, self.magic()) {
            let b = b.map_err(|e| format!("{}: {e}", path.display()))?;
            if self.chain.height_of(&b.block_hash()).is_some() {
                continue;
            }
            orphans.insert(b.header.prev_blockhash, b);
            while let Some(next) = orphans.remove(&self.chain.tip_hash()) {
                self.connect(&next, Checks::default())
                    .map_err(|e| format!("{}: block {}: {e}", path.display(), next.block_hash()))?;
                added += 1;
            }
        }
        Ok(added)
    }

    fn connect(&mut self, b: &Block, checks: Checks) -> Result<(), BlockError> {
        let stats = self.chain.connect_block(b, checks)?;
        if let Some(s) = &mut self.store {
            s.append(b, self.chain.params.magic)
                .map_err(|e| BlockError {
                    reason: "store".into(),
                    detail: e.to_string(),
                })?;
        }
        self.add_active_to_tree();
        if stats.tripped_tripwire {
            log(&format!(
                "TRIPWIRE TRIPPED by block {} at height {}: someone spent the Tripwire output, so P-521 \
                 must be considered broken. The ECC leaf version of P2MR (0xc4) is disabled from height {} on.",
                b.block_hash(),
                stats.height,
                stats.height + 1
            ));
        }
        let h = stats.height;
        if h % 500 == 0 || self.synced() {
            log(&format!(
                "block {h} {} ({} txs, {} P2MR inputs)",
                b.block_hash(),
                stats.txs,
                stats.p2mr_inputs.iter().sum::<usize>()
            ));
        }
        Ok(())
    }

    fn disconnect(&mut self) -> Result<(), String> {
        let h = self.chain.tip_hash();
        self.chain
            .disconnect_tip()
            .map_err(|e| format!("cannot reorganise: {e}"))?;
        if let Some(s) = &mut self.store {
            s.truncate_to(self.chain.height())
                .map_err(|e| e.to_string())?;
        }
        log(&format!("disconnected block {h} (reorganisation)"));
        Ok(())
    }

    pub fn write_status(&self) {
        let Some(dir) = &self.data_dir else { return };
        let tw = match self.chain.tripwire() {
            Some((h, b)) => format!(r#"{{"tripped":true,"height":{h},"block":"{b}"}}"#),
            None => r#"{"tripped":false}"#.into(),
        };
        let s = format!(
            "{{\"network\":\"{}\",\"height\":{},\"tip\":\"{}\",\"tip_time\":{},\"best_header_height\":{},\"synced\":{},\"utxos\":{},\"tripwire\":{},\"peer\":\"{}\",\"updated\":{}}}\n",
            self.chain.params.name,
            self.chain.height(),
            self.chain.tip_hash(),
            self.chain.tip_header().time,
            self.tree[&self.best].height,
            self.synced(),
            self.chain.utxo_count(),
            tw,
            self.peer.replace('"', ""),
            now()
        );
        let tmp = dir.join("status.json.tmp");
        if std::fs::write(&tmp, s).is_ok() {
            let _ = std::fs::rename(tmp, dir.join("status.json"));
        }
    }

    pub fn synced(&self) -> bool {
        self.headers_done && self.chain.tip_hash() == self.best
    }

    pub fn summary(&self) -> Summary {
        Summary {
            height: self.chain.height(),
            tip: self.chain.tip_hash(),
            tripwire: self.chain.tripwire(),
            rejected: self.rejected.clone(),
        }
    }

    /// Header of `tip`'s branch at `height`: walk back from `tip` until the
    /// best branch, then index it.
    fn branch_header(&self, tip: BlockHash, height: u32) -> Header {
        let mut h = tip;
        loop {
            let e = &self.tree[&h];
            if e.height == height {
                return e.header;
            }
            if self.best_chain.get(e.height as usize) == Some(&h) {
                return self.tree[&self.best_chain[height as usize]].header;
            }
            h = e.header.prev_blockhash;
        }
    }

    /// Process a `headers` message. Returns whether more may follow.
    pub fn on_headers(&mut self, headers: &[Header]) -> Result<bool, String> {
        if headers.is_empty() {
            self.headers_done = true;
            return Ok(false);
        }
        for hd in headers {
            let hash = hd.block_hash();
            if self.tree.contains_key(&hash) {
                continue;
            }
            if self.invalid.contains(&hash) {
                return Err(format!("peer sent known-invalid header {hash}"));
            }
            if self.invalid.contains(&hd.prev_blockhash) {
                self.invalid.insert(hash);
                return Err(format!("header {hash} builds on an invalid block"));
            }
            let Some(parent) = self.tree.get(&hd.prev_blockhash).cloned() else {
                return Err(format!("header {hash} does not connect"));
            };
            let prev = hd.prev_blockhash;
            check_header_pow(&self.chain.params, hd).map_err(|e| format!("header {hash}: {e}"))?;
            let view = |h: u32| self.branch_header(prev, h);
            check_header_contextual(&self.chain.params, &view, parent.height, hd, Some(now()))
                .map_err(|e| format!("header {hash}: {e}"))?;
            let work = pow::add(parent.work, pow::block_proof(hd.bits.to_consensus()));
            self.tree.insert(
                hash,
                Entry {
                    header: *hd,
                    height: parent.height + 1,
                    work,
                },
            );
            if work > self.tree[&self.best].work {
                self.set_best(hash);
            }
        }
        let more = headers.len() == MAX_HEADERS;
        self.headers_done = !more;
        Ok(more)
    }

    /// The fork point of the active chain and the best branch, and the
    /// best branch's hashes after it.
    fn path_to_best(&self) -> (u32, Vec<BlockHash>) {
        let mut fork = self.chain.height().min(self.best_chain.len() as u32 - 1);
        while self.chain.hash(fork) != Some(self.best_chain[fork as usize]) {
            fork -= 1;
        }
        (fork, self.best_chain[fork as usize + 1..].to_vec())
    }

    /// Blocks to request next.
    fn wanted(&mut self) -> Vec<BlockHash> {
        let (_, path) = self.path_to_best();
        let stale: Vec<BlockHash> = self
            .in_flight
            .iter()
            .filter(|(_, t)| t.elapsed() > STALL)
            .map(|(h, _)| *h)
            .collect();
        for h in stale {
            self.in_flight.remove(&h);
        }
        let mut out = Vec::new();
        for h in path.into_iter().take(BLOCKS_IN_FLIGHT * 4) {
            if self.in_flight.len() + out.len() >= BLOCKS_IN_FLIGHT {
                break;
            }
            if !self.in_flight.contains_key(&h) && !self.buffer.contains_key(&h) {
                out.push(h);
            }
        }
        for h in &out {
            self.in_flight.insert(*h, Instant::now());
        }
        out
    }

    /// Process a downloaded block; connect what can be connected.
    pub fn on_block(&mut self, block: Block) -> Result<(), String> {
        let hash = block.block_hash();
        self.in_flight.remove(&hash);
        if !self.tree.contains_key(&hash) {
            // Unannounced: accept it as a header first.
            self.on_headers(&[block.header])?;
            self.headers_done = true;
        }
        self.buffer.insert(hash, block);
        loop {
            let (fork, path) = self.path_to_best();
            let Some(next) = path.first().copied() else {
                return Ok(());
            };
            if !self.buffer.contains_key(&next) {
                return Ok(());
            }
            while self.chain.height() > fork {
                self.disconnect()?;
            }
            let b = self.buffer.remove(&next).unwrap();
            if let Err(e) = self.connect(
                &b,
                Checks {
                    scripts: true,
                    now: Some(now()),
                },
            ) {
                self.reject(next, &e);
                return Err(format!("block {next} is invalid: {e}"));
            }
        }
    }

    fn reject(&mut self, hash: BlockHash, e: &BlockError) {
        log(&format!("REJECTED block {hash}: {e}"));
        self.rejected.push((hash, e.to_string()));
        // The block and every header built on it are invalid.
        let mut bad: HashSet<BlockHash> = HashSet::from([hash]);
        let mut grew = true;
        while grew {
            grew = false;
            for (h, e) in &self.tree {
                if !bad.contains(h) && bad.contains(&e.header.prev_blockhash) {
                    bad.insert(*h);
                    grew = true;
                }
            }
        }
        for h in &bad {
            self.tree.remove(h);
            self.buffer.remove(h);
            self.in_flight.remove(h);
        }
        self.invalid.extend(bad);
        let mut best = self
            .tree
            .iter()
            .max_by(|a, b| a.1.work.cmp(&b.1.work))
            .map(|(h, _)| *h)
            .unwrap();
        // Prefer the active tip among equals.
        if self.tree[&best].work == self.chain.work(self.chain.height()) {
            best = self.chain.tip_hash();
        }
        self.best_chain.truncate(1);
        self.set_best(best);
    }

    /// Locator from the best header (Core's `LocatorEntries`).
    fn locator(&self) -> Vec<BlockHash> {
        let mut v = Vec::new();
        let mut step = 1i64;
        let mut h = self.best_chain.len() as i64 - 1;
        while h > 0 {
            v.push(self.best_chain[h as usize]);
            if v.len() >= 10 {
                step *= 2;
            }
            h -= step;
        }
        v.push(self.best_chain[0]);
        v
    }
}

/// Reads a Core block file through its `xor.dat` obfuscation key.
struct XorReader<R> {
    r: R,
    key: Option<Vec<u8>>,
    pos: u64,
}

impl<R: Read> Read for XorReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.r.read(buf)?;
        if let Some(k) = &self.key {
            for (i, b) in buf[..n].iter_mut().enumerate() {
                *b ^= k[((self.pos + i as u64) % 8) as usize];
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// A connection to one peer.
pub struct Peer {
    stream: TcpStream,
    magic: Magic,
}

impl Peer {
    pub fn connect(addr: &SocketAddr, magic: [u8; 4], start_height: u32) -> Result<Self, String> {
        let stream = TcpStream::connect_timeout(addr, Duration::from_secs(10))
            .map_err(|e| format!("connect {addr}: {e}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| e.to_string())?;
        let mut p = Peer {
            stream,
            magic: Magic::from_bytes(magic),
        };
        let local = p.stream.local_addr().map_err(|e| e.to_string())?;
        let mut v = VersionMessage::new(
            ServiceFlags::NONE,
            now() as i64,
            Address::new(addr, ServiceFlags::NONE),
            Address::new(&local, ServiceFlags::NONE),
            u64::from_le_bytes(
                *BlockHash::hash(&now().to_le_bytes())
                    .as_byte_array()
                    .first_chunk()
                    .unwrap(),
            ),
            format!("/shorproof:{}/", env!("CARGO_PKG_VERSION")),
            start_height as i32,
        );
        v.version = PROTOCOL_VERSION;
        v.relay = false;
        p.send(NetworkMessage::Version(v))?;
        let (mut got_version, mut got_verack) = (false, false);
        let deadline = Instant::now() + Duration::from_secs(30);
        while !(got_version && got_verack) {
            if Instant::now() > deadline {
                return Err("handshake timed out".into());
            }
            match p.recv()? {
                Some(NetworkMessage::Version(v)) => {
                    if !v.services.has(ServiceFlags::WITNESS) {
                        return Err("peer does not serve witness data".into());
                    }
                    got_version = true;
                    p.send(NetworkMessage::Verack)?;
                }
                Some(NetworkMessage::Verack) => got_verack = true,
                Some(NetworkMessage::Ping(n)) => p.send(NetworkMessage::Pong(n))?,
                _ => {}
            }
        }
        Ok(p)
    }

    pub fn send(&mut self, msg: NetworkMessage) -> Result<(), String> {
        let raw = serialize(&RawNetworkMessage::new(self.magic, msg));
        self.stream
            .write_all(&raw)
            .map_err(|e| format!("send: {e}"))
    }

    /// The next message, or `None` on a read timeout.
    pub fn recv(&mut self) -> Result<Option<NetworkMessage>, String> {
        let mut head = [0u8; 24];
        match self.stream.read_exact(&mut head) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(format!("recv: {e}")),
        }
        if head[..4] != self.magic.to_bytes() {
            return Err("wrong network magic".into());
        }
        let n = u32::from_le_bytes(head[16..20].try_into().unwrap()) as usize;
        if n > MAX_MESSAGE {
            return Err(format!("oversized message ({n} bytes)"));
        }
        let mut buf = head.to_vec();
        buf.resize(24 + n, 0);
        self.stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .map_err(|e| e.to_string())?;
        let r = self.stream.read_exact(&mut buf[24..]);
        self.stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| e.to_string())?;
        r.map_err(|e| format!("recv: {e}"))?;
        let raw: RawNetworkMessage = deserialize(&buf).map_err(|e| format!("bad message: {e}"))?;
        Ok(Some(raw.into_payload()))
    }
}

fn resolve(peer: &str, default_port: u16) -> Result<SocketAddr, String> {
    let with_port = if peer
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        peer.to_string()
    } else {
        format!("{peer}:{default_port}")
    };
    with_port
        .to_socket_addrs()
        .map_err(|e| format!("{peer}: {e}"))?
        .next()
        .ok_or_else(|| format!("{peer}: no address"))
}

fn getheaders(node: &Node) -> NetworkMessage {
    NetworkMessage::GetHeaders(GetHeadersMessage {
        version: PROTOCOL_VERSION,
        locator_hashes: node.locator(),
        stop_hash: BlockHash::all_zeros(),
    })
}

/// One session with a peer: sync, then follow new blocks.
fn session(node: &mut Node, addr: &SocketAddr, exit_when_synced: bool) -> Result<(), String> {
    let mut p = Peer::connect(addr, node.magic(), node.chain.height())?;
    node.peer = addr.to_string();
    log(&format!("connected to {addr}"));
    p.send(NetworkMessage::SendHeaders)?;
    node.headers_done = false;
    p.send(getheaders(node))?;
    let mut last_status = Instant::now();
    let mut last_activity = Instant::now();
    loop {
        let msg = p.recv()?;
        if msg.is_some() {
            last_activity = Instant::now();
        } else if last_activity.elapsed() > Duration::from_secs(20 * 60) {
            return Err("peer silent for 20 minutes".into());
        }
        match msg {
            Some(NetworkMessage::Ping(n)) => p.send(NetworkMessage::Pong(n))?,
            Some(NetworkMessage::Headers(h)) => {
                if node.on_headers(&h)? {
                    p.send(getheaders(node))?;
                }
            }
            Some(NetworkMessage::Inv(items)) => {
                let new = items.iter().any(|i| {
                    matches!(i, Inventory::Block(h) | Inventory::WitnessBlock(h) if !node.tree.contains_key(h))
                });
                if new {
                    p.send(getheaders(node))?;
                }
            }
            Some(NetworkMessage::Block(b)) => node.on_block(b)?,
            Some(NetworkMessage::NotFound(_)) => {
                return Err("peer does not have a block we need".into());
            }
            _ => {}
        }
        let want = node.wanted();
        if !want.is_empty() {
            p.send(NetworkMessage::GetData(
                want.into_iter().map(Inventory::WitnessBlock).collect(),
            ))?;
        }
        if last_status.elapsed() > Duration::from_secs(10) || node.synced() {
            node.write_status();
            last_status = Instant::now();
        }
        if exit_when_synced && node.synced() {
            log(&format!(
                "synced: height {} tip {}",
                node.chain.height(),
                node.chain.tip_hash()
            ));
            return Ok(());
        }
    }
}

/// Run the node until it is stopped (or synced, with `exit_when_synced`).
pub fn run(cfg: Config) -> Result<Summary, String> {
    let mut node = Node::new(cfg.params.clone());
    if let Some(dir) = &cfg.data_dir {
        node.open_store(dir, cfg.reverify)?;
    }
    for f in &cfg.import {
        let t0 = Instant::now();
        let n = node.import(f)?;
        log(&format!(
            "imported {n} blocks from {} in {:.1?}: height {}",
            f.display(),
            t0.elapsed(),
            node.chain.height()
        ));
    }
    node.write_status();
    if cfg.offline {
        return Ok(node.summary());
    }
    let peers = if cfg.peers.is_empty() {
        cfg.params.seeds.clone()
    } else {
        cfg.peers.clone()
    };
    if peers.is_empty() {
        return Err("no peer to connect to (use --connect HOST:PORT)".into());
    }
    let mut failures = 0u32;
    loop {
        for peer in &peers {
            let r = resolve(peer, cfg.params.default_port)
                .and_then(|a| session(&mut node, &a, cfg.exit_when_synced));
            node.in_flight.clear();
            node.write_status();
            match r {
                Ok(()) => return Ok(node.summary()),
                Err(e) => {
                    log(&format!("peer {peer}: {e}"));
                    failures += 1;
                    if cfg.exit_when_synced && !node.rejected.is_empty() {
                        return Ok(node.summary());
                    }
                }
            }
        }
        if cfg.exit_when_synced && failures >= 3 * peers.len() as u32 {
            return Err("could not sync with any peer".into());
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}
