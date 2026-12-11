//! SHRINCS: hash-based post-quantum signatures (stateful FXMSS + stateless
//! SLH-DSA variant), instantiated with SHA-256.
//!
//! Independent Rust implementation of the SHRINCS draft BIP
//! (<https://github.com/SHRINCS/shrincs-bip>, `SHRINCS.md` / `impl/shrincs.py`
//! at 4a01ad5). Function names follow the specification. The test suite
//! regenerates the specification's official vector files and checks their
//! SHA-256 fingerprints against the ones committed upstream, so this code is
//! bit-for-bit identical to the reference.
//!
//! **Not audited.** Signing is constant time with respect to the secret key
//! (see [`sign`]). A signer must also manage SHRINCS state (see the
//! specification's "On Managing State" and [`crate::shrincs_signer`]).

use bitcoin::hashes::{Hash, HashEngine, sha256};

// ---------------------------------------------------------------------------
// Parameters and derived constants
// ---------------------------------------------------------------------------

pub const WOTS_C_CHAIN_BITS: u32 = 4;
pub const WOTS_TW_CHAIN_BITS: u32 = 4;
pub const SPHX_LAYER_COUNT: u32 = 5;
pub const SPHX_XMSS_HEIGHT: u32 = 9;
pub const SPHX_FORS_HEIGHT: u32 = 13;
pub const SPHX_FORS_COUNT: u32 = 10;
pub const FXMSS_HEIGHT: u8 = 255;
pub const BXMSS_MAX_DEPTH: u8 = 64;
pub const FXMSS_INDEX_BITS: u32 = 64;

const fn ceildiv(a: usize, b: usize) -> usize {
    a.div_ceil(b)
}

pub const WOTS_TW_CHAIN_COUNT1: usize = ceildiv(128, WOTS_TW_CHAIN_BITS as usize); // 32
pub const WOTS_TW_CHECKSUM_MAX: u32 = WOTS_TW_CHAIN_COUNT1 as u32 * ((1 << WOTS_TW_CHAIN_BITS) - 1); // 480
pub const WOTS_TW_CHAIN_COUNT2: usize = {
    // 1 + #{ n in [1, COUNT1) : 2^(bits*n) <= CHECKSUM_MAX }
    let mut c = 1;
    let mut n = 1;
    while n < WOTS_TW_CHAIN_COUNT1 {
        let bits = WOTS_TW_CHAIN_BITS as usize * n;
        if bits < 32 && (1u64 << bits) <= WOTS_TW_CHECKSUM_MAX as u64 {
            c += 1;
        }
        n += 1;
    }
    c
}; // 3
pub const WOTS_TW_CHAIN_COUNT: usize = WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2; // 35
pub const WOTS_TW_CHAINS_SIZE: usize = WOTS_TW_CHAIN_COUNT * 16; // 560
pub const WOTS_C_CHAIN_COUNT: usize = ceildiv(128, WOTS_C_CHAIN_BITS as usize); // 32
pub const WOTS_C_CHAINS_SIZE: usize = WOTS_C_CHAIN_COUNT * 16; // 512
pub const WOTS_C_CONSTANT_SUM: u32 = ceildiv(
    (WOTS_C_CHAIN_COUNT - 1) * ((1 << WOTS_C_CHAIN_BITS) - 1) + (1 << WOTS_C_CHAIN_BITS)
        - (1 << (WOTS_C_CHAIN_BITS as usize * WOTS_C_CHAIN_COUNT - 128)),
    2,
) as u32; // 240
pub const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + 16 * SPHX_XMSS_HEIGHT as usize; // 704
pub const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT as usize * SPHX_XMSS_SIGNATURE_SIZE;
pub const FXMSS_SIGNATURE_SIZE_MIN: usize = 2 + WOTS_C_CHAINS_SIZE + 16;
pub const FXMSS_SIGNATURE_SIZE_MAX: usize = 2 + WOTS_C_CHAINS_SIZE + 16 * FXMSS_HEIGHT as usize;
pub const SHRINCS_SF_SIGNATURE_SIZE_MIN: usize = 1 + 16 + 1 + FXMSS_SIGNATURE_SIZE_MIN; // 548
pub const SHRINCS_SF_SIGNATURE_SIZE_MAX: usize = 1 + 16 + 8 + FXMSS_SIGNATURE_SIZE_MAX; // 4619
pub const FORS_DIGEST_SIZE: usize =
    ceildiv(SPHX_FORS_COUNT as usize * SPHX_FORS_HEIGHT as usize, 8); // 17
pub const FORS_SIGNATURE_SIZE: usize =
    16 * SPHX_FORS_COUNT as usize * (SPHX_FORS_HEIGHT as usize + 1);
pub const SPHX_TREE_INDEX_BITS: u32 = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1); // 36
pub const SPHX_DIGEST_TREE_INDEX_SIZE: usize = ceildiv(SPHX_TREE_INDEX_BITS as usize, 8); // 5
pub const SPHX_DIGEST_LEAF_INDEX_SIZE: usize = ceildiv(SPHX_XMSS_HEIGHT as usize, 8); // 2
pub const SPHX_DIGEST_PREFIX_SIZE: usize =
    FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE;
pub const SPHX_SIGNATURE_SIZE: usize = 16 + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE; // 5776
pub const SHRINCS_SL_SIGNATURE_SIZE: usize = 1 + SPHX_SIGNATURE_SIZE; // 5777

pub const PUBKEY_SIZE: usize = 48;
pub const SECKEY_SIZE: usize = 82;

pub const FXMSS_SHAPE_UNBALANCED: u8 = 0;
pub const FXMSS_SHAPE_BALANCED: u8 = 1;

// ADRS types
const SL_WOTS_TW_HASH: u8 = 0;
const SL_WOTS_TW_PK: u8 = 1;
const SL_XMSS_TREE: u8 = 2;
const SL_FORS_TREE: u8 = 3;
const SL_FORS_ROOTS: u8 = 4;
const SL_WOTS_TW_PRF: u8 = 5;
const SL_FORS_PRF: u8 = 6;
const SF_WOTS_C_HASH: u8 = 16;
const SF_WOTS_C_PK: u8 = 17;
const SF_FXMSS_TREE: u8 = 18;
const SF_WOTS_C_PRF: u8 = 21;
const SF_WOTS_C_GRIND: u8 = 22;

type N16 = [u8; 16];

/// Errors from key generation and signing (verification just returns `false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidFxmssStructure,
    WotsCGrindExhausted,
    ContextTooLong,
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

/// `base_2b`, including the specification's zero-padding of short inputs.
pub fn base_2b(x: &[u8], b: u32, out_len: usize) -> Vec<u32> {
    let mut out = vec![0u32; out_len];
    let mut j = 0usize;
    let mut bits = 0u32;
    let mut total: u64 = 0;
    for o in out.iter_mut() {
        let refills = if b > bits { (b - bits).div_ceil(8) } else { 0 };
        for _ in 0..refills {
            total = (total << 8) + if j < x.len() { x[j] as u64 } else { 0 };
            j += 1;
            bits += 8;
        }
        bits -= b;
        *o = (total >> bits) as u32;
        total &= (1u64 << bits) - 1;
    }
    out
}

fn be_uint(s: &[u8]) -> u64 {
    s.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64)
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    for p in parts {
        e.input(p);
    }
    sha256::Hash::from_engine(e).to_byte_array()
}

fn first16(h: [u8; 32]) -> N16 {
    h[..16].try_into().unwrap()
}

fn hmac_sha256(key: &[u8], msg: &[&[u8]]) -> [u8; 32] {
    debug_assert!(key.len() <= 64);
    let mut padded = [0u8; 64];
    padded[..key.len()].copy_from_slice(key);
    let ipad: Vec<u8> = padded.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = padded.iter().map(|b| b ^ 0x5c).collect();
    let mut inner_parts: Vec<&[u8]> = vec![&ipad];
    inner_parts.extend_from_slice(msg);
    let inner = sha(&inner_parts);
    sha(&[&opad, &inner])
}

/// A 22-byte address: height, index, type and three payload words.
#[derive(Clone, Copy)]
struct Adrs {
    height: u8,
    index: u64,
    typ: u8,
    w1: u32,
    w2: u32,
    w3: u32,
}

impl Adrs {
    fn new(height: u8, index: u64, typ: u8, w1: u32, w2: u32, w3: u32) -> Self {
        Adrs {
            height,
            index,
            typ,
            w1,
            w2,
            w3,
        }
    }
    fn ser(&self) -> [u8; 22] {
        let mut a = [0u8; 22];
        a[0] = self.height;
        a[1..9].copy_from_slice(&self.index.to_be_bytes());
        a[9] = self.typ;
        a[10..14].copy_from_slice(&self.w1.to_be_bytes());
        a[14..18].copy_from_slice(&self.w2.to_be_bytes());
        a[18..22].copy_from_slice(&self.w3.to_be_bytes());
        a
    }
}

/// Tweakable hashes share the prefix `pk_seed || 0^48` (one SHA-256 block),
/// so its midstate is computed once per key.
#[derive(Clone)]
struct Ctx {
    pk_seed: N16,
    midstate: sha256::HashEngine,
}

impl Ctx {
    fn new(pk_seed: &[u8]) -> Self {
        let mut e = sha256::Hash::engine();
        e.input(pk_seed);
        e.input(&[0u8; 48]);
        Ctx {
            pk_seed: pk_seed.try_into().unwrap(),
            midstate: e,
        }
    }

    /// `T_sl`, `T_sf`, `T_k`, `F`, `H` and `PRF`: sha256(pk_seed || 0^48 || ADRS || M)[:16].
    fn thash(&self, adrs: &Adrs, m: &[&[u8]]) -> N16 {
        let mut e = self.midstate.clone();
        e.input(&adrs.ser());
        for p in m {
            e.input(p);
        }
        first16(sha256::Hash::from_engine(e).to_byte_array())
    }

    fn h_grind(&self, height: u8, index: u64, digest: &[u8; 32], counter: u16) -> N16 {
        let a = Adrs::new(height, index, SF_WOTS_C_GRIND, 0, 0, 0).ser();
        let mut e = self.midstate.clone();
        e.input(&a[..10]);
        e.input(digest);
        e.input(&[0u8; 8]);
        e.input(&counter.to_be_bytes());
        first16(sha256::Hash::from_engine(e).to_byte_array())
    }
}

fn h_msg_sl(r: &N16, pk_seed: &N16, sl_root: &N16, m: &[&[u8]]) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = vec![r, pk_seed, sl_root];
    parts.extend_from_slice(m);
    let inner = sha(&parts);
    sha(&[r, pk_seed, &inner, &[0u8; 4]])
}

fn h_msg_sf(
    r: &N16,
    pk_seed: &N16,
    sf_root: &N16,
    leaf_height: u8,
    leaf_index: u64,
    m: &[&[u8]],
) -> [u8; 32] {
    let mut leaf = [0u8; 9];
    leaf[0] = leaf_height;
    leaf[1..].copy_from_slice(&leaf_index.to_be_bytes());
    let mut parts: Vec<&[u8]> = vec![r, pk_seed, sf_root, &leaf];
    parts.extend_from_slice(m);
    let inner = sha(&parts);
    sha(&[r, pk_seed, &inner, &leaf])
}

fn prf_msg_sl(sk_prf: &N16, opt_rand: &N16, m: &[&[u8]]) -> N16 {
    let mut parts: Vec<&[u8]> = vec![opt_rand];
    parts.extend_from_slice(m);
    first16(hmac_sha256(sk_prf, &parts))
}

fn prf_msg_sf(sk_prf: &N16, pk_seed: &N16, leaf_height: u8, leaf_index: u64, m: &[&[u8]]) -> N16 {
    let mut key = [0xffu8; 64];
    key[..16].copy_from_slice(sk_prf);
    let mut leaf = [0u8; 9];
    leaf[0] = leaf_height;
    leaf[1..].copy_from_slice(&leaf_index.to_be_bytes());
    let mut parts: Vec<&[u8]> = vec![pk_seed, &leaf];
    parts.extend_from_slice(m);
    first16(hmac_sha256(&key, &parts))
}

// ---------------------------------------------------------------------------
// WOTS-TW (stateless path)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn wots_tw_chain_iter(
    c: &Ctx,
    mut node: N16,
    start: u32,
    stop: u32,
    layer: u8,
    tree: u64,
    kp: u32,
    chain: u32,
) -> N16 {
    for j in start..stop {
        node = c.thash(
            &Adrs::new(layer, tree, SL_WOTS_TW_HASH, kp, chain, j),
            &[&node],
        );
    }
    node
}

fn wots_tw_message_to_indexes(message: &N16) -> Vec<u32> {
    let mut idx = base_2b(message, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT1);
    let checksum = WOTS_TW_CHECKSUM_MAX - idx.iter().sum::<u32>();
    let mut cs = vec![0u32; WOTS_TW_CHAIN_COUNT2];
    for (i, slot) in (0..WOTS_TW_CHAIN_COUNT2).zip(cs.iter_mut().rev()) {
        *slot = (checksum >> (WOTS_TW_CHAIN_BITS as usize * i)) % (1 << WOTS_TW_CHAIN_BITS);
    }
    idx.extend(cs);
    idx
}

fn wots_tw_sk(c: &Ctx, sk_seed: &N16, layer: u8, tree: u64, kp: u32, chain: u32) -> N16 {
    c.thash(
        &Adrs::new(layer, tree, SL_WOTS_TW_PRF, kp, chain, 0),
        &[sk_seed],
    )
}

fn wots_tw_pubkey_gen(c: &Ctx, sk_seed: &N16, layer: u8, tree: u64, kp: u32) -> N16 {
    let mut tips = Vec::with_capacity(WOTS_TW_CHAINS_SIZE);
    for i in 0..WOTS_TW_CHAIN_COUNT as u32 {
        let sk = wots_tw_sk(c, sk_seed, layer, tree, kp, i);
        tips.extend(wots_tw_chain_iter(
            c,
            sk,
            0,
            (1 << WOTS_TW_CHAIN_BITS) - 1,
            layer,
            tree,
            kp,
            i,
        ));
    }
    c.thash(&Adrs::new(layer, tree, SL_WOTS_TW_PK, kp, 0, 0), &[&tips])
}

fn wots_tw_sign(c: &Ctx, message: &N16, sk_seed: &N16, layer: u8, tree: u64, kp: u32) -> Vec<u8> {
    let idx = wots_tw_message_to_indexes(message);
    let mut sig = Vec::with_capacity(WOTS_TW_CHAINS_SIZE);
    for (i, &ix) in idx.iter().enumerate() {
        let sk = wots_tw_sk(c, sk_seed, layer, tree, kp, i as u32);
        sig.extend(wots_tw_chain_iter(c, sk, 0, ix, layer, tree, kp, i as u32));
    }
    sig
}

fn wots_tw_pubkey_from_sig(
    c: &Ctx,
    sig: &[u8],
    message: &N16,
    layer: u8,
    tree: u64,
    kp: u32,
) -> N16 {
    let idx = wots_tw_message_to_indexes(message);
    let mut tips = Vec::with_capacity(WOTS_TW_CHAINS_SIZE);
    for (i, &ix) in idx.iter().enumerate() {
        let node: N16 = sig[i * 16..(i + 1) * 16].try_into().unwrap();
        tips.extend(wots_tw_chain_iter(
            c,
            node,
            ix,
            (1 << WOTS_TW_CHAIN_BITS) - 1,
            layer,
            tree,
            kp,
            i as u32,
        ));
    }
    c.thash(&Adrs::new(layer, tree, SL_WOTS_TW_PK, kp, 0, 0), &[&tips])
}

// ---------------------------------------------------------------------------
// WOTS+C (stateful path)
// ---------------------------------------------------------------------------

fn wots_c_chain_iter(
    c: &Ctx,
    mut node: N16,
    start: u32,
    stop: u32,
    height: u8,
    index: u64,
    chain: u32,
) -> N16 {
    for j in start..stop {
        node = c.thash(
            &Adrs::new(height, index, SF_WOTS_C_HASH, 0, chain, j),
            &[&node],
        );
    }
    node
}

fn wots_c_map_digest(
    c: &Ctx,
    digest: &[u8; 32],
    height: u8,
    index: u64,
    counter: u16,
) -> Option<Vec<u32>> {
    let hashed = c.h_grind(height, index, digest, counter);
    let idx = base_2b(&hashed, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT);
    (idx.iter().sum::<u32>() == WOTS_C_CONSTANT_SUM).then_some(idx)
}

fn wots_c_sk(
    c: &Ctx,
    sk_seed: &N16,
    height: u8,
    index: u64,
    shape: u8,
    depth: u8,
    chain: u32,
) -> N16 {
    let w1 = ((shape as u32) << 24) + ((depth as u32) << 16);
    c.thash(
        &Adrs::new(height, index, SF_WOTS_C_PRF, w1, chain, 0),
        &[sk_seed],
    )
}

fn wots_c_pubkey_gen(c: &Ctx, sk_seed: &N16, height: u8, index: u64, shape: u8, depth: u8) -> N16 {
    let mut tips = Vec::with_capacity(WOTS_C_CHAINS_SIZE);
    for i in 0..WOTS_C_CHAIN_COUNT as u32 {
        let sk = wots_c_sk(c, sk_seed, height, index, shape, depth, i);
        tips.extend(wots_c_chain_iter(
            c,
            sk,
            0,
            (1 << WOTS_C_CHAIN_BITS) - 1,
            height,
            index,
            i,
        ));
    }
    c.thash(&Adrs::new(height, index, SF_WOTS_C_PK, 0, 0, 0), &[&tips])
}

#[allow(clippy::too_many_arguments)]
fn wots_c_sign(
    c: &Ctx,
    digest: &[u8; 32],
    sk_seed: &N16,
    height: u8,
    index: u64,
    shape: u8,
    depth: u8,
) -> Result<Vec<u8>, Error> {
    let (counter, idx) = (0..=u16::MAX)
        .find_map(|ctr| wots_c_map_digest(c, digest, height, index, ctr).map(|i| (ctr, i)))
        .ok_or(Error::WotsCGrindExhausted)?;
    let mut sig = counter.to_be_bytes().to_vec();
    for (i, &ix) in idx.iter().enumerate() {
        let sk = wots_c_sk(c, sk_seed, height, index, shape, depth, i as u32);
        sig.extend(wots_c_chain_iter(c, sk, 0, ix, height, index, i as u32));
    }
    Ok(sig)
}

fn wots_c_pubkey_from_sig(
    c: &Ctx,
    sig: &[u8],
    digest: &[u8; 32],
    height: u8,
    index: u64,
) -> Option<N16> {
    let counter = u16::from_be_bytes([sig[0], sig[1]]);
    let idx = wots_c_map_digest(c, digest, height, index, counter)?;
    let mut tips = Vec::with_capacity(WOTS_C_CHAINS_SIZE);
    for (i, &ix) in idx.iter().enumerate() {
        let node: N16 = sig[2 + i * 16..2 + (i + 1) * 16].try_into().unwrap();
        tips.extend(wots_c_chain_iter(
            c,
            node,
            ix,
            (1 << WOTS_C_CHAIN_BITS) - 1,
            height,
            index,
            i as u32,
        ));
    }
    Some(c.thash(&Adrs::new(height, index, SF_WOTS_C_PK, 0, 0, 0), &[&tips]))
}

// ---------------------------------------------------------------------------
// XMSS and hypertree (stateless path)
// ---------------------------------------------------------------------------

fn xmss_node(
    c: &Ctx,
    sk_seed: &N16,
    node_index: u32,
    node_height: u32,
    layer: u8,
    tree: u64,
) -> N16 {
    if node_height == 0 {
        return wots_tw_pubkey_gen(c, sk_seed, layer, tree, node_index);
    }
    let l = xmss_node(c, sk_seed, node_index << 1, node_height - 1, layer, tree);
    let r = xmss_node(
        c,
        sk_seed,
        (node_index << 1) + 1,
        node_height - 1,
        layer,
        tree,
    );
    c.thash(
        &Adrs::new(layer, tree, SL_XMSS_TREE, 0, node_height, node_index),
        &[&l, &r],
    )
}

fn xmss_sign(c: &Ctx, message: &N16, sk_seed: &N16, kp: u32, layer: u8, tree: u64) -> Vec<u8> {
    let mut sig = wots_tw_sign(c, message, sk_seed, layer, tree, kp);
    for j in 0..SPHX_XMSS_HEIGHT {
        sig.extend(xmss_node(c, sk_seed, (kp >> j) ^ 1, j, layer, tree));
    }
    sig
}

fn xmss_pubkey_from_sig(c: &Ctx, kp: u32, sig: &[u8], message: &N16, layer: u8, tree: u64) -> N16 {
    let mut node =
        wots_tw_pubkey_from_sig(c, &sig[..WOTS_TW_CHAINS_SIZE], message, layer, tree, kp);
    let auth = &sig[WOTS_TW_CHAINS_SIZE..SPHX_XMSS_SIGNATURE_SIZE];
    for k in 0..SPHX_XMSS_HEIGHT {
        let parent = Adrs::new(layer, tree, SL_XMSS_TREE, 0, k + 1, kp >> (k + 1));
        let sib = &auth[k as usize * 16..(k as usize + 1) * 16];
        node = if (kp >> k) % 2 == 1 {
            c.thash(&parent, &[sib, &node])
        } else {
            c.thash(&parent, &[&node, sib])
        };
    }
    node
}

fn hypertree_sign(c: &Ctx, message: &N16, sk_seed: &N16, mut tree: u64, mut leaf: u32) -> Vec<u8> {
    let mut sig = Vec::with_capacity(HYPERTREE_SIGNATURE_SIZE);
    let mut msg = *message;
    for j in 0..SPHX_LAYER_COUNT as u8 {
        let layer_sig = xmss_sign(c, &msg, sk_seed, leaf, j, tree);
        crate::ct::declassify(&layer_sig); // published in the signature
        msg = xmss_pubkey_from_sig(c, leaf, &layer_sig, &msg, j, tree);
        leaf = (tree % (1 << SPHX_XMSS_HEIGHT)) as u32;
        tree >>= SPHX_XMSS_HEIGHT;
        sig.extend(layer_sig);
    }
    sig
}

fn hypertree_verify(
    c: &Ctx,
    message: &N16,
    sig: &[u8],
    mut tree: u64,
    mut leaf: u32,
    sl_root: &N16,
) -> bool {
    let mut msg = *message;
    for j in 0..SPHX_LAYER_COUNT as usize {
        let layer_sig = &sig[j * SPHX_XMSS_SIGNATURE_SIZE..(j + 1) * SPHX_XMSS_SIGNATURE_SIZE];
        msg = xmss_pubkey_from_sig(c, leaf, layer_sig, &msg, j as u8, tree);
        leaf = (tree % (1 << SPHX_XMSS_HEIGHT)) as u32;
        tree >>= SPHX_XMSS_HEIGHT;
    }
    &msg == sl_root
}

// ---------------------------------------------------------------------------
// FXMSS (stateful path)
// ---------------------------------------------------------------------------

fn fxmss_node(
    c: &Ctx,
    sk_seed: &N16,
    node_index: u64,
    node_height: u8,
    shape: u8,
    depth: u8,
) -> N16 {
    let node_depth = FXMSS_HEIGHT - node_height;
    if node_depth == depth || (shape == FXMSS_SHAPE_UNBALANCED && node_index == 1) {
        return wots_c_pubkey_gen(c, sk_seed, node_height, node_index, shape, depth);
    }
    let l = fxmss_node(c, sk_seed, node_index << 1, node_height - 1, shape, depth);
    let r = fxmss_node(
        c,
        sk_seed,
        (node_index << 1) + 1,
        node_height - 1,
        shape,
        depth,
    );
    c.thash(
        &Adrs::new(node_height, node_index, SF_FXMSS_TREE, 0, 0, 0),
        &[&l, &r],
    )
}

#[allow(clippy::too_many_arguments)]
fn fxmss_sign(
    c: &Ctx,
    digest: &[u8; 32],
    sk_seed: &N16,
    leaf_index: u64,
    leaf_height: u8,
    shape: u8,
    depth: u8,
) -> Result<Vec<u8>, Error> {
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as u32;
    let mut sig = wots_c_sign(c, digest, sk_seed, leaf_height, leaf_index, shape, depth)?;
    for level in 0..leaf_depth {
        let sib_index = shr(leaf_index, level) ^ 1;
        sig.extend(fxmss_node(
            c,
            sk_seed,
            sib_index,
            leaf_height + level as u8,
            shape,
            depth,
        ));
    }
    Ok(sig)
}

/// `x >> n` with Python semantics for n >= 64.
fn shr(x: u64, n: u32) -> u64 {
    x.checked_shr(n).unwrap_or(0)
}

fn fxmss_pubkey_from_sig(
    c: &Ctx,
    leaf_index: u64,
    leaf_height: u8,
    sig: &[u8],
    digest: &[u8; 32],
) -> Option<N16> {
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as u32;
    debug_assert_eq!(sig.len(), 2 + WOTS_C_CHAINS_SIZE + 16 * leaf_depth as usize);
    let auth = &sig[2 + WOTS_C_CHAINS_SIZE..];
    let mut node = wots_c_pubkey_from_sig(
        c,
        &sig[..2 + WOTS_C_CHAINS_SIZE],
        digest,
        leaf_height,
        leaf_index,
    )?;
    for level in 0..leaf_depth {
        let ancestor = shr(leaf_index, level);
        let parent = Adrs::new(
            leaf_height + level as u8 + 1,
            ancestor >> 1,
            SF_FXMSS_TREE,
            0,
            0,
            0,
        );
        let sib = &auth[level as usize * 16..(level as usize + 1) * 16];
        node = if ancestor % 2 == 0 {
            c.thash(&parent, &[&node, sib])
        } else {
            c.thash(&parent, &[sib, &node])
        };
    }
    Some(node)
}

// ---------------------------------------------------------------------------
// FORS and SLH-DSA (stateless path)
// ---------------------------------------------------------------------------

fn fors_sk_gen(c: &Ctx, sk_seed: &N16, layer: u8, tree: u64, kp: u32, node_index: u32) -> N16 {
    c.thash(
        &Adrs::new(layer, tree, SL_FORS_PRF, kp, 0, node_index),
        &[sk_seed],
    )
}

#[allow(clippy::too_many_arguments)]
fn fors_node(
    c: &Ctx,
    sk_seed: &N16,
    node_index: u32,
    node_height: u32,
    layer: u8,
    tree: u64,
    kp: u32,
) -> N16 {
    if node_height == 0 {
        let pre = fors_sk_gen(c, sk_seed, layer, tree, kp, node_index);
        return c.thash(
            &Adrs::new(layer, tree, SL_FORS_TREE, kp, 0, node_index),
            &[&pre],
        );
    }
    let l = fors_node(
        c,
        sk_seed,
        node_index << 1,
        node_height - 1,
        layer,
        tree,
        kp,
    );
    let r = fors_node(
        c,
        sk_seed,
        (node_index << 1) + 1,
        node_height - 1,
        layer,
        tree,
        kp,
    );
    c.thash(
        &Adrs::new(layer, tree, SL_FORS_TREE, kp, node_height, node_index),
        &[&l, &r],
    )
}

fn fors_sign(c: &Ctx, digest: &[u8], sk_seed: &N16, layer: u8, tree: u64, kp: u32) -> Vec<u8> {
    let set = base_2b(digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT as usize);
    let mut sig = Vec::with_capacity(FORS_SIGNATURE_SIZE);
    for (i, &s) in set.iter().enumerate() {
        let ti = (i as u32) * (1 << SPHX_FORS_HEIGHT) + s;
        sig.extend(fors_sk_gen(c, sk_seed, layer, tree, kp, ti));
        for j in 0..SPHX_FORS_HEIGHT {
            sig.extend(fors_node(c, sk_seed, (ti >> j) ^ 1, j, layer, tree, kp));
        }
    }
    sig
}

fn fors_pubkey_from_sig(c: &Ctx, sig: &[u8], digest: &[u8], layer: u8, tree: u64, kp: u32) -> N16 {
    let set = base_2b(digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT as usize);
    let mut roots = Vec::with_capacity(16 * SPHX_FORS_COUNT as usize);
    for (i, &s) in set.iter().enumerate() {
        let off = i * 16 * (SPHX_FORS_HEIGHT as usize + 1);
        let ti = (i as u32) * (1 << SPHX_FORS_HEIGHT) + s;
        let mut node = c.thash(
            &Adrs::new(layer, tree, SL_FORS_TREE, kp, 0, ti),
            &[&sig[off..off + 16]],
        );
        for j in 0..SPHX_FORS_HEIGHT {
            let parent = Adrs::new(layer, tree, SL_FORS_TREE, kp, j + 1, ti >> (j + 1));
            let so = off + 16 * (j as usize + 1);
            let sib = &sig[so..so + 16];
            node = if (ti >> j) % 2 == 1 {
                c.thash(&parent, &[sib, &node])
            } else {
                c.thash(&parent, &[&node, sib])
            };
        }
        roots.extend(node);
    }
    c.thash(&Adrs::new(layer, tree, SL_FORS_ROOTS, kp, 0, 0), &[&roots])
}

fn slh_dsa_digest_message(
    r: &N16,
    pk_seed: &N16,
    sl_root: &N16,
    m: &[&[u8]],
) -> (Vec<u8>, u64, u32) {
    let d = h_msg_sl(r, pk_seed, sl_root, m);
    let fors_digest = d[..FORS_DIGEST_SIZE].to_vec();
    let tree = be_uint(&d[FORS_DIGEST_SIZE..FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE])
        % (1u64 << SPHX_TREE_INDEX_BITS);
    let leaf =
        (be_uint(&d[FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE..SPHX_DIGEST_PREFIX_SIZE])
            % (1u64 << SPHX_XMSS_HEIGHT)) as u32;
    (fors_digest, tree, leaf)
}

/// `to_bytes(0,1) || to_bytes(len(ctx),1) || ctx`, the SLH-DSA context prefix.
fn ctx_prefix(ctx: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8, ctx.len() as u8];
    p.extend_from_slice(ctx);
    p
}

#[allow(clippy::too_many_arguments)]
fn slh_dsa_sign(
    c: &Ctx,
    message: &[&[u8]],
    ctx: &[u8],
    sk_seed: &N16,
    sk_prf: &N16,
    sl_root: &N16,
    opt_rand: Option<&N16>,
) -> Vec<u8> {
    let prefix = ctx_prefix(ctx);
    let mut m: Vec<&[u8]> = vec![&prefix];
    m.extend_from_slice(message);
    let opt = opt_rand.unwrap_or(&c.pk_seed);
    let r = prf_msg_sl(sk_prf, opt, &m);
    crate::ct::declassify(&r); // the signature's randomizer R is public
    let (fd, tree, leaf) = slh_dsa_digest_message(&r, &c.pk_seed, sl_root, &m);
    let fors_sig = fors_sign(c, &fd, sk_seed, 0, tree, leaf);
    crate::ct::declassify(&fors_sig); // published in the signature
    let fors_pk = fors_pubkey_from_sig(c, &fors_sig, &fd, 0, tree, leaf);
    let ht = hypertree_sign(c, &fors_pk, sk_seed, tree, leaf);
    let mut sig = r.to_vec();
    sig.extend(fors_sig);
    sig.extend(ht);
    sig
}

fn slh_dsa_verify(c: &Ctx, message: &[&[u8]], sig: &[u8], ctx: &[u8], sl_root: &N16) -> bool {
    if sig.len() != SPHX_SIGNATURE_SIZE {
        return false;
    }
    let prefix = ctx_prefix(ctx);
    let mut m: Vec<&[u8]> = vec![&prefix];
    m.extend_from_slice(message);
    let r: N16 = sig[..16].try_into().unwrap();
    let fors_sig = &sig[16..16 + FORS_SIGNATURE_SIZE];
    let ht = &sig[16 + FORS_SIGNATURE_SIZE..];
    let (fd, tree, leaf) = slh_dsa_digest_message(&r, &c.pk_seed, sl_root, &m);
    let fors_pk = fors_pubkey_from_sig(c, fors_sig, &fd, 0, tree, leaf);
    hypertree_verify(c, &fors_pk, ht, tree, leaf, sl_root)
}

// ---------------------------------------------------------------------------
// SHRINCS
// ---------------------------------------------------------------------------

fn check_structure(shape: u8, depth: u8) -> Result<(), Error> {
    if shape != FXMSS_SHAPE_UNBALANCED && shape != FXMSS_SHAPE_BALANCED {
        return Err(Error::InvalidFxmssStructure);
    }
    if depth == 0 || (shape == FXMSS_SHAPE_BALANCED && depth > BXMSS_MAX_DEPTH) {
        return Err(Error::InvalidFxmssStructure);
    }
    Ok(())
}

/// `shrincs_keygen(seed, sf_structure)` → (82-byte secret key, 48-byte public key).
///
/// A balanced tree of depth `d` costs `2^d` WOTS+C key generations: callers
/// must only pass structures they can afford.
pub fn keygen(
    seed: &[u8; 48],
    sf_structure: [u8; 2],
) -> Result<([u8; SECKEY_SIZE], [u8; PUBKEY_SIZE]), Error> {
    let [shape, depth] = sf_structure;
    check_structure(shape, depth)?;
    let sk_seed: N16 = seed[0..16].try_into().unwrap();
    let sk_prf = &seed[16..32];
    let pk_seed = &seed[32..48];
    let c = Ctx::new(pk_seed);
    let sl_root = xmss_node(
        &c,
        &sk_seed,
        0,
        SPHX_XMSS_HEIGHT,
        (SPHX_LAYER_COUNT - 1) as u8,
        0,
    );
    let sf_root = fxmss_node(&c, &sk_seed, 0, FXMSS_HEIGHT, shape, depth);
    let mut sk = [0u8; SECKEY_SIZE];
    sk[..16].copy_from_slice(&sk_seed);
    sk[16..32].copy_from_slice(sk_prf);
    sk[32..48].copy_from_slice(pk_seed);
    sk[48..64].copy_from_slice(&sl_root);
    sk[64..66].copy_from_slice(&sf_structure);
    sk[66..82].copy_from_slice(&sf_root);
    Ok((sk, pubkey_from_seckey(&sk)))
}

pub fn pubkey_from_seckey(sk: &[u8; SECKEY_SIZE]) -> [u8; PUBKEY_SIZE] {
    let mut pk = [0u8; PUBKEY_SIZE];
    pk[..32].copy_from_slice(&sk[32..64]);
    pk[32..].copy_from_slice(&sk[66..82]);
    pk
}

/// `shrincs_sf_leaf_select`: position `(index, height)` of the leaf for `state_ctr`.
pub fn sf_leaf_select(sf_structure: [u8; 2], state_ctr: Option<u64>) -> Option<(u64, u8)> {
    let [shape, depth] = sf_structure;
    let ctr = state_ctr?;
    if shape == FXMSS_SHAPE_UNBALANCED {
        if ctr == depth as u64 {
            return Some((0, FXMSS_HEIGHT - depth));
        } else if ctr < depth as u64 {
            return Some((1, FXMSS_HEIGHT - 1 - ctr as u8));
        }
    } else if shape == FXMSS_SHAPE_BALANCED
        && (depth as u32 >= FXMSS_INDEX_BITS || ctr < (1u64 << depth))
    {
        return Some((ctr, FXMSS_HEIGHT - depth));
    }
    None
}

/// The secret parts of a secret key, wiped when dropped.
struct Secrets {
    seed: N16,
    prf: N16,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        use p521::elliptic_curve::zeroize::Zeroize;
        self.seed.zeroize();
        self.prf.zeroize();
    }
}

/// `shrincs_sign`. `state_ctr = None` signs statelessly (5777 bytes); otherwise
/// the caller must guarantee the counter is never reused.
///
/// Constant time with respect to the secret key: branches and memory
/// accesses depend only on public data (the message, the counter, and the
/// randomizer that the signature publishes, declassified with
/// [`crate::ct::declassify`]). `examples/ctime.rs` checks this under
/// valgrind. The copies of the secret seeds made here are wiped; the hash
/// chain values computed from them are not.
pub fn sign(
    message: &[u8],
    ctx: &[u8],
    sk: &[u8; SECKEY_SIZE],
    state_ctr: Option<u64>,
    opt_rand: Option<&[u8; 16]>,
) -> Result<Vec<u8>, Error> {
    if ctx.len() > 255 {
        return Err(Error::ContextTooLong);
    }
    let secrets = Secrets {
        seed: sk[0..16].try_into().unwrap(),
        prf: sk[16..32].try_into().unwrap(),
    };
    let (sk_seed, sk_prf) = (&secrets.seed, &secrets.prf);
    let pk_seed: N16 = sk[32..48].try_into().unwrap();
    let sl_root: N16 = sk[48..64].try_into().unwrap();
    let structure = [sk[64], sk[65]];
    let sf_root: N16 = sk[66..82].try_into().unwrap();
    check_structure(structure[0], structure[1])?;
    let c = Ctx::new(&pk_seed);

    let Some((leaf_index, leaf_height)) = sf_leaf_select(structure, state_ctr) else {
        // Stateless path, bound to the stateful keypair through sf_root.
        let mut sig = vec![FXMSS_HEIGHT];
        sig.extend(slh_dsa_sign(
            &c,
            &[&sf_root, message],
            ctx,
            sk_seed,
            sk_prf,
            &sl_root,
            opt_rand,
        ));
        return Ok(sig);
    };

    let prefix = ctx_prefix(ctx);
    let bound: [&[u8]; 3] = [&prefix, &sl_root, message];
    let r = prf_msg_sf(sk_prf, &pk_seed, leaf_height, leaf_index, &bound);
    crate::ct::declassify(&r); // the signature's randomizer is public
    let digest = h_msg_sf(&r, &pk_seed, &sf_root, leaf_height, leaf_index, &bound);
    let fx = fxmss_sign(
        &c,
        &digest,
        sk_seed,
        leaf_index,
        leaf_height,
        structure[0],
        structure[1],
    )?;
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as u32;
    let idx_size = (leaf_depth.min(FXMSS_INDEX_BITS) as usize).div_ceil(8);
    let mut sig = vec![leaf_height];
    sig.extend(r);
    sig.extend(&leaf_index.to_be_bytes()[8 - idx_size..]);
    sig.extend(fx);
    Ok(sig)
}

/// `shrincs_verify`: true iff `sig` is a valid stateful or stateless SHRINCS
/// signature on `(message, ctx)` under the 48-byte `pubkey`.
pub fn verify(message: &[u8], sig: &[u8], ctx: &[u8], pubkey: &[u8]) -> bool {
    if ctx.len() > 255 || pubkey.len() != PUBKEY_SIZE || sig.is_empty() {
        return false;
    }
    let pk_seed: N16 = pubkey[0..16].try_into().unwrap();
    let sl_root: N16 = pubkey[16..32].try_into().unwrap();
    let sf_root: N16 = pubkey[32..48].try_into().unwrap();
    let c = Ctx::new(&pk_seed);
    let indicator = sig[0];

    if indicator == FXMSS_HEIGHT {
        return slh_dsa_verify(&c, &[&sf_root, message], &sig[1..], ctx, &sl_root);
    }

    // Stateful path.
    if !(SHRINCS_SF_SIGNATURE_SIZE_MIN..=SHRINCS_SF_SIGNATURE_SIZE_MAX).contains(&sig.len()) {
        return false;
    }
    let r: N16 = sig[1..17].try_into().unwrap();
    let leaf_height = indicator;
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as u32;
    let idx_size = (leaf_depth.min(FXMSS_INDEX_BITS) as usize).div_ceil(8);
    let leaf_index = be_uint(&sig[17..17 + idx_size]);
    if leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (1u64 << leaf_depth) {
        return false;
    }
    let fx = &sig[17 + idx_size..];
    if fx.len() != 2 + WOTS_C_CHAINS_SIZE + leaf_depth as usize * 16 {
        return false;
    }
    let prefix = ctx_prefix(ctx);
    let bound: [&[u8]; 3] = [&prefix, &sl_root, message];
    let digest = h_msg_sf(&r, &pk_seed, &sf_root, leaf_height, leaf_index, &bound);
    match fxmss_pubkey_from_sig(&c, leaf_index, leaf_height, fx, &digest) {
        Some(root) => root == sf_root,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_constants_match_spec() {
        assert_eq!(WOTS_TW_CHAIN_COUNT2, 3);
        assert_eq!(WOTS_TW_CHAIN_COUNT, 35);
        assert_eq!(WOTS_C_CONSTANT_SUM, 240);
        assert_eq!(SHRINCS_SF_SIGNATURE_SIZE_MIN, 548);
        assert_eq!(SHRINCS_SF_SIGNATURE_SIZE_MAX, 4619);
        assert_eq!(SHRINCS_SL_SIGNATURE_SIZE, 5777);
        assert_eq!(SPHX_DIGEST_PREFIX_SIZE, 24);
    }

    #[test]
    fn base_2b_pads_short_inputs() {
        assert_eq!(base_2b(&[0xab, 0xcd], 4, 4), vec![0xa, 0xb, 0xc, 0xd]);
        assert_eq!(base_2b(&[0xff], 4, 3), vec![0xf, 0xf, 0]);
        assert_eq!(base_2b(&[0xff, 0xff, 0xff], 13, 1), vec![0x1fff]);
    }
}
