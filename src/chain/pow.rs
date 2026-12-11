//! Proof of work: Core's `arith_uint256` compact encoding and difficulty
//! retargeting (`pow.cpp`), with the same wrapping 256-bit arithmetic.

use bitcoin::BlockHash;
use bitcoin::hashes::Hash;

/// A 256-bit unsigned integer, little-endian 64-bit limbs, wrapping like
/// Core's `arith_uint256`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);

    pub fn from_be_bytes(b: [u8; 32]) -> Self {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            let s = 32 - 8 * (i + 1);
            *limb = u64::from_be_bytes(b[s..s + 8].try_into().unwrap());
        }
        U256(l)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let s = 32 - 8 * (i + 1);
            b[s..s + 8].copy_from_slice(&limb.to_be_bytes());
        }
        b
    }

    /// A block hash as the number Core compares with the target.
    pub fn from_hash(h: &BlockHash) -> Self {
        let mut b = h.to_byte_array();
        b.reverse();
        Self::from_be_bytes(b)
    }

    pub fn bits(&self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return 64 * i as u32 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    pub fn shl_bits(self, n: u32) -> Self {
        let mut r = [0u64; 4];
        let (limbs, bits) = ((n / 64) as usize, n % 64);
        for i in 0..4 {
            if i + limbs < 4 {
                r[i + limbs] |= self.0[i] << bits;
                if bits > 0 && i + limbs + 1 < 4 {
                    r[i + limbs + 1] |= self.0[i] >> (64 - bits);
                }
            }
        }
        U256(r)
    }

    pub fn shr_bits(self, n: u32) -> Self {
        let mut r = [0u64; 4];
        let (limbs, bits) = ((n / 64) as usize, n % 64);
        for i in 0..4 {
            if i >= limbs {
                r[i - limbs] |= self.0[i] >> bits;
                if bits > 0 && i > limbs {
                    r[i - limbs - 1] |= self.0[i] << (64 - bits);
                }
            }
        }
        U256(r)
    }

    /// `self * m mod 2^256`.
    pub fn wrapping_mul_u64(self, m: u64) -> Self {
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = self.0[i] as u128 * m as u128 + carry;
            r[i] = v as u64;
            carry = v >> 64;
        }
        U256(r)
    }

    pub fn div_u64(self, d: u64) -> Self {
        let mut r = [0u64; 4];
        let mut rem = 0u128;
        for i in (0..4).rev() {
            let v = (rem << 64) | self.0[i] as u128;
            r[i] = (v / d as u128) as u64;
            rem = v % d as u128;
        }
        U256(r)
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for U256 {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&o.0[i]) {
                std::cmp::Ordering::Equal => continue,
                c => return c,
            }
        }
        std::cmp::Ordering::Equal
    }
}

/// `arith_uint256::SetCompact`: the value, and the negative / overflow flags.
pub fn set_compact(c: u32) -> (U256, bool, bool) {
    let size = c >> 24;
    let mut word = c & 0x007f_ffff;
    let value = if size <= 3 {
        word >>= 8 * (3 - size);
        U256([word as u64, 0, 0, 0])
    } else {
        U256([word as u64, 0, 0, 0]).shl_bits(8 * (size - 3))
    };
    let negative = word != 0 && (c & 0x0080_0000) != 0;
    let overflow =
        word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    (value, negative, overflow)
}

/// `arith_uint256::GetCompact` (never negative).
pub fn get_compact(v: U256) -> u32 {
    let mut size = v.bits().div_ceil(8);
    let mut compact: u64 = if size <= 3 {
        v.0[0] << (8 * (3 - size))
    } else {
        v.shr_bits(8 * (size - 3)).0[0]
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    (compact as u32 & 0x007f_ffff) | (size << 24)
}

/// Core's `CheckProofOfWork`: `bits` decodes to a target in `(0, pow_limit]`
/// and the hash does not exceed it.
pub fn check_proof_of_work(hash: &BlockHash, bits: u32, pow_limit: &U256) -> bool {
    let (target, negative, overflow) = set_compact(bits);
    if negative || target.is_zero() || overflow || target > *pow_limit {
        return false;
    }
    U256::from_hash(hash) <= target
}

/// Core's `CalculateNextWorkRequired` (no BIP94, no regtest special cases).
pub fn calculate_next_work_required(
    last_bits: u32,
    last_time: i64,
    first_time: i64,
    timespan: i64,
    pow_limit: &U256,
) -> u32 {
    let actual = (last_time - first_time).clamp(timespan / 4, timespan * 4);
    let (old, _, _) = set_compact(last_bits);
    let mut new = old.wrapping_mul_u64(actual as u64).div_u64(timespan as u64);
    if new > *pow_limit {
        new = *pow_limit;
    }
    get_compact(new)
}

/// The work a header proves: `2^256 / (target + 1)`, as Core's `GetBlockProof`.
pub fn block_proof(bits: u32) -> U256 {
    let (target, negative, overflow) = set_compact(bits);
    if negative || overflow || target.is_zero() {
        return U256::ZERO;
    }
    // (~target / (target + 1)) + 1
    let not = U256([!target.0[0], !target.0[1], !target.0[2], !target.0[3]]);
    let plus_one = add(target, U256([1, 0, 0, 0]));
    add(div(not, plus_one), U256([1, 0, 0, 0]))
}

/// Wrapping addition.
pub fn add(a: U256, b: U256) -> U256 {
    let mut r = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = a.0[i] as u128 + b.0[i] as u128 + carry;
        r[i] = v as u64;
        carry = v >> 64;
    }
    U256(r)
}

/// Long division (`b` must not be zero).
fn div(a: U256, b: U256) -> U256 {
    let mut q = U256::ZERO;
    let mut r = U256::ZERO;
    for i in (0..256).rev() {
        r = r.shl_bits(1);
        if (a.0[i / 64] >> (i % 64)) & 1 == 1 {
            r.0[0] |= 1;
        }
        if r >= b {
            r = sub(r, b);
            q.0[i / 64] |= 1 << (i % 64);
        }
    }
    q
}

fn sub(a: U256, b: U256) -> U256 {
    let mut r = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let v = a.0[i] as i128 - b.0[i] as i128 - borrow;
        if v < 0 {
            r[i] = (v + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            r[i] = v as u64;
            borrow = 0;
        }
    }
    U256(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mainnet_limit() -> U256 {
        let mut b = [0xffu8; 32];
        b[..4].copy_from_slice(&[0, 0, 0, 0]);
        U256::from_be_bytes(b)
    }

    // Core's src/test/pow_tests.cpp.
    #[test]
    fn core_retarget_vectors() {
        let lim = mainnet_limit();
        let ts = 14 * 24 * 60 * 60;
        assert_eq!(
            calculate_next_work_required(0x1d00ffff, 1262152739, 1261130161, ts, &lim),
            0x1d00d86a
        );
        assert_eq!(
            calculate_next_work_required(0x1d00ffff, 1233061996, 1231006505, ts, &lim),
            0x1d00ffff
        );
        assert_eq!(
            calculate_next_work_required(0x1c05a3f4, 1279297671, 1279008237, ts, &lim),
            0x1c0168fd
        );
        assert_eq!(
            calculate_next_work_required(0x1c387f6f, 1269211443, 1263163443, ts, &lim),
            0x1d00e1fd
        );
    }

    // Core's arith_uint256_tests.cpp, "bignum_SetCompact".
    #[test]
    fn compact_round_trips() {
        let cases: &[(u32, u32, bool, bool)] = &[
            (0, 0, false, false),
            (0x00123456, 0, false, false),
            (0x01003456, 0, false, false),
            (0x02000056, 0, false, false),
            (0x03000000, 0, false, false),
            (0x04000000, 0, false, false),
            (0x00923456, 0, false, false),
            (0x01803456, 0, false, false),
            (0x02800056, 0, false, false),
            (0x03800000, 0, false, false),
            (0x04800000, 0, false, false),
            (0x01123456, 0x01120000, false, false),
            (0x01fedcba, 0x01fe0000, true, false),
            (0x02123456, 0x02123400, false, false),
            (0x03123456, 0x03123456, false, false),
            (0x04123456, 0x04123456, false, false),
            (0x04923456, 0x04923456, true, false),
            (0x05009234, 0x05009234, false, false),
            (0x20123456, 0x20123456, false, false),
        ];
        for &(c, back, neg, ovf) in cases {
            let (v, n, o) = set_compact(c);
            assert_eq!((n, o), (neg, ovf), "{c:#x}");
            if !neg {
                assert_eq!(get_compact(v), back, "{c:#x}");
            }
        }
        let (_, _, o) = set_compact(0xff123456);
        assert!(o);
    }

    #[test]
    fn block_proof_of_easiest_target() {
        // Regtest's 0x207fffff: target ~2^255, so each block proves 2 units.
        assert_eq!(block_proof(0x207fffff), U256([2, 0, 0, 0]));
        // Mainnet genesis bits prove 0x100010001 units.
        assert_eq!(block_proof(0x1d00ffff), U256([0x1_0001_0001, 0, 0, 0]));
    }
}
