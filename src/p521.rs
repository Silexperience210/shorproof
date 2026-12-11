//! Schnorr signatures over NIST P-521 (secp521r1), as specified by the
//! SHRINCSnet prototype of the "Design for a Bitcoin cryptography upgrade"
//! (doc/p2mr-pqc.md of shrincsnet/bitcoin-dev @ d8b7845):
//!
//! BIP-340 carried over to P-521. Numbers are 66 bytes big-endian; a public
//! key is the X coordinate of a point with even Y; a signature is
//! `r (66) || s (66)`; tagged hashes use SHA-512:
//! `hash_tag(x) = SHA512(SHA512(tag) || SHA512(tag) || x)`. To verify: fail if
//! `r >= p`, `s >= n` or `P` is not on the curve; `e = int(hash_"P521Schnorr/challenge"(r || P || m))`
//! (no reduction: `n > 2^512`); `R = s*G - e*P`; fail if `R` is infinity, has
//! odd Y, or `x(R) != r`.
//!
//! Curve arithmetic comes from RustCrypto's `p521` crate. The signer uses a
//! deterministic nonce and is constant time (see [`sign`]); like the rest of
//! this crate it is not audited: test networks only.

use bitcoin::hashes::{Hash, HashEngine, sha512};
use p521::elliptic_curve::Group;
use p521::elliptic_curve::ff::PrimeField;
use p521::elliptic_curve::ops::MulByGenerator;
use p521::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
use p521::elliptic_curve::subtle::Choice;
use p521::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};

pub const PUBKEY_SIZE: usize = 66;
pub const SIGNATURE_SIZE: usize = 132;

/// p = 2^521 - 1, as 66 big-endian bytes.
const P_BYTES: [u8; 66] = {
    let mut p = [0xffu8; 66];
    p[0] = 0x01;
    p
};

/// `SHA512(SHA512(tag) || SHA512(tag) || parts…)`.
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 64] {
    let t = sha512::Hash::hash(tag.as_bytes()).to_byte_array();
    let mut e = sha512::Hash::engine();
    e.input(&t);
    e.input(&t);
    for p in parts {
        e.input(p);
    }
    sha512::Hash::from_engine(e).to_byte_array()
}

fn field_bytes(b: &[u8]) -> FieldBytes {
    let mut f = FieldBytes::default();
    f.copy_from_slice(b);
    f
}

/// The point with X coordinate `x` and even Y, if any (`x < p` required).
pub fn lift_x(x: &[u8]) -> Option<AffinePoint> {
    if x.len() != PUBKEY_SIZE {
        return None;
    }
    Option::from(AffinePoint::decompress(&field_bytes(x), Choice::from(0)))
}

fn scalar_from_repr(b: &[u8]) -> Option<Scalar> {
    Option::from(<Scalar as PrimeField>::from_repr(field_bytes(b)))
}

/// A 512-bit hash as a scalar: always below n, so no reduction.
fn scalar_from_hash(h: &[u8; 64]) -> Scalar {
    let mut b = [0u8; 66];
    b[2..].copy_from_slice(h);
    scalar_from_repr(&b).expect("2^512 < n")
}

fn challenge(r: &[u8], pubkey: &[u8], msg: &[u8]) -> Scalar {
    scalar_from_hash(&tagged_hash("P521Schnorr/challenge", &[r, pubkey, msg]))
}

/// Verifies a 132-byte P-521 Schnorr signature of `msg` (any length) under a
/// 66-byte x-only public key.
pub fn verify(sig: &[u8], pubkey: &[u8], msg: &[u8]) -> bool {
    if sig.len() != SIGNATURE_SIZE || pubkey.len() != PUBKEY_SIZE {
        return false;
    }
    let (r, s) = sig.split_at(66);
    // r < p (same length, big-endian: lexicographic order is numeric order).
    if r >= &P_BYTES[..] {
        return false;
    }
    let Some(s) = scalar_from_repr(s) else {
        return false;
    };
    let Some(p) = lift_x(pubkey) else {
        return false;
    };
    let e = challenge(r, pubkey, msg);
    let big_r = ProjectivePoint::mul_by_generator(&s) - ProjectivePoint::from(p) * e;
    if bool::from(big_r.is_identity()) {
        return false;
    }
    let big_r = big_r.to_affine();
    !bool::from(big_r.y_is_odd()) && big_r.x()[..] == *r
}

/// x-only public key of a 66-byte secret key (`0 < d < n`).
pub fn pubkey(seckey: &[u8; 66]) -> Option<[u8; 66]> {
    let d = scalar_from_repr(seckey).filter(|d| !bool::from(d.is_zero()))?;
    let mut out = [0u8; 66];
    out.copy_from_slice(&ProjectivePoint::mul_by_generator(&d).to_affine().x());
    Some(out)
}

/// The signer: BIP-340 shape with a deterministic nonce derived from the
/// secret key and message.
///
/// Constant time with respect to the secret key and the nonce: no branch or
/// memory access depends on them, except the two facts declassified with
/// [`crate::ct::declassify`] (the key is valid, the derived nonce is below
/// `n`, which fails with probability ~2^-261). `examples/ctime.rs` checks this
/// under valgrind. Copies of secrets made here are wiped before returning.
pub fn sign(seckey: &[u8; 66], msg: &[u8]) -> Option<[u8; SIGNATURE_SIZE]> {
    use crate::ct::{declassify, declassify_value};
    use p521::elliptic_curve::subtle::ConditionallySelectable;
    use p521::elliptic_curve::zeroize::Zeroize;

    let d0 = <Scalar as PrimeField>::from_repr(field_bytes(seckey));
    let valid = d0.is_some() & !d0.unwrap_or(Scalar::ZERO).is_zero();
    declassify_value(&valid);
    if !bool::from(valid) {
        return None;
    }
    let mut d0 = d0.unwrap_or(Scalar::ZERO);
    let pt = ProjectivePoint::mul_by_generator(&d0).to_affine();
    let mut d = Scalar::conditional_select(&d0, &-d0, pt.y_is_odd());
    let px = pt.x();
    declassify(&px); // the public key
    let mut db = d.to_bytes();
    let mut k0 = Scalar::ZERO;
    let mut found = false;
    for ctr in 0u8..=255 {
        let mut h1 = tagged_hash("P521Schnorr/nonce", &[&db, &px, msg, &[ctr]]);
        let mut h2 = tagged_hash("P521Schnorr/nonce2", &[&db, &px, msg, &[ctr]]);
        let mut b = [0u8; 66];
        b[..64].copy_from_slice(&h1);
        b[64..].copy_from_slice(&h2[..2]);
        b[0] &= 0x01; // below 2^521; retry in the (~2^-261) case it is >= n
        let k = <Scalar as PrimeField>::from_repr(field_bytes(&b));
        let ok = k.is_some() & !k.unwrap_or(Scalar::ZERO).is_zero();
        h1.zeroize();
        h2.zeroize();
        b.zeroize();
        declassify_value(&ok);
        if bool::from(ok) {
            k0 = k.unwrap_or(Scalar::ZERO);
            found = true;
            break;
        }
    }
    for x in db.iter_mut() {
        *x = 0;
    }
    core::hint::black_box(&db);
    if !found {
        d0.zeroize();
        d.zeroize();
        return None;
    }
    let rp = ProjectivePoint::mul_by_generator(&k0).to_affine();
    let mut k = Scalar::conditional_select(&k0, &-k0, rp.y_is_odd());
    let rx = rp.x();
    declassify(&rx); // part of the signature
    let e = challenge(&rx, &px, msg);
    let s = k + e * d;
    let mut sig = [0u8; SIGNATURE_SIZE];
    sig[..66].copy_from_slice(&rx);
    sig[66..].copy_from_slice(&s.to_bytes());
    declassify(&sig);
    for x in [&mut d0, &mut d, &mut k0, &mut k] {
        x.zeroize();
    }
    Some(sig)
}

/// The SHRINCSnet Tripwire key: the first `SHA512("P2MR/Tripwire/P-521" || i)`
/// (byte i = 0, 1, …), read as a 66-byte number (two leading zero bytes),
/// that is the X coordinate of a curve point. Nobody knows its secret key.
pub fn tripwire_key() -> [u8; 66] {
    (0u8..=255)
        .find_map(|i| {
            let h = sha512::Hash::hash(&[b"P2MR/Tripwire/P-521".as_slice(), &[i]].concat())
                .to_byte_array();
            let mut x = [0u8; 66];
            x[2..].copy_from_slice(&h);
            lift_x(&x).map(|_| x)
        })
        .expect("a candidate is on the curve")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let mut sk = [0u8; 66];
        sk[65] = 7;
        let pk = pubkey(&sk).unwrap();
        for msg in [&b""[..], &[0x42; 32], &[1; 200]] {
            let sig = sign(&sk, msg).unwrap();
            assert!(verify(&sig, &pk, msg));
            let mut bad = sig;
            bad[100] ^= 1;
            assert!(!verify(&bad, &pk, msg));
        }
    }

    #[test]
    fn tripwire_key_matches_shrincsnet() {
        assert_eq!(
            hex::encode(tripwire_key()),
            "0000bfe86a12f143db5220fa5bd86835014a0e76e7cfa755febe50605ecd89c1b2\
             5cec53c71b436fe869b5f23ef380e0b85791fde78ff190f76f9341a05414474ad8"
                .replace(' ', "")
        );
    }
}
