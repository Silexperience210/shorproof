//! Non-malleability / no false acceptance: start from a valid SHRINCS
//! signature (stateful at several depths, or stateless), apply fuzzer-chosen
//! edits to the signature, message, public key or context, and require
//! `verify == (nothing changed)`.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use shorproof::shrincs;

struct Fixture {
    pk: [u8; 48],
    msg: [u8; 32],
    sigs: Vec<Vec<u8>>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let (sk, pk) = shrincs::keygen(&[0x42; 48], [shrincs::FXMSS_SHAPE_UNBALANCED, 6]).unwrap();
        let (bsk, _) = shrincs::keygen(&[0x42; 48], [shrincs::FXMSS_SHAPE_BALANCED, 3]).unwrap();
        let msg = [0x5c; 32];
        let mut sigs: Vec<Vec<u8>> =
            [Some(0), Some(3), Some(6), None].iter().map(|&c| shrincs::sign(&msg, b"", &sk, c, None).unwrap()).collect();
        // Same pk_seed and sl_root, different sf_root: a balanced-tree
        // signature must not verify under the unbalanced key.
        let foreign = shrincs::sign(&msg, b"", &bsk, Some(5), None).unwrap();
        assert!(!shrincs::verify(&msg, &foreign, b"", &pk));
        for s in &sigs {
            assert!(shrincs::verify(&msg, s, b"", &pk));
        }
        sigs.push(foreign);
        Fixture { pk, msg, sigs }
    })
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let Some((&which, ops)) = data.split_first() else { return };
    let idx = which as usize % f.sigs.len();
    let orig = &f.sigs[idx];
    let (mut sig, mut msg, mut pk, mut ctx) = (orig.clone(), f.msg.to_vec(), f.pk.to_vec(), Vec::new());
    for op in ops.chunks_exact(4) {
        let pos = u16::from_be_bytes([op[1], op[2]]) as usize;
        let v = op[3];
        match op[0] % 8 {
            0..=2 => {
                if !sig.is_empty() {
                    let p = pos % sig.len();
                    sig[p] ^= v;
                }
            }
            3 => sig.truncate(pos % (sig.len() + 1)),
            4 => sig.extend(std::iter::repeat_n(v, pos % 32 + 1)),
            5 => msg[pos % 32] ^= v,
            6 => pk[pos % 48] ^= v,
            _ => ctx.push(v),
        }
    }
    let unchanged = idx != f.sigs.len() - 1 && &sig == orig && msg == f.msg && pk == f.pk && ctx.is_empty();
    assert_eq!(shrincs::verify(&msg, &sig, &ctx, &pk), unchanged, "sig {idx}: false acceptance or rejection");
});
