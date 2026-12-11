//! P-521 Schnorr verification. Mode 0: arbitrary (sig, pubkey, msg), no panic.
//! Otherwise: a valid signature edited by the fuzzer must verify iff unchanged.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use shorproof::p521;

struct Fixture {
    pk: [u8; 66],
    msg: Vec<u8>,
    sig: [u8; 132],
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut sk = [0u8; 66];
        sk[1] = 0x5e;
        sk[65] = 0x11;
        let pk = p521::pubkey(&sk).unwrap();
        let msg = vec![0x77; 32];
        let sig = p521::sign(&sk, &msg).unwrap();
        assert!(p521::verify(&sig, &pk, &msg));
        Fixture { pk, msg, sig }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    if mode % 4 == 0 {
        if rest.len() >= 198 {
            let _ = p521::verify(&rest[..132], &rest[132..198], &rest[198..]);
        }
        return;
    }
    let f = fixture();
    let (mut sig, mut pk, mut msg) = (f.sig.to_vec(), f.pk.to_vec(), f.msg.clone());
    for op in rest.chunks_exact(3) {
        let (pos, v) = (op[1] as usize, op[2]);
        match op[0] % 5 {
            0 | 1 => {
                let i = pos % sig.len();
                sig[i] ^= v
            }
            2 => {
                let i = pos % pk.len();
                pk[i] ^= v
            }
            3 => {
                let i = pos % msg.len();
                msg[i] ^= v
            }
            _ => msg.push(v),
        }
    }
    let unchanged = sig == f.sig && pk == f.pk && msg == f.msg;
    assert_eq!(p521::verify(&sig, &pk, &msg), unchanged);
});
