//! Arbitrary input to SHRINCS verification: must never panic.
//! Input layout: ctx_len, msg_len, ctx, msg, pubkey (48), signature (rest).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [c, m, rest @ ..] = data else { return };
    let (ctx_len, msg_len) = (*c as usize % 8, *m as usize % 64);
    if rest.len() < ctx_len + msg_len + 48 {
        return;
    }
    let (ctx, rest) = rest.split_at(ctx_len);
    let (msg, rest) = rest.split_at(msg_len);
    let (pk, sig) = rest.split_at(48);
    let _ = shorproof::shrincs::verify(msg, sig, ctx, pk);
});
