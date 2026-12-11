//! Constant-time annotations, checked with valgrind (`examples/ctime.rs`).
//!
//! Signing code marks the few values that become public on purpose (a
//! signature's `R`, whether a derived nonce is in range) with
//! [`declassify`]. Built normally, these calls do nothing. Built with
//! `RUSTFLAGS="--cfg shorproof_ctime"` on x86-64, they become valgrind client
//! requests: the check marks secret keys as *undefined* memory, so memcheck
//! reports every branch or memory address that depends on a secret, except
//! through a declassified value. This is the method of libsecp256k1's
//! `ctime_tests`.

/// Mark `bytes` as secret (undefined memory to memcheck).
#[inline(always)]
pub fn classify(bytes: &[u8]) {
    #[cfg(all(shorproof_ctime, target_arch = "x86_64"))]
    // SAFETY: a valgrind client request only reads the argument block; it is
    // a no-op when not running under valgrind.
    unsafe {
        valgrind::request(0x4d43_0001, bytes.as_ptr() as u64, bytes.len() as u64);
    }
    let _ = bytes;
}

/// Mark `bytes` as public from here on (defined memory to memcheck).
#[inline(always)]
pub fn declassify(bytes: &[u8]) {
    #[cfg(all(shorproof_ctime, target_arch = "x86_64"))]
    // SAFETY: as in `classify`.
    unsafe {
        valgrind::request(0x4d43_0002, bytes.as_ptr() as u64, bytes.len() as u64);
    }
    let _ = bytes;
}

/// [`declassify`] for any plain value (a flag, a scalar).
#[inline(always)]
pub fn declassify_value<T: Copy>(v: &T) {
    // SAFETY: `T: Copy` values are plain bytes; the slice covers exactly `v`.
    let b = unsafe { core::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) };
    declassify(b);
}

#[cfg(all(shorproof_ctime, target_arch = "x86_64"))]
mod valgrind {
    /// The x86-64 client-request sequence of `valgrind.h`.
    pub unsafe fn request(req: u64, a1: u64, a2: u64) -> u64 {
        let args: [u64; 6] = [req, a1, a2, 0, 0, 0];
        let mut res: u64 = 0;
        // SAFETY: rotating rdi by 3+13+61+51 = 128 bits leaves it unchanged;
        // `xchg rbx, rbx` changes nothing. Valgrind recognises the sequence.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                inout("rdx") res,
                in("rax") args.as_ptr(),
                inout("rdi") 0u64 => _,
                options(nostack),
            );
        }
        res
    }
}
