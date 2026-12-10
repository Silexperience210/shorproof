//! Script primitives, ported from Bitcoin Core (`script.h`/`script.cpp`/`core_read.cpp`).
//!
//! Everything here mirrors Core byte-for-byte, including the exact position the
//! iterator is left at when an opcode fails to parse, because legacy signature
//! hashing depends on it.

use crate::opcodes::*;

pub const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
pub const MAX_OPS_PER_SCRIPT: i32 = 201;
pub const MAX_PUBKEYS_PER_MULTISIG: i32 = 20;
pub const MAX_SCRIPT_SIZE: usize = 10_000;
pub const MAX_STACK_SIZE: usize = 1000;
pub const LOCKTIME_THRESHOLD: i64 = 500_000_000;

/// One decoded instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction<'a> {
    pub opcode: u8,
    /// Push payload (empty for non-push opcodes).
    pub data: &'a [u8],
}

/// Core's `GetScriptOp`. On success advances `pc` past the instruction.
/// On failure `pc` is left exactly where Core leaves it and `None` is returned.
pub fn get_op<'a>(script: &'a [u8], pc: &mut usize) -> Option<Instruction<'a>> {
    let end = script.len();
    if *pc >= end {
        return None;
    }
    let opcode = script[*pc];
    *pc += 1;
    if opcode <= OP_PUSHDATA4 {
        let size: usize = if opcode < OP_PUSHDATA1 {
            opcode as usize
        } else if opcode == OP_PUSHDATA1 {
            if end - *pc < 1 {
                return None;
            }
            let s = script[*pc] as usize;
            *pc += 1;
            s
        } else if opcode == OP_PUSHDATA2 {
            if end - *pc < 2 {
                return None;
            }
            let s = u16::from_le_bytes([script[*pc], script[*pc + 1]]) as usize;
            *pc += 2;
            s
        } else {
            if end - *pc < 4 {
                return None;
            }
            let s = u32::from_le_bytes([
                script[*pc],
                script[*pc + 1],
                script[*pc + 2],
                script[*pc + 3],
            ]) as usize;
            *pc += 4;
            s
        };
        if end - *pc < size {
            return None;
        }
        let data = &script[*pc..*pc + size];
        *pc += size;
        return Some(Instruction { opcode, data });
    }
    Some(Instruction { opcode, data: &[] })
}

/// Core's `CheckMinimalPush`.
pub fn check_minimal_push(data: &[u8], opcode: u8) -> bool {
    if data.is_empty() {
        return opcode == OP_0;
    } else if data.len() == 1 && (1..=16).contains(&data[0]) {
        return opcode == OP_1 + (data[0] - 1);
    } else if data.len() == 1 && data[0] == 0x81 {
        return opcode == OP_1NEGATE;
    } else if data.len() <= 75 {
        return opcode as usize == data.len();
    } else if data.len() <= 255 {
        return opcode == OP_PUSHDATA1;
    } else if data.len() <= 65535 {
        return opcode == OP_PUSHDATA2;
    }
    true
}

/// Core's `CScript::IsPushOnly`.
pub fn is_push_only(script: &[u8]) -> bool {
    let mut pc = 0;
    while pc < script.len() {
        match get_op(script, &mut pc) {
            None => return false,
            Some(ins) if ins.opcode > OP_16 => return false,
            _ => {}
        }
    }
    true
}

/// Core's `CScript::IsPayToScriptHash`.
pub fn is_p2sh(script: &[u8]) -> bool {
    script.len() == 23 && script[0] == OP_HASH160 && script[1] == 0x14 && script[22] == OP_EQUAL
}

/// Core's `CScript::IsWitnessProgram`.
pub fn witness_program(script: &[u8]) -> Option<(u8, &[u8])> {
    if script.len() < 4 || script.len() > 42 {
        return None;
    }
    if script[0] != OP_0 && !(OP_1..=OP_16).contains(&script[0]) {
        return None;
    }
    if script[1] as usize + 2 == script.len() {
        let version = if script[0] == OP_0 {
            0
        } else {
            script[0] - (OP_1 - 1)
        };
        return Some((version, &script[2..]));
    }
    None
}

/// Core's `CScript::IsPayToAnchor(version, program)`.
pub fn is_pay_to_anchor(version: u8, program: &[u8]) -> bool {
    version == 1 && program == [0x4e, 0x73]
}

/// Append a minimal data push (Core's `CScript << std::vector<unsigned char>`).
pub fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    if n < OP_PUSHDATA1 as usize {
        script.push(n as u8);
    } else if n <= 0xff {
        script.push(OP_PUSHDATA1);
        script.push(n as u8);
    } else if n <= 0xffff {
        script.push(OP_PUSHDATA2);
        script.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        script.push(OP_PUSHDATA4);
        script.extend_from_slice(&(n as u32).to_le_bytes());
    }
    script.extend_from_slice(data);
}

/// Append an integer push (Core's `CScript << int64_t`).
pub fn push_int(script: &mut Vec<u8>, n: i64) {
    if n == -1 || (1..=16).contains(&n) {
        script.push((n + (OP_1 as i64 - 1)) as u8);
    } else if n == 0 {
        script.push(OP_0);
    } else {
        push_data(script, &ScriptNum::serialize(n));
    }
}

/// Core's `FindAndDelete`: remove every occurrence of `needle` that starts on an
/// opcode boundary. Returns the number of removals.
pub fn find_and_delete(script: &mut Vec<u8>, needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut found = 0;
    let mut result = Vec::with_capacity(script.len());
    let end = script.len();
    let mut pc = 0usize;
    let mut pc2 = 0usize;
    loop {
        result.extend_from_slice(&script[pc2..pc]);
        while end - pc >= needle.len() && &script[pc..pc + needle.len()] == needle {
            pc += needle.len();
            found += 1;
        }
        pc2 = pc;
        if get_op(script, &mut pc).is_none() {
            break;
        }
    }
    if found > 0 {
        result.extend_from_slice(&script[pc2..end]);
        *script = result;
    }
    found
}

/// Error raised by `ScriptNum` decoding (Core throws `scriptnum_error`, which
/// surfaces as `SCRIPT_ERR_UNKNOWN_ERROR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptNumError;

/// Core's `CScriptNum`: little-endian sign-magnitude integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScriptNum(pub i64);

impl ScriptNum {
    pub const DEFAULT_MAX_SIZE: usize = 4;

    pub fn decode(
        v: &[u8],
        require_minimal: bool,
        max_size: usize,
    ) -> Result<Self, ScriptNumError> {
        if v.len() > max_size {
            return Err(ScriptNumError);
        }
        if require_minimal && !v.is_empty() {
            // The most significant byte (excluding the sign bit) must be non-zero,
            // unless it is needed to hold the sign bit of the previous byte.
            let last = v[v.len() - 1];
            if last & 0x7f == 0 && (v.len() <= 1 || v[v.len() - 2] & 0x80 == 0) {
                return Err(ScriptNumError);
            }
        }
        Ok(ScriptNum(Self::set_vch(v)))
    }

    fn set_vch(v: &[u8]) -> i64 {
        if v.is_empty() {
            return 0;
        }
        let mut result: i64 = 0;
        for (i, b) in v.iter().enumerate() {
            result |= (*b as i64) << (8 * i);
        }
        let last = v[v.len() - 1];
        if last & 0x80 != 0 {
            let mask = !(0x80i64 << (8 * (v.len() - 1)));
            return -(result & mask);
        }
        result
    }

    pub fn serialize(value: i64) -> Vec<u8> {
        if value == 0 {
            return Vec::new();
        }
        let neg = value < 0;
        let mut abs = if neg {
            (!(value as u64)).wrapping_add(1)
        } else {
            value as u64
        };
        let mut out = Vec::new();
        while abs != 0 {
            out.push((abs & 0xff) as u8);
            abs >>= 8;
        }
        let last = *out.last().unwrap();
        if last & 0x80 != 0 {
            out.push(if neg { 0x80 } else { 0 });
        } else if neg {
            *out.last_mut().unwrap() |= 0x80;
        }
        out
    }

    pub fn to_vch(self) -> Vec<u8> {
        Self::serialize(self.0)
    }

    /// Core's `getint()`: clamps to the `int` range.
    pub fn getint(self) -> i32 {
        if self.0 > i32::MAX as i64 {
            i32::MAX
        } else if self.0 < i32::MIN as i64 {
            i32::MIN
        } else {
            self.0 as i32
        }
    }
}

/// Core's `CastToBool`.
pub fn cast_to_bool(v: &[u8]) -> bool {
    for (i, b) in v.iter().enumerate() {
        if *b != 0 {
            // Negative zero is false.
            if i == v.len() - 1 && *b == 0x80 {
                return false;
            }
            return true;
        }
    }
    false
}

/// Parser for Core's script assembly test format (`ParseScript` in `core_read.cpp`).
pub fn parse_asm(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for w in s.split([' ', '\t', '\n']) {
        if w.is_empty() {
            continue;
        }
        let is_number = w.bytes().all(|c| c.is_ascii_digit())
            || (w.starts_with('-') && w.len() > 1 && w[1..].bytes().all(|c| c.is_ascii_digit()));
        if is_number {
            let n: i64 = w.parse().map_err(|_| format!("bad number {w}"))?;
            if n > 0xffff_ffff || n < -0xffff_ffff {
                return Err(format!("number out of range {w}"));
            }
            push_int(&mut out, n);
        } else if let Some(hex) = w.strip_prefix("0x").filter(|h| !h.is_empty()) {
            if !hex.len().is_multiple_of(2) || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("bad hex {w}"));
            }
            for i in (0..hex.len()).step_by(2) {
                out.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
            }
        } else if w.len() >= 2 && w.starts_with('\'') && w.ends_with('\'') {
            push_data(&mut out, &w.as_bytes()[1..w.len() - 1]);
        } else {
            let op = parse_op_name(w).ok_or_else(|| format!("unknown opcode {w}"))?;
            out.push(op);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scriptnum_roundtrip() {
        for v in [
            0i64,
            1,
            -1,
            127,
            128,
            -128,
            255,
            256,
            -255,
            0x7fffffff,
            -0x7fffffff,
            1 << 40,
        ] {
            let enc = ScriptNum::serialize(v);
            assert_eq!(ScriptNum::decode(&enc, true, 8).unwrap().0, v, "value {v}");
        }
        assert!(ScriptNum::decode(&[0x00], true, 4).is_err());
        assert!(ScriptNum::decode(&[0x80], true, 4).is_err());
        assert_eq!(ScriptNum::decode(&[0x80], false, 4).unwrap().0, 0);
        assert!(ScriptNum::decode(&[1, 2, 3, 4, 5], false, 4).is_err());
    }

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn fad(s: &str, d: &str, expect: &str, n: usize) {
        let mut script = h(s);
        assert_eq!(find_and_delete(&mut script, &h(d)), n, "{s} / {d}");
        assert_eq!(script, h(expect), "{s} / {d}");
    }

    /// Every vector from Core's `script_FindAndDelete` unit test.
    #[test]
    fn find_and_delete_matches_core() {
        fad("5152", "", "5152", 0);
        fad("515253", "52", "5153", 1);
        fad("535153535453", "53", "5154", 4);
        fad("0302ff03", "0302ff03", "", 1);
        fad("0302ff030302ff03", "0302ff03", "", 2);
        fad("0302ff030302ff03", "02", "0302ff030302ff03", 0);
        fad("0302ff030302ff03", "ff", "0302ff030302ff03", 0);
        fad("0302ff030302ff03", "03", "02ff0302ff03", 2);
        fad("02feed5169", "feed51", "02feed5169", 0);
        fad("02feed5169", "02feed51", "69", 1);
        fad("516902feed5169", "feed51", "516902feed5169", 0);
        fad("516902feed5169", "02feed51", "516969", 1);
        fad("00005151", "0051", "0051", 1);
        fad("000051005151", "0051", "0051", 2);
        fad("0003feed", "03feed", "00", 1);
        fad("0003feed", "00", "03feed", 1);
    }
}
