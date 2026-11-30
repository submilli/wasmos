//! Streaming O(1)-memory Wasm `submilli.target` ABI header parser.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Verifies that a regular file (if it starts with `\0asm`) targets `expected_abi`.
pub(crate) fn verify_wasm_file_abi(
    path: &Path,
    pkg_name: &str,
    guest_abs: &str,
    expected_abi: u32,
) -> Result<(), String> {
    let mut file =
        File::open(path).map_err(|e| format!("failed opening staged {guest_abs}: {e}"))?;
    verify_wasm_reader_abi(&mut file, pkg_name, guest_abs, expected_abi)
}

/// Verifies that a byte stream (if it starts with `\0asm`) targets `expected_abi`.
pub(crate) fn verify_wasm_reader_abi<R: Read>(
    reader: &mut R,
    pkg_name: &str,
    guest_abs: &str,
    expected_abi: u32,
) -> Result<(), String> {
    let mut magic = [0_u8; 4];
    let n = read_up_to(reader, &mut magic)
        .map_err(|e| format!("failed inspecting {guest_abs} in tarball: {e}"))?;
    if n == 4 && &magic == b"\0asm" {
        let bin_major = parse_wasm_target_abi_major_after_magic(reader)
            .map_err(|e| format!("failed reading Wasm binary {guest_abs}: {e}"))?;
        if let Some(bin_major) = bin_major {
            if u32::from(bin_major) != expected_abi {
                return Err(format!(
                    "ABI mismatch: binary `{guest_abs}` in package `{pkg_name}` targets ABI v{bin_major}, cannot install into ABI v{expected_abi} image"
                ));
            }
        }
    }
    Ok(())
}

/// Reads up to `buf.len()` bytes unless EOF is reached earlier.
pub(crate) fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total: usize = 0;
    while total < buf.len() {
        let Some(dst) = buf.get_mut(total..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => total = total.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Streams a Wasm module's top-level sections after the 4-byte `\0asm` magic in O(1)
/// memory, skipping non-custom sections so large binaries (e.g. `clang`) never buffer
/// hundreds of megabytes in RAM.
pub(crate) fn parse_wasm_target_abi_major_after_magic<R: Read>(
    reader: &mut R,
) -> io::Result<Option<u16>> {
    const TARGET_SECTION_NAME: &[u8] = b"submilli.target";

    let mut version = [0_u8; 4];
    if read_up_to(reader, &mut version)? < 4 {
        return Ok(None);
    }

    loop {
        let mut id_buf = [0_u8; 1];
        if read_up_to(reader, &mut id_buf)? == 0 {
            return Ok(None);
        }
        let Some(&section_id) = id_buf.first() else {
            return Ok(None);
        };
        let Some((section_len, _)) = read_leb128_u32_reader(reader)? else {
            return Ok(None);
        };
        if section_id == 0 {
            let Some((name_len, name_leb_len)) = read_leb128_u32_reader(reader)? else {
                return Ok(None);
            };
            let Some(rem) = section_len.checked_sub(name_leb_len) else {
                return Ok(None);
            };
            if usize::try_from(name_len).ok() == Some(TARGET_SECTION_NAME.len()) && rem >= 15 {
                let mut name_buf = [0_u8; 15];
                if read_up_to(reader, &mut name_buf)? < name_buf.len() {
                    return Ok(None);
                }
                let payload_len = rem.saturating_sub(15);
                if name_buf == TARGET_SECTION_NAME && payload_len >= 6 {
                    let mut hdr = [0_u8; 6];
                    if read_up_to(reader, &mut hdr)? < hdr.len() {
                        return Ok(None);
                    }
                    if let (Some(b"smli"), Some(&lo), Some(&hi)) =
                        (hdr.get(0..4), hdr.get(4), hdr.get(5))
                    {
                        return Ok(Some(u16::from_le_bytes([lo, hi])));
                    }
                    skip_exact(reader, u64::from(payload_len.saturating_sub(6)))?;
                } else {
                    skip_exact(reader, u64::from(payload_len))?;
                }
            } else {
                skip_exact(reader, u64::from(rem))?;
            }
        } else {
            skip_exact(reader, u64::from(section_len))?;
        }
    }
}

fn skip_exact<R: Read>(reader: &mut R, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let copied = io::copy(&mut reader.take(len), &mut io::sink())?;
    if copied < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated Wasm section",
        ));
    }
    Ok(())
}

fn read_leb128_u32_reader<R: Read>(reader: &mut R) -> io::Result<Option<(u32, u32)>> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    let mut count: u32 = 0;
    while shift < 35 {
        let mut b = [0_u8; 1];
        if read_up_to(reader, &mut b)? == 0 {
            return Ok(None);
        }
        let Some(&byte) = b.first() else {
            return Ok(None);
        };
        count = count.saturating_add(1);
        let Some(part) = u32::from(byte & 0x7f).checked_shl(shift) else {
            return Ok(None);
        };
        result |= part;
        if (byte & 0x80) == 0 {
            return Ok(Some((result, count)));
        }
        shift = shift.saturating_add(7);
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn parse_wasm_target_abi_major(bytes: &[u8]) -> Option<u16> {
        if bytes.get(0..4) != Some(b"\0asm") {
            return None;
        }
        let rest = bytes.get(4..)?;
        let mut cur = Cursor::new(rest);
        parse_wasm_target_abi_major_after_magic(&mut cur).ok().flatten()
    }

    #[test]
    fn parses_wasm_submilli_target_header_major_version() {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.push(10);
        wasm.push(64);
        wasm.extend(std::iter::repeat_n(0_u8, 64));
        wasm.push(0);
        wasm.push(32);
        wasm.push(15);
        wasm.extend_from_slice(b"submilli.target");
        wasm.extend_from_slice(b"smli\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        assert_eq!(parse_wasm_target_abi_major(&wasm), Some(2));
        assert_eq!(parse_wasm_target_abi_major(b"not-wasm"), None);
    }
}
