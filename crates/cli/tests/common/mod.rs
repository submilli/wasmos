//! Helpers shared by the CLI integration tests.

/// Appends a regular file at `path` to the ustar archive `tar`.
pub fn append_tar_file(tar: &mut Vec<u8>, path: &str, mode: u32, data: &[u8]) {
    let mut hdr = [0_u8; 512];
    let name_bytes = path.as_bytes();
    if let Some(slot) = hdr.get_mut(..name_bytes.len().min(100)) {
        slot.copy_from_slice(name_bytes.get(..slot.len()).unwrap_or(&[]));
    }
    let write_oct = |buf: &mut [u8], off: usize, width: usize, val: u64| {
        let s = format!("{val:0width$o}\0", width = width.saturating_sub(1));
        if let Some(slot) = buf.get_mut(off..off.saturating_add(s.len().min(width))) {
            slot.copy_from_slice(s.as_bytes().get(..slot.len()).unwrap_or(&[]));
        }
    };
    write_oct(&mut hdr, 100, 8, u64::from(mode));
    write_oct(&mut hdr, 108, 8, 0);
    write_oct(&mut hdr, 116, 8, 0);
    write_oct(&mut hdr, 124, 12, u64::try_from(data.len()).unwrap_or(0));
    write_oct(&mut hdr, 136, 12, 0);
    if let Some(chk) = hdr.get_mut(148..156) {
        chk.fill(b' ');
    }
    if let Some(ty) = hdr.get_mut(156) {
        *ty = b'0';
    }
    if let Some(magic) = hdr.get_mut(257..263) {
        magic.copy_from_slice(b"ustar\0");
    }
    if let Some(ver) = hdr.get_mut(263..265) {
        ver.copy_from_slice(b"00");
    }
    let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    write_oct(&mut hdr, 148, 7, sum);
    if let Some(sp) = hdr.get_mut(155) {
        *sp = b' ';
    }
    tar.extend_from_slice(&hdr);
    tar.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        tar.resize(tar.len().saturating_add(512_usize.saturating_sub(rem)), 0);
    }
}
