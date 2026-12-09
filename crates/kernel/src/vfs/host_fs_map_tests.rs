//! The never-shrink rule for mapped host files, on a real temporary directory
//! (`docs/arch.md` I10, §11.5).

#![allow(clippy::panic)]
#![cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]

use std::path::PathBuf;

use wasmos_abi::Errno;

use super::super::{HostFs, StdHostFs};

fn dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wasmos-hostmap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

fn len(path: &PathBuf) -> u64 {
    std::fs::metadata(path).map_or(u64::MAX, |m| m.len())
}

#[test]
fn a_mapped_file_grows_but_does_not_shrink_until_its_last_mapping_is_gone() {
    let d = dir("shrink");
    let (a, b) = (d.join("a"), d.join("b"));
    std::fs::write(&a, [1_u8; 100]).unwrap_or_else(|e| panic!("write: {e}"));
    std::fs::write(&b, [2_u8; 100]).unwrap_or_else(|e| panic!("write: {e}"));
    let fs = StdHostFs;

    let first = fs.open_mapping(&a, true).unwrap_or_else(|e| panic!("open: {e:?}"));
    let first = first.unwrap_or_else(|| panic!("a regular file can be mapped"));
    assert!(first.writable);
    assert_eq!(fs.truncate(&a, 99), Err(Errno::Etxtbsy));
    assert_eq!(fs.create_empty(&a), Err(Errno::Etxtbsy));
    assert_eq!(fs.truncate(&a, 100), Ok(()), "the same length is no shrink");
    assert_eq!(fs.truncate(&a, 300), Ok(()));
    assert_eq!(len(&a), 300);
    assert_eq!(fs.truncate(&a, 299), Err(Errno::Etxtbsy), "nor back to where it was");
    assert_eq!(fs.truncate(&b, 10), Ok(()), "another file is not held");
    assert_eq!(fs.create_empty(&b), Ok(()));
    assert_eq!(len(&b), 0);

    // A second opening of the same file, by another name: one identity, held twice.
    let link = d.join("a-link");
    std::fs::hard_link(&a, &link).unwrap_or_else(|e| panic!("link: {e}"));
    let second = fs.open_mapping(&link, false).unwrap_or_else(|e| panic!("open: {e:?}"));
    let second = second.unwrap_or_else(|| panic!("a regular file can be mapped"));
    assert!(!second.writable);
    assert_eq!(first.id(), second.id());
    assert_eq!(fs.truncate(&link, 0), Err(Errno::Etxtbsy));
    drop(first);
    assert_eq!(fs.truncate(&a, 0), Err(Errno::Etxtbsy), "one mapping is left");
    drop(second);
    assert_eq!(fs.truncate(&a, 7), Ok(()));
    assert_eq!(fs.create_empty(&link), Ok(()));
    assert_eq!(len(&a), 0);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn only_a_regular_file_is_opened_for_mapping() {
    let d = dir("kinds");
    let file = d.join("f");
    std::fs::write(&file, b"x").unwrap_or_else(|e| panic!("write: {e}"));
    let link = d.join("l");
    std::os::unix::fs::symlink(&file, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
    let fs = StdHostFs;
    assert!(matches!(fs.open_mapping(&d, false), Ok(None)), "a directory is not mapped");
    assert_eq!(fs.open_mapping(&link, false).err(), Some(Errno::Eloop));
    assert_eq!(fs.open_mapping(&d.join("missing"), false).err(), Some(Errno::Enoent));
    assert_eq!(fs.create_empty(&d.join("new")), Ok(()), "creating is not truncating");
    assert_eq!(len(&d.join("new")), 0);
    let _ = std::fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn a_file_the_host_mode_refuses_is_still_opened_as_root_would() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("mode");
    let file = d.join("f");
    std::fs::write(&file, b"locked").unwrap_or_else(|e| panic!("write: {e}"));
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("chmod: {e}"));
    let mapping = StdHostFs.open_mapping(&file, true).unwrap_or_else(|e| panic!("open: {e:?}"));
    assert!(mapping.is_some_and(|m| m.writable));
    let mode = std::fs::metadata(&file).map_or(1, |m| m.permissions().mode() & 0o7777);
    assert_eq!(mode, 0o000, "the mode is put back");
    let _ = std::fs::remove_dir_all(&d);
}
