//! `StdHostFs` and permission bits on a real temporary directory: metadata carries them,
//! creation gives exactly the mode asked whatever the umask, `set_mode` refuses a final
//! symlink, and a file or directory whose mode refuses its owner still opens, mode intact.

#![allow(clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use wasmos_abi::Errno;

use super::super::{HostFs, StdHostFs};

fn tmp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wasmos-hostmode-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

fn host_bits(p: &Path) -> u32 {
    fs::symlink_metadata(p).map_or(0, |m| m.permissions().mode() & 0o7777)
}

fn cleanup(dir: &Path) {
    // Give everything its owner bits back so the tree can be removed.
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let _ = fs::set_permissions(e.path(), fs::Permissions::from_mode(0o700));
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn metadata_carries_the_permission_bits() {
    let dir = tmp("meta");
    let f = dir.join("f");
    assert!(fs::write(&f, b"x").is_ok());
    assert!(fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).is_ok());
    assert_eq!(StdHostFs.symlink_metadata(&f).map(|m| m.mode), Ok(0o640));
    let opened = StdHostFs.open_read(&f).ok().flatten().map(|h| h.metadata().map(|m| m.mode));
    assert_eq!(opened, Some(Ok(0o640)));
    cleanup(&dir);
}

#[test]
fn creation_gives_exactly_the_mode_whatever_the_umask() {
    let dir = tmp("create");
    // A umask of 022 or 077 would take bits off these.
    assert_eq!(StdHostFs.mkdir(&dir.join("d777"), 0o777), Ok(()));
    assert_eq!(host_bits(&dir.join("d777")), 0o777);
    assert_eq!(StdHostFs.mkdir(&dir.join("d700"), 0o700), Ok(()));
    assert_eq!(host_bits(&dir.join("d700")), 0o700);
    assert_eq!(StdHostFs.create_file(&dir.join("f666"), 0o666), Ok(()));
    assert_eq!(host_bits(&dir.join("f666")), 0o666);
    assert_eq!(StdHostFs.create_file(&dir.join("f666"), 0o600), Err(Errno::Eexist));
    assert_eq!(host_bits(&dir.join("f666")), 0o666);
    cleanup(&dir);
}

#[test]
fn set_mode_changes_a_file_and_refuses_a_final_symlink() {
    let dir = tmp("setmode");
    let f = dir.join("f");
    assert_eq!(StdHostFs.create_file(&f, 0o644), Ok(()));
    assert_eq!(StdHostFs.set_mode(&f, 0o604), Ok(()));
    assert_eq!(host_bits(&f), 0o604);
    assert!(std::os::unix::fs::symlink("f", dir.join("l")).is_ok());
    assert_eq!(StdHostFs.set_mode(&dir.join("l"), 0o600), Err(Errno::Eloop));
    assert_eq!(host_bits(&f), 0o604);
    assert_eq!(StdHostFs.set_mode(&dir.join("missing"), 0o600), Err(Errno::Enoent));
    cleanup(&dir);
}

#[test]
fn a_mode_that_refuses_the_owner_does_not_refuse_the_guest() {
    let dir = tmp("override");
    // git writes an object it created 0444.
    let ro = dir.join("ro");
    assert_eq!(StdHostFs.create_file(&ro, 0o444), Ok(()));
    assert_eq!(StdHostFs.write_at(&ro, 0, b"blob", false, 1 << 20), Ok((4, 4)));
    let mut w = StdHostFs.open_write(&ro, false).ok().flatten();
    assert_eq!(w.as_mut().map(|h| h.write_at(4, b"!", false, 1 << 20)), Some(Ok((1, 5))));
    assert_eq!(host_bits(&ro), 0o444);
    // A file its owner cannot read, and a directory its owner cannot list.
    let wo = dir.join("wo");
    assert!(fs::write(&wo, b"secret").is_ok());
    assert!(fs::set_permissions(&wo, fs::Permissions::from_mode(0o200)).is_ok());
    assert_eq!(StdHostFs.read_all(&wo, 64), Ok(b"secret".to_vec()));
    assert_eq!(host_bits(&wo), 0o200);
    let shut = dir.join("shut");
    assert_eq!(StdHostFs.mkdir(&shut, 0o700), Ok(()));
    assert!(fs::write(shut.join("inside"), b"").is_ok());
    assert_eq!(StdHostFs.set_mode(&shut, 0o000), Ok(()));
    let names = StdHostFs.readdir(&shut).map(|v| v.into_iter().map(|(n, _)| n).collect::<Vec<_>>());
    assert_eq!(names, Ok(vec!["inside".to_string()]));
    assert_eq!(host_bits(&shut), 0o000);
    cleanup(&dir);
}
