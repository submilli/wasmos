//! Permission bits on a real temporary directory: metadata carries them, creation gives
//! exactly the mode asked whatever the umask, and a file or directory whose mode refuses its
//! owner still opens, mode intact.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use wasmos_abi::Errno;
use wasmos_kernel::vfs::HostAccess;

use super::{open, root, tmp};

fn host_bits(p: &Path) -> u32 {
    fs::symlink_metadata(p).map_or(0, |m| m.permissions().mode() & 0o7777)
}

fn chmod(p: &Path, bits: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(bits)).unwrap_or_else(|e| panic!("chmod: {e}"));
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
    let d = tmp("mode-meta");
    fs::write(d.join("f"), b"x").unwrap_or_else(|e| panic!("write: {e}"));
    chmod(&d.join("f"), 0o640);
    let dir = root(&d);
    assert_eq!(dir.lookup("f").map(|m| m.mode), Ok(0o640));
    assert_eq!(open(&dir, "f", HostAccess::READ).metadata().map(|m| (m.mode, m.len)), Ok((0o640, 1)));
    cleanup(&d);
}

#[test]
fn creation_gives_exactly_the_mode_whatever_the_umask() {
    let d = tmp("mode-create");
    let dir = root(&d);
    // A umask of 022 or 077 would take bits off these.
    assert_eq!(dir.mkdir("d777", 0o777), Ok(()));
    assert_eq!(host_bits(&d.join("d777")), 0o777);
    assert_eq!(dir.mkdir("d700", 0o700), Ok(()));
    assert_eq!(host_bits(&d.join("d700")), 0o700);
    assert_eq!(dir.create_file("f666", 0o666, HostAccess::WRITE).map(|_| ()), Ok(()));
    assert_eq!(host_bits(&d.join("f666")), 0o666);
    assert_eq!(dir.create_file("f666", 0o600, HostAccess::WRITE).map(|_| ()), Err(Errno::Eexist));
    assert_eq!(host_bits(&d.join("f666")), 0o666);
    cleanup(&d);
}

#[test]
fn set_mode_changes_by_name_and_by_handle() {
    let d = tmp("mode-set");
    let dir = root(&d);
    let f = dir.create_file("f", 0o644, HostAccess::READ_WRITE);
    let f = f.unwrap_or_else(|e| panic!("create: {e:?}"));
    assert_eq!(dir.set_mode_of("f", 0o604), Ok(()));
    assert_eq!(host_bits(&d.join("f")), 0o604);
    assert_eq!(f.set_mode(0o640), Ok(()));
    assert_eq!(host_bits(&d.join("f")), 0o640);
    assert_eq!(dir.set_mode_of("missing", 0o600), Err(Errno::Enoent));
    assert_eq!(dir.mkdir("sub", 0o755), Ok(()));
    let sub = dir.open_dir("sub").unwrap_or_else(|e| panic!("open_dir: {e:?}"));
    assert_eq!(sub.set_mode(0o711), Ok(()));
    assert_eq!(host_bits(&d.join("sub")), 0o711);
    assert_eq!(sub.metadata().map(|m| m.mode), Ok(0o711));
    cleanup(&d);
}

#[test]
fn a_mode_that_refuses_the_owner_does_not_refuse_the_guest() {
    let d = tmp("mode-override");
    let dir = root(&d);
    // git creates an object 0444, and a later process opens it to write.
    let made = dir.create_file("ro", 0o444, HostAccess::WRITE);
    assert_eq!(made.map(|f| f.write_at(0, b"blob", false, 1 << 20)).ok(), Some(Ok((4, 4))));
    let again = open(&dir, "ro", HostAccess::READ_WRITE);
    assert_eq!(again.write_at(4, b"!", false, 1 << 20), Ok((1, 5)));
    assert_eq!(host_bits(&d.join("ro")), 0o444);
    // A file its owner cannot read, and a directory its owner cannot list.
    fs::write(d.join("wo"), b"secret").unwrap_or_else(|e| panic!("write: {e}"));
    chmod(&d.join("wo"), 0o200);
    assert_eq!(open(&dir, "wo", HostAccess::READ).read_all(64), Ok(b"secret".to_vec()));
    assert_eq!(host_bits(&d.join("wo")), 0o200);
    assert_eq!(dir.mkdir("shut", 0o700), Ok(()));
    fs::write(d.join("shut/inside"), b"").unwrap_or_else(|e| panic!("write: {e}"));
    assert_eq!(dir.set_mode_of("shut", 0o000), Ok(()));
    let shut = dir.open_dir("shut").unwrap_or_else(|e| panic!("open_dir: {e:?}"));
    assert_eq!(host_bits(&d.join("shut")), 0o000);
    let mut seen = Vec::new();
    let listed = shut.read_dir(&mut |name, _| {
        seen.push(name.to_string());
        true
    });
    assert_eq!((listed, seen), (Ok(()), vec!["inside".to_string()]));
    assert_eq!(host_bits(&d.join("shut")), 0o000);
    cleanup(&d);
}
