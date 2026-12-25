//! The arm64 emulator an Intel Mac's guest runs images with: qemu-user's
//! `qemu-aarch64`, shared in over virtiofs by the Mac at `/run/qemu` and
//! registered with binfmt_misc. Rosetta for Linux exists only on Apple
//! silicon, so an x86-64 guest has no other way to run arm64 binaries.
//!
//! The share is mounted read-only (and nosuid, nodev) at boot; the Mac
//! downloads `qemu-aarch64` into it on demand and asks the agent to register
//! it (`Msg::RegisterEmulator`), so no VM restart is needed after the first
//! download. One already in the share at boot is registered then.
//!
//! The `F` flag opens the interpreter when the rule is registered, so it
//! stays reachable inside every container's mounts. `C` is left out: it would
//! let a setuid binary run the interpreter with its own credentials
//! (CVE-2025-54566).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Where the Mac's qemu share is mounted (virtiofs tag `qemu`).
pub const ROOT: &str = "/run/qemu";

/// The emulator's name in binfmt_misc.
const NAME: &str = "qemu-aarch64";

/// AArch64: e_machine 0xB7 at offset 18, ET_EXEC or ET_DYN in e_type.
const MAGIC: &str = r"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00";
const MASK: &str = r"\xff\xff\xff\xff\xff\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\xfe\xff\xff\xff";

/// The line written to `/proc/sys/fs/binfmt_misc/register` for `interpreter`.
/// `F` opens the interpreter now, so it works inside every container's
/// mounts, as Rosetta's rule does.
pub fn binfmt_line(interpreter: &str) -> String {
    format!(":{NAME}:M::{MAGIC}:{MASK}:{interpreter}:F")
}

/// A version folder name from the host: letters, digits and `. _ + -`, never
/// empty, never `.` or `..`, and starting with a letter or digit, so it can
/// only name a folder under `ROOT` (the host's `.install-*` and staging
/// folders, which start with a dot, never pass).
fn valid_version(version: &str) -> bool {
    version.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && version.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// The interpreter of `version`: `/run/qemu/<version>/qemu-aarch64`.
pub fn interpreter(version: &str) -> Option<PathBuf> {
    valid_version(version).then(|| Path::new(ROOT).join(version).join(NAME))
}

/// Registers `version` with binfmt_misc, replacing an earlier rule of the
/// same name (a previous version, or the same one again).
pub fn register(version: &str) -> io::Result<()> {
    let path = interpreter(version).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("bad emulator version {version:?}")))?;
    if !path.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{} is not there", path.display())));
    }
    let interp = path.to_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "emulator path is not UTF-8"))?;
    // A rule of this name may exist from an earlier registration; remove it
    // first, or the register write fails with EEXIST. Absent is fine.
    let _ = fs::write(format!("/proc/sys/fs/binfmt_misc/{NAME}"), "-1");
    super::sys::write_file("/proc/sys/fs/binfmt_misc/register", &binfmt_line(interp))
}

/// The newest version installed in the share (`<ROOT>/<version>/qemu-aarch64`),
/// if any: what to register at boot, before the host has asked for anything.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub fn installed(root: &Path) -> Option<String> {
    // Numeric dot-separated versions compare by number, so 10.0.13 is newer
    // than 9.2.0 (a string sort would say the opposite).
    let key = |v: &str| -> Vec<u64> {
        v.split('.')
            .map(|p| p.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap_or(0))
            .collect()
    };
    fs::read_dir(root)
        .ok()?
        .flatten()
        .filter(|e| e.path().join(NAME).is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|v| valid_version(v))
        .max_by(|a, b| key(a).cmp(&key(b)).then_with(|| a.cmp(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes binfmt_misc reads from a magic or mask field: `\xHH`
    /// escapes and plain characters.
    fn unescape(field: &str) -> Vec<u8> {
        let b = field.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i..].starts_with(b"\\x") {
                out.push(u8::from_str_radix(&field[i + 2..i + 4], 16).unwrap());
                i += 4;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        out
    }

    fn elf(class: u8, kind: u8, machine: u16) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        (h[4], h[5], h[6]) = (class, 1, 1);
        h[16] = kind;
        h[18..20].copy_from_slice(&machine.to_le_bytes());
        h
    }

    /// The rule names AArch64 executables and PIEs only, opens the
    /// interpreter at registration (`F`), and never carries `C`: no setuid
    /// emulator credentials.
    #[test]
    fn the_binfmt_line_matches_aarch64_only_without_credentials() {
        let line = binfmt_line("/run/qemu/10.0.13/qemu-aarch64");
        let fields: Vec<&str> = line.split(':').collect();
        assert_eq!(fields[1], "qemu-aarch64");
        assert_eq!(fields[2], "M");
        assert_eq!(fields[6], "/run/qemu/10.0.13/qemu-aarch64");
        assert_eq!(fields[7], "F");
        assert!(!fields[7].contains('C'), "no credential flag: {}", fields[7]);
        let (magic, mask) = (unescape(fields[4]), unescape(fields[5]));
        assert_eq!(mask.len(), magic.len());
        let matches = |h: &[u8]| h.len() >= magic.len() && h.iter().zip(&mask).zip(&magic).all(|((b, m), w)| b & m == w & m);
        assert!(matches(&elf(2, 2, 0xb7)), "arm64 executable");
        assert!(matches(&elf(2, 3, 0xb7)), "arm64 PIE (ET_DYN)");
        assert!(!matches(&elf(2, 2, 0x3e)), "x86-64");
        assert!(!matches(&elf(1, 2, 0xb7)), "32-bit arm header is a different class");
        assert!(!matches(b"#!/bin/sh\n"));
    }

    #[test]
    fn a_version_names_a_folder_under_run_qemu_and_nothing_else() {
        assert_eq!(interpreter("10.0.13"), Some(PathBuf::from("/run/qemu/10.0.13/qemu-aarch64")));
        assert_eq!(interpreter("9.2.0-rc1+ds"), Some(PathBuf::from("/run/qemu/9.2.0-rc1+ds/qemu-aarch64")));
        for bad in ["", ".", "..", "../etc", "a/b", "x\0y", "10.0.13 qemu", ".install-42", ".10.0.13.7"] {
            assert_eq!(interpreter(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn boot_registers_the_newest_version_installed_in_the_share() {
        let root = std::env::temp_dir().join(format!("kiri-emulator-installed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        assert_eq!(installed(&root), None, "no share mounted");
        for v in ["9.2.0", "10.0.13", "10.0.13"] {
            fs::create_dir_all(root.join(v)).unwrap();
            fs::write(root.join(v).join(NAME), b"").unwrap();
        }
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::write(root.join("stray-file"), b"").unwrap();
        // The host's in-progress folders start with a dot and are never a version.
        fs::create_dir_all(root.join(".10.0.13.99")).unwrap();
        fs::write(root.join(".10.0.13.99").join(NAME), b"").unwrap();
        assert_eq!(installed(&root).as_deref(), Some("10.0.13"));
        let _ = fs::remove_dir_all(&root);
    }
}
