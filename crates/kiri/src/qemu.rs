//! The arm64 emulator an Intel Mac's guest runs images with.
//!
//! An Intel Mac's VM is x86-64 and Rosetta for Linux exists only on Apple
//! silicon, so arm64 images run through qemu-user's `qemu-aarch64`. It is
//! not bundled in the app: the first linux/arm64 request downloads the pinned
//! Debian `qemu-user` package into `~/.kiri/qemu/<version>/`, checks its
//! SHA-256 and the binary's, and moves the version folder into place. The
//! daemon shares `~/.kiri/qemu` into the guest over virtiofs (read-only) at
//! boot and asks `kiri-init` to register the binary with binfmt_misc
//! (`Msg::RegisterEmulator`) once it is there, so no VM restart is needed.
//! Without it, arm64 images are refused with the reason, as before.

use std::io;
use std::path::{Path, PathBuf};

use crate::cli_pins;

/// The virtiofs tag `kiri-init` mounts at `/run/qemu`.
pub const TAG: &str = "qemu";

/// QEMU's version, the Debian package it comes from, and the SHA-256 of the
/// package and of the binary unpacked from it.
pub const VERSION: &str = cli_pins::QEMU_AARCH64.0;
const PACKAGE: &str = cli_pins::QEMU_AARCH64.1;
const PACKAGE_SHA256: &str = cli_pins::QEMU_AARCH64.2;
const BINARY_SHA256: &str = cli_pins::QEMU_AARCH64.3;

/// Where the emulator lives: `KIRI_QEMU_DIR` when set and not empty, else
/// `~/.kiri/qemu` (Kiri Dev's state folder for its own). The whole folder is
/// shared into the guest, so a download shows up there without rebooting.
pub fn root() -> Option<PathBuf> {
    let env = std::env::var_os("KIRI_QEMU_DIR");
    let home = std::env::var_os("HOME").map(PathBuf::from);
    root_from(env.as_deref(), home.as_deref())
}

pub(crate) fn root_from(env: Option<&std::ffi::OsStr>, home: Option<&Path>) -> Option<PathBuf> {
    match env.map(Path::new).filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => Some(d.to_owned()),
        None => home.map(|h| h.join(crate::flavor::STATE.get()).join("qemu")),
    }
}

/// `<root>/<version>/qemu-aarch64`, when it is installed there.
pub fn installed_in(root: &Path) -> Option<PathBuf> {
    let bin = root.join(VERSION).join("qemu-aarch64");
    bin.is_file().then_some(bin)
}

/// The installed emulator binary, if there is one.
pub fn installed() -> Option<PathBuf> {
    installed_in(&root()?)
}

/// Downloads and installs the pinned emulator when it is not there yet, and
/// returns the binary's path. The package and the unpacked `qemu-aarch64`
/// are both checked against their pinned SHA-256; the version folder appears
/// whole (a staged folder renamed into place), so the guest never sees a
/// half-written binary under the name it registers. `progress` hears the
/// download's percent.
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
pub fn ensure(progress: &mut dyn FnMut(u8)) -> io::Result<PathBuf> {
    let root = root().ok_or_else(|| io::Error::other("HOME is not set: nowhere to keep qemu-aarch64"))?;
    if let Some(bin) = installed_in(&root) {
        return Ok(bin);
    }
    // One download at a time: two arm64 requests at once wait for the first.
    static ENSURE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ENSURE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(bin) = installed_in(&root) {
        return Ok(bin);
    }
    std::fs::create_dir_all(&root)?;
    let tmp = root.join(format!(".install-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let result = (|| {
        let deb = tmp.join("qemu-user.deb");
        crate::tools::download(&crate::tools::agent(), &cli_pins::qemu_aarch64_url(PACKAGE), &deb, progress)?;
        crate::tools::verify(&deb, PACKAGE_SHA256)?;
        let data = tmp.join("data.tar.xz");
        ar_extract(&deb, "data.tar.xz", &data)?;
        let unpack = tmp.join("unpack");
        std::fs::create_dir_all(&unpack)?;
        // bsdtar (macOS's /usr/bin/tar) reads xz; only the one binary is unpacked.
        let st = std::process::Command::new("/usr/bin/tar")
            .arg("-xJf")
            .arg(&data)
            .arg("-C")
            .arg(&unpack)
            .arg("./usr/bin/qemu-aarch64")
            .status()?;
        if !st.success() {
            return Err(io::Error::other("could not unpack qemu-aarch64"));
        }
        let bin = unpack.join("usr/bin/qemu-aarch64");
        crate::tools::verify(&bin, BINARY_SHA256)?;
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        let stage = root.join(format!(".{VERSION}.{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&stage);
        std::fs::create_dir_all(&stage)?;
        std::fs::rename(&bin, stage.join("qemu-aarch64"))?;
        let ver = root.join(VERSION);
        match std::fs::rename(&stage, &ver) {
            Ok(()) => {}
            // Another Kiri installed it meanwhile: theirs is just as good.
            Err(_) if ver.join("qemu-aarch64").is_file() => {
                let _ = std::fs::remove_dir_all(&stage);
            }
            Err(e) => return Err(e),
        }
        Ok(ver.join("qemu-aarch64"))
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

/// Only an Intel Mac's guest runs arm64 images through qemu-user; elsewhere
/// arm64 is native (Apple silicon) or the host is not a Mac.
#[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
pub fn ensure(_progress: &mut dyn FnMut(u8)) -> io::Result<PathBuf> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "arm64 emulation through qemu is only set up on Intel Macs"))
}

/// Copies one member out of a Debian package (an `ar` archive), streaming.
#[cfg_attr(not(all(target_os = "macos", target_arch = "x86_64")), allow(dead_code))]
fn ar_extract(deb: &Path, member: &str, out: &Path) -> io::Result<()> {
    use std::io::Read;
    let mut f = std::io::BufReader::new(std::fs::File::open(deb)?);
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)?;
    if &magic != b"!<arch>\n" {
        return Err(io::Error::other("not a Debian package"));
    }
    loop {
        let mut h = [0u8; 60];
        match f.read_exact(&mut h) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(io::Error::other(format!("{member} is not in the package")));
            }
            Err(e) => return Err(e),
        }
        let raw = String::from_utf8_lossy(&h[..16]);
        let name = raw.trim_end().trim_end_matches('/');
        let size: u64 = String::from_utf8_lossy(&h[48..58]).trim().parse().map_err(|_| io::Error::other("bad ar member header"))?;
        if name == member {
            let mut o = std::fs::File::create(out)?;
            io::copy(&mut f.by_ref().take(size), &mut o)?;
            o.sync_all()?;
            return Ok(());
        }
        io::copy(&mut f.by_ref().take(size), &mut io::sink())?;
        // Members start on an even offset.
        if size % 2 == 1 {
            let mut pad = [0u8; 1];
            let _ = f.read_exact(&mut pad);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `KIRI_QEMU_DIR` wins when it names a folder; empty is ignored, as unset.
    #[test]
    fn the_emulator_folder_is_the_env_override_or_the_state_folder() {
        let home = Path::new("/Users/someone");
        assert_eq!(root_from(Some("/opt/qemu".as_ref()), Some(home)), Some(PathBuf::from("/opt/qemu")));
        assert_eq!(root_from(Some("".as_ref()), Some(home)), Some(home.join(crate::flavor::STATE.get()).join("qemu")));
        assert_eq!(root_from(None, Some(home)), Some(home.join(crate::flavor::STATE.get()).join("qemu")));
        assert_eq!(root_from(None, None), None);
    }

    #[test]
    fn an_emulator_is_installed_when_its_version_folder_has_the_binary() {
        let root = std::env::temp_dir().join(format!("kiri-qemu-installed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(installed_in(&root), None);
        std::fs::create_dir_all(root.join(VERSION)).unwrap();
        std::fs::write(root.join(VERSION).join("qemu-aarch64"), b"").unwrap();
        assert_eq!(installed_in(&root), Some(root.join(VERSION).join("qemu-aarch64")));
        // A binary from another version is not this one.
        let other = root.join("0.0.0");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("qemu-aarch64"), b"").unwrap();
        assert_eq!(installed_in(&other), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The package's members come out by name, whatever their sizes (odd
    /// ones are padded to an even offset).
    #[test]
    fn a_member_is_copied_out_of_a_debian_package() {
        let d = std::env::temp_dir().join(format!("kiri-qemu-ar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut deb = b"!<arch>\n".to_vec();
        for (name, body) in [("debian-binary", &b"2.0\n"[..]), ("control.tar.xz", &b"ctl"[..]), ("data.tar.xz", &b"the-payload"[..])] {
            deb.extend_from_slice(format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, "100644", body.len()).as_bytes());
            deb.extend_from_slice(body);
            if body.len() % 2 == 1 {
                deb.push(b'\n');
            }
        }
        let path = d.join("x.deb");
        std::fs::write(&path, &deb).unwrap();
        let out = d.join("data.tar.xz");
        ar_extract(&path, "data.tar.xz", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"the-payload");
        assert!(ar_extract(&path, "nope", &out).is_err());
        assert!(ar_extract(&d.join("x.deb"), "debian-binary", &out).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
