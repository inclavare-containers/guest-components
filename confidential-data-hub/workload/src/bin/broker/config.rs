// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;
use std::fs::{self, File, Permissions};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{ensure, Context, Result};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use nix::libc::{O_NOFOLLOW, O_NONBLOCK};
use nix::sys::socket::{setsockopt, sockopt};
use nix::unistd::{chown, Gid};
use serde::Deserialize;
use tokio::net::UnixListener;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    socket: PathBuf,
    socket_gid: u32,
    signing_key: PathBuf,
    pub aa_socket: String,
    pub audience: String,
    workloads: Vec<Workload>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Workload {
    uid: u32,
    pub id: String,
    pub exe_sha256: String,
}

// Walk from the trusted root downwards. A non-root process cannot swap a
// component after it has been checked, including the socket's parent.
fn check_parents(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path.file_name().is_some(),
        "expected absolute path"
    );
    let mut dir = PathBuf::new();
    for part in path.parent().context("missing parent")?.components() {
        ensure!(
            matches!(part, Component::RootDir | Component::Normal(_)),
            "unsafe path"
        );
        dir.push(part);
        let meta = fs::symlink_metadata(&dir)?;
        ensure!(
            meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "untrusted parent directory"
        );
    }
    Ok(())
}

fn read_protected(path: &Path, private: bool) -> Result<Zeroizing<String>> {
    check_parents(path)?;
    let file = File::options()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "expected a root-controlled regular file"
    );
    if private {
        ensure!(
            meta.mode() & 0o077 == 0 && meta.nlink() == 1,
            "unsafe key permissions"
        );
    }
    let mut contents = Zeroizing::new(String::new());
    file.take(65537).read_to_string(&mut contents)?;
    ensure!(contents.len() <= 65536, "file too large");
    Ok(contents)
}

fn valid_label(s: &str) -> bool {
    (1..=256).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

impl Config {
    pub fn load(path: &Path) -> Result<(Self, SigningKey)> {
        let contents = read_protected(path, false).context("read configuration")?;
        let config: Self = toml::from_str(&contents)
            .ok()
            .context("invalid broker TOML")?;
        config.validate()?;
        let pem = read_protected(&config.signing_key, true).context("read signing key")?;
        let key = SigningKey::from_pkcs8_pem(&pem).context("expected an Ed25519 PKCS#8 key")?;
        let aa = Path::new(
            config
                .aa_socket
                .strip_prefix("unix://")
                .context("expected unix:// AA endpoint")?,
        );
        check_parents(aa).context("AA socket path")?;
        let meta = fs::symlink_metadata(aa).context("AA socket unavailable")?;
        ensure!(
            meta.file_type().is_socket() && meta.uid() == 0,
            "untrusted AA socket"
        );
        Ok((config, key))
    }

    fn validate(&self) -> Result<()> {
        ensure!(valid_label(&self.audience), "invalid audience");
        ensure!(!self.workloads.is_empty(), "empty workload list");
        ensure!(self.socket_gid != u32::MAX, "invalid socket group");
        let mut uids = HashSet::new();
        let mut ids = HashSet::new();
        for w in &self.workloads {
            ensure!(
                w.uid != 0 && w.uid != u32::MAX && uids.insert(w.uid),
                "invalid or duplicate workload UID"
            );
            ensure!(
                valid_label(&w.id) && ids.insert(&w.id),
                "invalid or duplicate workload ID"
            );
            ensure!(
                w.exe_sha256.len() == 64
                    && w.exe_sha256
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "expected a lowercase SHA-256 digest"
            );
        }
        Ok(())
    }

    pub fn workload(&self, uid: u32) -> Result<&Workload> {
        self.workloads
            .iter()
            .find(|w| w.uid == uid)
            .context("unregistered UID")
    }

    pub fn listen(&self) -> Result<UnixListener> {
        check_parents(&self.socket).context("broker socket path")?;
        let listener = UnixListener::bind(&self.socket)?;
        // Enable per-message credentials before any workload can connect.
        setsockopt(&listener, sockopt::PassCred, &true)?;
        chown(&self.socket, None, Some(Gid::from_raw(self.socket_gid)))?;
        fs::set_permissions(&self.socket, Permissions::from_mode(0o660))?;
        Ok(listener)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unique_non_root_workloads() {
        let mut config = Config {
            socket: "/run/test.sock".into(),
            socket_gid: 1234,
            signing_key: "/etc/test.pem".into(),
            aa_socket: "unix:///run/aa.sock".into(),
            audience: "demo".into(),
            workloads: vec![],
        };
        assert!(config.validate().is_err());
        let row = |uid, id: &str| Workload {
            uid,
            id: id.into(),
            exe_sha256: "a".repeat(64),
        };
        config.workloads = vec![row(1001, "A"), row(1002, "B")];
        assert!(config.validate().is_ok());
        assert_eq!(config.workload(1001).unwrap().id, "A");
        assert!(config.workload(999).is_err());
        for invalid in [row(0, "C"), row(1001, "C"), row(1003, "A")] {
            config.workloads.push(invalid);
            assert!(config.validate().is_err());
            config.workloads.pop();
        }
    }

    #[test]
    fn rejects_unsafe_parent_paths() {
        assert!(check_parents(Path::new("relative")).is_err());
        assert!(check_parents(Path::new("/etc/../key")).is_err());
        assert!(check_parents(Path::new("/proc/self/key")).is_err());
    }
}
