// SPDX-License-Identifier: Apache-2.0

use std::fs::{self, File};
use std::io::{self, IoSliceMut};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use nix::sys::socket::{
    getsockopt, recvmsg, sockopt, ControlMessageOwned, MsgFlags, UnixCredentials,
};
use sha2::{Digest, Sha256};
use tokio::io::Interest;
use tokio::net::UnixStream;

const MAX_REQUEST: usize = 4096;

// SO_PEERCRED authenticates connect(), not each write. Check every fragment
// against SCM_CREDENTIALS so a different process cannot use a passed socket.
fn receive(stream: &UnixStream, expected: UnixCredentials, buf: &mut [u8]) -> io::Result<usize> {
    let mut iov = [IoSliceMut::new(buf)];
    // Leave room only for the mandatory Linux credentials. Ancillary rights
    // are discarded by the kernel and MSG_CTRUNC makes the request fail.
    let mut control = nix::cmsg_space!(UnixCredentials);
    let message = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut iov,
        Some(&mut control),
        MsgFlags::MSG_CMSG_CLOEXEC | MsgFlags::MSG_DONTWAIT,
    )?;
    let mut credentials = None;
    let mut unexpected = false;
    for cmsg in message.cmsgs()? {
        match cmsg {
            ControlMessageOwned::ScmCredentials(c) if credentials.is_none() => {
                credentials = Some(c)
            }
            ControlMessageOwned::ScmRights(fds) => {
                unexpected = true;
                for fd in fds {
                    let _ = nix::unistd::close(fd);
                }
            }
            _ => unexpected = true,
        }
    }
    if unexpected || credentials != Some(expected) || message.bytes == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(message.bytes)
}

pub(super) async fn read_request(stream: &UnixStream, peer: UnixCredentials) -> Result<Vec<u8>> {
    let mut frame = vec![0; MAX_REQUEST];
    let mut used = 0;
    while used < MAX_REQUEST {
        let n = stream
            .async_io(Interest::READABLE, || {
                receive(stream, peer, &mut frame[used..])
            })
            .await?;
        let end = used + n;
        if let Some(pos) = frame[used..end].iter().position(|b| *b == b'\n') {
            ensure!(pos + 1 == n && end > 1, "expected one request");
            frame.truncate(end - 1);
            return Ok(frame);
        }
        used = end;
    }
    anyhow::bail!("request too long")
}

pub(super) fn credentials(stream: &UnixStream) -> Result<UnixCredentials> {
    ensure!(
        getsockopt(stream, sockopt::PassCred)?,
        "missing SO_PASSCRED"
    );
    let peer = getsockopt(stream, sockopt::PeerCredentials)?;
    ensure!(peer.pid() > 0, "peer outside PID namespace");
    Ok(peer)
}

pub(super) struct Process {
    // Look up all fields through one open procfs directory. It will not
    // resolve to a different process if the numeric PID is reused.
    dir: File,
    peer: UnixCredentials,
    ticks: u64,
    exe: File,
}

fn start_ticks(stat: &str) -> Result<u64> {
    // comm (field 2) may contain spaces and closing parentheses.
    stat.rsplit_once(')')
        .and_then(|(_, tail)| tail.split_ascii_whitespace().nth(19))
        .context("missing starttime")?
        .parse()
        .context("invalid starttime")
}

fn proc_dir(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

impl Process {
    pub fn open(peer: UnixCredentials) -> Result<Self> {
        let dir = File::open(format!("/proc/{}", peer.pid()))?;
        let path = proc_dir(&dir);
        let ticks = start_ticks(&fs::read_to_string(path.join("stat"))?)?;
        let exe = File::open(path.join("exe"))?;
        let process = Self {
            dir,
            peer,
            ticks,
            exe,
        };
        process.recheck()?;
        Ok(process)
    }

    pub fn instance(&self) -> String {
        format!("{}-{}", self.peer.pid(), self.ticks)
    }

    pub fn recheck(&self) -> Result<()> {
        let dir = proc_dir(&self.dir);
        let status = fs::read_to_string(dir.join("status"))?;
        let uids = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .context("missing UID")?
            .split_ascii_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(uids == [self.peer.uid(); 4], "caller UID changed");
        let exe = fs::metadata(dir.join("exe"))?;
        let pinned = self.exe.metadata()?;
        ensure!(
            exe.dev() == pinned.dev()
                && exe.ino() == pinned.ino()
                && start_ticks(&fs::read_to_string(dir.join("stat"))?)? == self.ticks,
            "caller changed"
        );
        Ok(())
    }

    pub fn measure(&mut self) -> Result<String> {
        let len = self.exe.metadata()?.len();
        ensure!(
            (1..=512 * 1024 * 1024).contains(&len),
            "invalid executable size"
        );
        let mut hash = Sha256::new();
        ensure!(
            io::copy(&mut self.exe, &mut hash)? == len,
            "executable changed"
        );
        self.recheck()?;
        Ok(hex::encode(hash.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{sendmsg, setsockopt, ControlMessage};
    use std::io::IoSlice;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn pinned_process_rechecks_uid_and_starttime() {
        let creds = UnixCredentials::new();
        let mut process = Process::open(creds).unwrap();
        assert_eq!(process.measure().unwrap().len(), 64);
        process.ticks += 1;
        assert!(process.recheck().is_err());
        process.ticks -= 1;
        process.peer = nix::libc::ucred {
            pid: creds.pid(),
            uid: creds.uid() + 1,
            gid: creds.gid(),
        }
        .into();
        assert!(process.recheck().is_err());
    }

    #[tokio::test]
    async fn frame_requires_the_connecting_sender() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        assert!(credentials(&rx).is_err());
        setsockopt(&rx, sockopt::PassCred, &true).unwrap();
        let peer = credentials(&rx).unwrap();
        tx.write_all(b"{}\n").await.unwrap();
        assert_eq!(read_request(&rx, peer).await.unwrap(), b"{}");
        let different_pid = nix::libc::ucred {
            pid: peer.pid() + 1,
            uid: peer.uid(),
            gid: peer.gid(),
        }
        .into();
        tx.write_all(b"{}\n").await.unwrap();
        assert!(read_request(&rx, different_pid).await.is_err());
        tx.write_all(&[b'x'; MAX_REQUEST]).await.unwrap();
        assert!(read_request(&rx, peer).await.is_err());
    }

    #[tokio::test]
    async fn reject_ancillary_descriptors() {
        let (tx, rx) = UnixStream::pair().unwrap();
        setsockopt(&rx, sockopt::PassCred, &true).unwrap();
        let peer = credentials(&rx).unwrap();
        let file = tempfile::tempfile().unwrap();
        sendmsg::<()>(
            tx.as_raw_fd(),
            &[IoSlice::new(b"{}\n")],
            &[ControlMessage::ScmRights(&[file.as_raw_fd()])],
            MsgFlags::empty(),
            None,
        )
        .unwrap();
        assert!(read_request(&rx, peer).await.is_err());
    }

    #[tokio::test]
    async fn listener_rejects_writes_delegated_to_another_process() {
        use std::os::fd::OwnedFd;
        use std::process::{Command, Stdio};
        use tokio::net::UnixListener;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("broker.sock");
        let listener = UnixListener::bind(&path).unwrap();
        setsockopt(&listener, sockopt::PassCred, &true).unwrap();
        let mut tx = UnixStream::connect(&path).await.unwrap();
        tx.write_all(b"{}\n").await.unwrap();
        let (rx, _) = listener.accept().await.unwrap();
        let peer = credentials(&rx).unwrap();
        assert_eq!(read_request(&rx, peer).await.unwrap(), b"{}");
        let fd = OwnedFd::from(tx.into_std().unwrap());
        let status = Command::new("printf")
            .arg("{}\n")
            .stdout(Stdio::from(fd))
            .status()
            .unwrap();
        assert!(status.success());
        assert!(read_request(&rx, peer).await.is_err());
    }
}
