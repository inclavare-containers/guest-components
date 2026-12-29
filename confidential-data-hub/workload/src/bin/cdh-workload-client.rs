// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use cdh_workload::WorkloadClient;
use clap::Parser;

/// Fetch a workload-bound secret. By default only report success.
#[derive(Parser)]
struct Args {
    /// KBS base URL without /kbs/v0
    #[arg(long)]
    url: String,

    /// Expected audience signed by the local workload broker
    #[arg(long)]
    audience: String,

    /// Direct Unix socket of the trusted workload broker
    #[arg(long, default_value = "/run/cdh-workload/broker.sock")]
    socket: PathBuf,

    /// Requested KBS path in repo/type/tag form
    #[arg(long)]
    resource: String,

    /// Trust only the CA certificates in this PEM file
    #[arg(long)]
    ca: Option<PathBuf>,

    /// Write the secret to a new private file (0600)
    #[arg(long, conflicts_with = "stdout")]
    output: Option<PathBuf>,

    /// Write raw secret bytes to stdout. Only use with a trusted reader.
    #[arg(long)]
    stdout: bool,
}

fn save(path: &Path, secret: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .context("cannot create private output file")?;
    file.write_all(secret).context("cannot write output file")
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let ca = args
        .ca
        .map(fs::read)
        .transpose()
        .context("cannot read KBS CA")?;
    let client = WorkloadClient::new(&args.url, &args.audience, args.socket, ca.as_deref())?;
    let secret = client.get_resource(&args.resource).await?;
    if let Some(path) = args.output {
        save(&path, &secret)?;
    } else if args.stdout {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&secret)?;
        stdout.flush()?;
    } else {
        println!("Workload resource retrieved successfully");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn output_is_private_and_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("result");
        save(&path, b"first").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(save(&path, b"second").is_err());
        assert_eq!(fs::read(path).unwrap(), b"first");
    }
}
