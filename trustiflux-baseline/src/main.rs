// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

mod claims;
mod evidence;
mod rvps;

use std::{fs, path::PathBuf, time::Duration};

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use reqwest::{redirect::Policy, Client};
use url::{Host, Url};

#[derive(Parser)]
#[command(
    version,
    about = "Enroll default Trustee reference values during trusted provisioning"
)]
struct Options {
    /// Attestation Agent TOML configuration
    #[arg(long, default_value = "/etc/trustiflux/attestation-agent.toml")]
    config_file: PathBuf,
    /// Override the Trustee Gateway base URL, including its /api prefix
    #[arg(long, env = "TRUSTEE_URL")]
    trustee_url: Option<String>,
    #[arg(
        long,
        default_value = "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
    )]
    attestation_sock: String,
    /// File containing a short-lived KBS management bearer token for RVPS
    #[arg(long, default_value = "/run/trustiflux-baseline/token")]
    token_file: PathBuf,
}

fn gateway_url(options: &Options) -> Result<String> {
    let url = match &options.trustee_url {
        Some(value) => value.clone(),
        None => {
            let config = fs::read_to_string(&options.config_file)
                .with_context(|| format!("read {}", options.config_file.display()))?;
            let config: toml::Value =
                toml::from_str(&config).map_err(|_| anyhow::anyhow!("invalid AA configuration"))?;
            config
                .get("aa_instance")
                .and_then(|v| v.get("heartbeat"))
                .and_then(|v| v.get("trustee_url"))
                .or_else(|| config.get("token_configs")?.get("kbs")?.get("url"))
                .and_then(toml::Value::as_str)
                .context("set TRUSTEE_URL or aa_instance.heartbeat.trustee_url")?
                .to_owned()
        }
    };
    let url = Url::parse(&url).context("invalid Trustee URL")?;
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "unexpected credentials, query or fragment in Trustee URL"
    );
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && loopback),
        "Trustee requires HTTPS outside IP loopback"
    );
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

async fn run(options: Options) -> Result<()> {
    // A workspace build can enable more than one jsonwebtoken provider.
    let _ = jsonwebtoken::crypto::rust_crypto::DEFAULT_PROVIDER.install_default();
    let url = gateway_url(&options)?;
    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(90))
        .build()?;
    let refs = evidence::collect(&client, &url, &options.attestation_sock).await?;
    if refs.is_empty() {
        println!("No default RVPS keys for this platform");
        return Ok(());
    }

    let token = fs::read_to_string(&options.token_file).context("read RVPS token file")?;
    let token = token.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        bail!("invalid RVPS token file");
    }
    rvps::enroll(&client, &url, token, refs).await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    run(Options::parse()).await
}

#[cfg(test)]
mod tests;
