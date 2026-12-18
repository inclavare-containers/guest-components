// SPDX-License-Identifier: Apache-2.0

//! Local Linux workload identity broker. The launcher must reserve a distinct
//! UID for each trusted executable and isolate its libraries, configuration,
//! memory and descriptors. The broker never receives the decryption key.

#[path = "broker/config.rs"]
mod config;
#[path = "broker/peer.rs"]
mod peer;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use canon_json::CanonicalFormatter;
use cdh_workload::{validate_resource, MAX_ATTESTATION, PROFILE};
use clap::Parser;
use ed25519_dalek::{Signer, SigningKey};
use kbs_protocol::evidence_provider::{AAEvidenceProvider, EvidenceProvider};
use kbs_types::Tee;
use nix::sys::stat::{umask, Mode};
use nix::unistd::Uid;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use config::Config;
use peer::Process;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Absolute path to a root-controlled TOML file.
    #[arg(long)]
    config: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    nonce: String,
    #[serde(rename = "tee-pubkey")]
    key: Recipient,
    resource: String,
}

// Accept exactly the public fields of the SDK's EC TeePubKey, never private
// material, identity claims, arbitrary report data or extra evidence.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Recipient {
    kty: String,
    alg: String,
    crv: String,
    x: String,
    y: String,
}

impl Request {
    fn parse(frame: &[u8]) -> Result<Self> {
        let req: Self = serde_json::from_slice(frame)?;
        validate_resource(&req.resource)?;
        ensure!(
            STANDARD.decode(&req.nonce)?.len() == 32,
            "invalid KBS nonce"
        );
        let key = &req.key;
        ensure!(
            key.kty == "EC" && key.crv == "P-256" && key.alg == "ECDH-ES+A256KW",
            "unsupported recipient"
        );
        let x = URL_SAFE_NO_PAD.decode(&key.x)?;
        let y = URL_SAFE_NO_PAD.decode(&key.y)?;
        ensure!(x.len() == 32 && y.len() == 32, "invalid P-256 coordinates");
        p256::PublicKey::from_sec1_bytes(&[&[4u8][..], &x, &y].concat())
            .map_err(|_| anyhow::anyhow!("invalid recipient point"))?;
        Ok(req)
    }
}

fn report_data(runtime: &Value) -> Result<[u8; 48]> {
    let mut bound = runtime.clone();
    bound["additional-evidence"] = json!("");
    let mut canonical = Vec::new();
    bound.serialize(&mut serde_json::Serializer::with_formatter(
        &mut canonical,
        CanonicalFormatter::new(),
    ))?;
    Ok(Sha384::digest(canonical).into())
}

// This is a local consistency check before signing. Trustee still verifies
// the full quote, collateral and REPORTDATA against the submitted claims.
fn check_report_data(quote: &[u8], digest: &[u8; 48]) -> Result<()> {
    ensure!(
        quote.len() >= 54 && quote[4..8] == 0x81u32.to_le_bytes(),
        "invalid TDX quote"
    );
    // TDX v4 has a 48-byte header. Quote v5 adds the 6-byte body type/size.
    // REPORTDATA starts at offset 520 in both TD 1.0 and TD 1.5 reports.
    let body = match &quote[..2] {
        [4, 0] => 48,
        [5, 0] if matches!(&quote[48..50], [2 | 3, 0]) => 54,
        _ => anyhow::bail!("unsupported TDX quote"),
    };
    let mut expected = [0u8; 64];
    expected[..48].copy_from_slice(digest);
    ensure!(
        quote.get(body + 520..body + 584) == Some(&expected[..]),
        "TDX report data mismatch"
    );
    Ok(())
}

fn attest(
    key: &SigningKey,
    mut runtime: Value,
    digest: &[u8; 48],
    evidence: Value,
) -> Result<Vec<u8>> {
    ensure!(evidence["gpu_evidence"].is_null(), "expected CPU-only TDX");
    let quote = STANDARD.decode(evidence["quote"].as_str().context("missing TDX quote")?)?;
    check_report_data(&quote, digest)?;
    let message = [PROFILE.as_bytes(), b"\0", &quote].concat();
    runtime["workload-signature"] = json!(URL_SAFE_NO_PAD.encode(key.sign(&message).to_bytes()));
    let mut response = serde_json::to_vec(&json!({
        "runtime-data": runtime,
        "tee-evidence": {
            "primary_evidence": evidence,
            "additional_evidence": ""
        }
    }))?;
    response.push(b'\n');
    ensure!(response.len() <= MAX_ATTESTATION, "attestation too large");
    Ok(response)
}

struct Broker {
    config: Config,
    key: SigningKey,
}

impl Broker {
    async fn serve(&self, mut stream: UnixStream, permit: OwnedSemaphorePermit) -> Result<()> {
        let peer = peer::credentials(&stream).context("credentials")?;
        let workload = self.config.workload(peer.uid())?;
        let mut process = Process::open(peer).context("open peer process")?;
        let frame = timeout(Duration::from_secs(3), peer::read_request(&stream, peer))
            .await
            .context("read timeout")?
            .context("read request")?;
        let request = Request::parse(&frame).context("invalid request")?;

        // Keep the concurrency slot occupied even if a blocking read outlives
        // its async timeout. Hold the pinned process until the quote returns.
        let (process, measured, _permit) = tokio::task::spawn_blocking(move || {
            let measured = process.measure()?;
            Ok::<_, anyhow::Error>((process, measured, permit))
        })
        .await?
        .context("measure executable")?;
        ensure!(measured == workload.exe_sha256, "unapproved executable");
        let runtime = json!({
            "nonce": request.nonce,
            "tee-pubkey": request.key,
            "workload": {
                "profile": PROFILE,
                "audience": self.config.audience,
                "resource": request.resource,
                "id": workload.id,
                "uid": peer.uid(),
                "instance": process.instance(),
                "exe_sha256": measured
            }
        });
        let digest = report_data(&runtime)?;
        let aa = AAEvidenceProvider::new_with_socket(&self.config.aa_socket)
            .await
            .context("connect to AA")?;
        ensure!(
            aa.get_tee_type().await.context("AA platform")? == Tee::Tdx,
            "expected TDX"
        );
        let evidence = aa
            .primary_evidence(digest.to_vec())
            .await
            .context("AA evidence")?;
        process
            .recheck()
            .context("caller changed during attestation")?;
        let response = attest(&self.key, runtime, &digest, evidence).context("sign TDX binding")?;
        stream
            .write_all(&response)
            .await
            .context("write response")?;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(Uid::effective().is_root(), "broker requires root");
    umask(Mode::from_bits_truncate(0o077));
    let (config, key) = Config::load(&args.config)?;
    let listener = config.listen()?;
    let broker = Arc::new(Broker { config, key });
    let slots = Arc::new(Semaphore::new(8));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (stream, _) = listener.accept().await?;
        let broker = broker.clone();
        tokio::spawn(async move {
            // Log only the outer stage, never the payload or the provider's
            // diagnostic chain. A failed request closes without a reply.
            match timeout(Duration::from_secs(55), broker.serve(stream, permit)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("workload request denied ({error})"),
                Err(_) => eprintln!("workload request timed out"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signature;
    use kbs_protocol::TeeKeyPair;
    use std::io::Read;

    #[test]
    fn request_is_strict_and_excludes_self_asserted_identity() {
        let key = TeeKeyPair::new().unwrap().export_pubkey().unwrap();
        let valid = json!({
            "nonce": STANDARD.encode([0; 32]),
            "tee-pubkey": key,
            "resource": "resource/a/key/1",
        });
        let parse = |value: &Value| Request::parse(&serde_json::to_vec(value).unwrap());
        assert!(parse(&valid).is_ok());
        for (path, replacement) in [
            ("/nonce", json!(STANDARD.encode([0; 16]))),
            ("/resource", json!("resource/../key/1")),
            ("/tee-pubkey/kty", json!("RSA")),
            ("/tee-pubkey/alg", json!("none")),
            ("/tee-pubkey/crv", json!("P-384")),
            ("/tee-pubkey/x", json!(URL_SAFE_NO_PAD.encode([255; 32]))),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path).unwrap() = replacement;
            assert!(parse(&bad).is_err(), "unexpectedly accepted {path}");
        }
        for field in ["workload", "uid", "id", "exe_sha256", "runtime-data"] {
            let mut bad = valid.clone();
            bad[field] = json!("A");
            assert!(parse(&bad).is_err());
        }
        let mut bad = valid;
        bad["tee-pubkey"]["d"] = json!("forbidden");
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn report_data_uses_the_canonical_primary_runtime_data() {
        let runtime = json!({
            "workload": { "uid": 1001, "id": "A" },
            "tee-pubkey": { "y": "y", "x": "x" },
            "nonce": "n",
        });
        assert_eq!(
            hex::encode(report_data(&runtime).unwrap()),
            "e8127a56096c79d177b061e5eed152bfa263466de37960331ae57543d95762e8e8db7d7401d795df6d7cda54e04be9f7"
        );
    }

    #[test]
    fn sign_only_bound_cpu_quotes_and_domain_separate_the_signature() {
        let mut seed = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        let key = SigningKey::from_bytes(&seed);
        let runtime = json!({"workload":{"id":"A"}});
        let digest = report_data(&runtime).unwrap();
        for (version, body, size) in [(4, 48, 584), (5, 54, 648)] {
            let mut quote = vec![0u8; body + size];
            quote[0] = version;
            quote[4] = 0x81;
            if version == 5 {
                quote[48] = 3;
                quote[50..54].copy_from_slice(&(size as u32).to_le_bytes());
            }
            quote[body + 520..body + 568].copy_from_slice(&digest);
            let evidence = json!({"quote": STANDARD.encode(&quote)});
            let response = attest(&key, runtime.clone(), &digest, evidence.clone()).unwrap();
            assert_eq!(response.last(), Some(&b'\n'));
            let response: Value = serde_json::from_slice(&response).unwrap();
            let encoded = response["runtime-data"]["workload-signature"]
                .as_str()
                .unwrap();
            let signature =
                Signature::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
            let message = [b"tdx-workload-v1\0".as_slice(), &quote].concat();
            let public = key.verifying_key();
            public.verify_strict(&message, &signature).unwrap();
            assert!(public.verify_strict(&quote, &signature).is_err());
            let mut gpu = evidence.clone();
            gpu["gpu_evidence"] = json!([]);
            assert!(attest(&key, runtime.clone(), &digest, gpu).is_err());
            let other = report_data(&json!({"workload":{"id":"B"}})).unwrap();
            assert!(attest(&key, runtime.clone(), &other, evidence).is_err());
            quote[body + 583] = 1;
            assert!(check_report_data(&quote, &digest).is_err());
            assert!(check_report_data(&quote[..36], &digest).is_err());
        }
    }
}
