// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use anyhow::{ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use openssl::{asn1::Asn1Time, bn::BigNumContext, ec::PointConversionForm, nid::Nid, x509::X509};
use protos::ttrpc::aa::{
    attestation_agent::{GetAdditionalEvidenceRequest, GetEvidenceRequest},
    attestation_agent_ttrpc::AttestationAgentServiceClient,
};
use reqwest::Client;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha384};
use ttrpc::context;

use crate::claims;

async fn connect(socket: &str) -> Result<AttestationAgentServiceClient> {
    // AA uses Type=simple. After= alone does not guarantee a listening socket.
    for _ in 0..30 {
        if let Ok(client) = ttrpc::asynchronous::Client::connect(socket) {
            return Ok(AttestationAgentServiceClient::new(client));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    anyhow::bail!("AA socket not ready after 30 seconds")
}

// The runtime object has only sorted, ASCII keys and base64 values. Trustee
// hashes its canonical JSON representation before verifying report data.
fn report_data(runtime: &Value) -> Vec<u8> {
    Sha384::digest(runtime.to_string()).to_vec()
}

fn request(tee: &str, evidence: &[u8], runtime: &Value) -> Value {
    json!({
        "tee": tee,
        "evidence": URL_SAFE_NO_PAD.encode(evidence),
        "runtime_data": {"structured": runtime},
        "runtime_data_hash_algorithm": "sha384"
    })
}

async fn requests(aa: &AttestationAgentServiceClient) -> Result<Vec<Value>> {
    let ctx = || context::with_timeout(60_000_000_000);
    let tee = aa.get_tee_type(ctx(), &Default::default()).await?.tee;
    let nonce = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let mut runtime = json!({"nonce": nonce});
    let mut requests = Vec::new();

    // Only the SVSM TPM has additional default reference keys. Bind its
    // evidence into the primary SNP report as required by Trustee.
    if tee == "snp"
        && aa
            .get_additional_tees(ctx(), &Default::default())
            .await?
            .additional_tees
            .iter()
            .any(|t| t == "tpm")
    {
        let extra = aa
            .get_additional_evidence(
                ctx(),
                &GetAdditionalEvidenceRequest {
                    RuntimeData: report_data(&runtime),
                    ..Default::default()
                },
            )
            .await?
            .Evidence;
        let devices: Value = serde_json::from_slice(&extra)?;
        let tpm = devices.get("tpm").context("missing SVSM TPM evidence")?;
        requests.push(request("tpm", &serde_json::to_vec(tpm)?, &runtime));
        runtime = json!({"additional-evidence": STANDARD.encode(extra), "nonce": nonce});
    }
    let evidence = aa
        .get_evidence(
            ctx(),
            &GetEvidenceRequest {
                RuntimeData: report_data(&runtime),
                ..Default::default()
            },
        )
        .await
        .context("AA GetEvidence")?
        .Evidence;
    requests.insert(0, request(&tee, &evidence, &runtime));
    Ok(requests)
}

pub async fn collect(client: &Client, url: &str, socket: &str) -> Result<Map<String, Value>> {
    let requests = requests(&connect(socket).await?).await?;
    let api_key = std::env::var("TRUSTEE_API_KEY").ok();
    let authorize = |request: reqwest::RequestBuilder| match &api_key {
        Some(key) => request.bearer_auth(key),
        None => request,
    };
    let endpoint = format!("{url}/attestation-service");
    let response = authorize(client.post(format!("{endpoint}/attestation")))
        .json(&json!({
            "verification_requests": requests, "policy_ids": ["default"]
        }))
        .send()
        .await
        .context("contact Trustee AS")?;
    ensure!(
        response.status().is_success(),
        "Trustee attestation failed ({})",
        response.status()
    );
    let token = response.text().await?;
    // The configured Gateway is the trust anchor. Never follow a URL or
    // accept a public key supplied by the token itself.
    let cert = authorize(client.get(format!("{endpoint}/certificate")))
        .send()
        .await?;
    ensure!(
        cert.status().is_success(),
        "AS signer certificate unavailable ({})",
        cert.status()
    );
    let ear = verify_ear(token.trim(), &cert.bytes().await?)?;
    references(&ear, &requests)
}

fn verify_ear(token: &str, pem: &[u8]) -> Result<Value> {
    let cert = X509::from_pem(pem).context("invalid AS signer certificate")?;
    let now = Asn1Time::days_from_now(0)?;
    ensure!(
        cert.not_before() <= now && cert.not_after() > now,
        "AS signer certificate outside validity period"
    );
    let key = cert.public_key()?.ec_key()?;
    ensure!(
        key.group().curve_name() == Some(Nid::X9_62_PRIME256V1),
        "expected AS P-256 key"
    );
    let mut ctx = BigNumContext::new()?;
    let point =
        key.public_key()
            .to_bytes(key.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.leeway = 0;
    let ear = decode::<Value>(token, &DecodingKey::from_ec_der(&point), &validation)
        .context("invalid or expired AS signature")?;
    Ok(ear.claims)
}

fn references(ear: &Value, requests: &[Value]) -> Result<Map<String, Value>> {
    // The first appraisal may be non-affirming because RVPS is still empty.
    let mut refs = Map::new();
    for (i, req) in requests.iter().enumerate() {
        let tee = req["tee"].as_str().context("missing tee")?;
        let claims = &ear["submods"][format!("cpu{i}")]["ear.veraison.annotated-evidence"];
        ensure!(
            claims["runtime_data_claims"] == req["runtime_data"]["structured"],
            "missing or mismatched EAR runtime binding for {tee}"
        );
        let values = claims::extract(tee, claims)?;
        refs.extend(values.as_object().context("invalid references")?.clone());
    }
    Ok(refs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svsm_uses_only_tpm_claims_bound_to_the_second_request() -> Result<()> {
        let base = json!({"nonce":"fixture"});
        let primary = json!({"additional-evidence":"fixture","nonce":"fixture"});
        let requests = [
            request("snp", b"primary", &primary),
            request("tpm", b"extra", &base),
        ];
        let digest = "ab".repeat(32);
        let annotated = "ear.veraison.annotated-evidence";
        let mut ear = json!({"submods":{
            "cpu0":{(annotated):{"runtime_data_claims":primary, "snp":{}}},
            "cpu1":{(annotated):{"runtime_data_claims":base, "tpm":{
                "registrar_verified":true, "measurement.kernel.SHA-256":digest
            }}}
        }});
        let refs = references(&ear, &requests)?;
        assert_eq!(json!(refs), json!({"measurement.kernel.SHA-256":[digest]}));
        ear["submods"]["cpu1"][annotated]["runtime_data_claims"]["nonce"] = json!("other");
        assert!(references(&ear, &requests).is_err());
        Ok(())
    }
}
