// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use axum::{
    extract::State,
    http::HeaderMap,
    routing::{get, post},
    Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use openssl::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::X509,
};
use protos::ttrpc::aa::{
    attestation_agent::{
        GetEvidenceRequest, GetEvidenceResponse, GetTeeTypeRequest, GetTeeTypeResponse,
    },
    attestation_agent_ttrpc::{create_attestation_agent_service, AttestationAgentService},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use ttrpc::asynchronous::{Server, TtrpcContext};

fn options(url: Option<&str>) -> Options {
    Options {
        trustee_url: url.map(String::from),
        attestation_sock: String::new(),
        config_file: PathBuf::new(),
        token_file: PathBuf::new(),
    }
}

#[test]
fn aa_url_and_transport() -> Result<()> {
    let mut opt = options(None);
    opt.config_file = PathBuf::from("../dist/rpm/attestation-agent.toml");
    assert_eq!(gateway_url(&opt)?, "http://127.0.0.1:8081/api");
    opt.trustee_url = Some("https://gateway.example/api/".into());
    assert_eq!(gateway_url(&opt)?, "https://gateway.example/api");
    for url in [
        "http://gateway.example/api",
        "https://user@gateway.example/api",
        "https://gateway.example/api?bad=1",
        "file:///etc/hosts",
    ] {
        assert!(gateway_url(&options(Some(url))).is_err());
    }
    Ok(())
}

struct Fixture {
    signer: EncodingKey,
    cert: Vec<u8>,
    calls: AtomicUsize,
    writes: AtomicUsize,
    values: Mutex<serde_json::Map<String, Value>>,
}

impl Fixture {
    fn new() -> Result<Self> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let mut cert = X509::builder()?;
        cert.set_pubkey(&key)?;
        cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
        cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
        cert.sign(&key, MessageDigest::sha256())?;
        Ok(Self {
            signer: EncodingKey::from_ec_der(&key.private_key_to_pkcs8()?),
            cert: cert.build().to_pem()?,
            calls: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            values: Mutex::default(),
        })
    }
}

#[async_trait::async_trait]
impl AttestationAgentService for Fixture {
    async fn get_tee_type(
        &self,
        _: &TtrpcContext,
        _: GetTeeTypeRequest,
    ) -> ttrpc::Result<GetTeeTypeResponse> {
        Ok(GetTeeTypeResponse {
            tee: "csv".into(),
            ..Default::default()
        })
    }

    async fn get_evidence(
        &self,
        _: &TtrpcContext,
        req: GetEvidenceRequest,
    ) -> ttrpc::Result<GetEvidenceResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(GetEvidenceResponse {
            Evidence: req.RuntimeData,
            ..Default::default()
        })
    }
}

async fn attest(State(f): State<Arc<Fixture>>, body: String) -> String {
    let body: Value = serde_json::from_str(&body).unwrap();
    let req = &body["verification_requests"][0];
    assert_eq!(req["tee"], "csv");
    let runtime = &req["runtime_data"]["structured"];
    let expected = Sha384::digest(runtime.to_string());
    assert_eq!(URL_SAFE_NO_PAD.encode(expected), req["evidence"]);
    let call = f.calls.load(Ordering::SeqCst);
    let claims = json!({
        "runtime_data_claims": if call == 4 { json!({"nonce":"stale"}) } else {runtime.clone()},
        "csv": {
            "version":"2", "vm_id":"ab".repeat(16), "vm_version":"cd".repeat(16),
            "serial_number":if call < 3 {"first"} else {"second"},
            "cek_body_sha256":"15".repeat(32), "user_pubkey_digest":"12".repeat(32),
            "policy":{"nodbg":1, "noks":1, "es":0, "nosend":0, "domain":0, "csv":1, "csv3":0,
                "asid_reuse":0, "hsk_version":0, "cek_version":0, "api_major":1, "api_minor":0},
            "measure":"34".repeat(32),
            "uefi_event_logs":[
                {"index":3, "type_name":"EV_IPL", "details":{"string":"grub_linuxefi Kernel"},
                 "digests":[{"alg":"SM3","digest":"56".repeat(32)}]},
                {"index":3, "type_name":"EV_IPL", "details":{"string":"grub_linuxefi Initrd"},
                 "digests":[{"alg":"SM3","digest":"78".repeat(32)}]}
            ]
        }
    });
    let expiry = if call == 5 {
        1
    } else {
        jsonwebtoken::get_current_timestamp() + 60
    };
    let ear = json!({"exp":expiry, "submods":{"cpu0":{"ear.veraison.annotated-evidence":claims}}});
    let mut token = encode(&Header::new(Algorithm::ES256), &ear, &f.signer).unwrap();
    if call == 6 {
        token.truncate(token.rfind('.').unwrap() + 1);
        token.push_str(&URL_SAFE_NO_PAD.encode([0u8; 64]));
    }
    token
}

async fn query(State(f): State<Arc<Fixture>>, headers: HeaderMap) -> String {
    assert_eq!(headers["authorization"], "Bearer fixture");
    serde_json::to_string(&*f.values.lock().unwrap()).unwrap()
}

async fn register(State(f): State<Arc<Fixture>>, headers: HeaderMap, body: String) {
    assert_eq!(headers["authorization"], "Bearer fixture");
    let body: Value = serde_json::from_str(&body).unwrap();
    let msg: Value = serde_json::from_str(body["message"].as_str().unwrap()).unwrap();
    assert_eq!(msg["type"], "sample");
    let bytes = STANDARD.decode(msg["payload"].as_str().unwrap()).unwrap();
    let updates: serde_json::Map<String, Value> = serde_json::from_slice(&bytes).unwrap();
    assert!(!updates.contains_key("unrelated"));
    if f.writes.fetch_add(1, Ordering::SeqCst) == 1 {
        assert_eq!(updates.len(), 1);
        assert!(updates.contains_key("csv.profiles"));
    }
    f.values.lock().unwrap().extend(updates);
}

#[tokio::test]
async fn enroll_once_per_sample_preserves_complete_profiles_and_rejects_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let socket = format!("unix://{}/aa.sock", dir.path().display());
    let f = Arc::new(Fixture::new()?);
    f.values.lock().unwrap().extend([
        ("unrelated".into(), json!({"keep":true})),
        ("measurement.kernel.SM3".into(), json!(["11".repeat(32)])),
        ("measurement.kernel.SM-3".into(), json!(["22".repeat(32)])),
    ]);
    let mut aa = Server::new()
        .bind(&socket)?
        .register_service(create_attestation_agent_service(f.clone()));
    aa.start().await?;
    let router = Router::new()
        .route("/api/attestation-service/attestation", post(attest))
        .route(
            "/api/attestation-service/certificate",
            get(|State(f): State<Arc<Fixture>>| async move { f.cert.clone() }),
        )
        .route("/api/rvps/query", get(query))
        .route("/api/rvps/register", post(register))
        .with_state(f.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/api", listener.local_addr()?);
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let path = dir.path().join("token");
    fs::write(&path, "fixture\n")?;
    for (n, writes) in [1, 1, 2, 2, 2, 2].into_iter().enumerate() {
        let mut opt = options(Some(&url));
        opt.attestation_sock.clone_from(&socket);
        opt.token_file.clone_from(&path);
        let result = run(opt).await;
        if n == 3 {
            assert!(result.unwrap_err().to_string().contains("runtime binding"));
        } else if n > 3 {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("invalid or expired"));
        } else {
            result?;
        }
        assert_eq!(f.calls.load(Ordering::SeqCst), n + 1);
        assert_eq!(f.writes.load(Ordering::SeqCst), writes);
        let stored = f.values.lock().unwrap();
        assert_eq!(stored["csv.measurement"], json!(["34".repeat(32)]));
        assert_eq!(
            stored["measurement.kernel.SM3"],
            json!(["11".repeat(32), "56".repeat(32)])
        );
        assert_eq!(stored["measurement.kernel.SM-3"], json!(["22".repeat(32)]));
        assert_eq!(stored["measurement.initrd.SM-3"], json!(["78".repeat(32)]));
        assert!(!stored.contains_key("measurement.initrd.SM3"));
        let profiles = stored["csv.profiles"].as_array().unwrap();
        assert_eq!(profiles.len(), writes);
        assert_eq!(profiles[0]["serial_number"], "first");
        if writes == 2 {
            assert_eq!(profiles[1]["serial_number"], "second");
        }
    }
    server.abort();
    aa.shutdown().await?;
    Ok(())
}
