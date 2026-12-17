// SPDX-License-Identifier: Apache-2.0

//! In-process client for TDX workload-bound Trustee resources.
//!
//! The broker receives only a challenge, the public key and a resource path.
//! Each request owns its private key and KBS session, including concurrent
//! requests made through the same client.

use std::{path::PathBuf, time::Duration};

use anyhow::{anyhow, ensure, Context, Result};
use kbs_protocol::{
    client::{KBS_PREFIX, KBS_PROTOCOL_VERSION},
    TeeKeyPair,
};
use kbs_types::{Challenge, Request, Response, Tee};
use reqwest::{redirect::Policy, Certificate, Client, StatusCode, Url};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};
use zeroize::Zeroizing;

/// Version of the signed workload binding shared by SDK and broker.
pub const PROFILE: &str = "tdx-workload-v1";
/// Maximum size of one newline-delimited attestation reply in bytes.
pub const MAX_ATTESTATION: usize = 16 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CHALLENGE: usize = 16 * 1024;
const MAX_RESOURCE_JWE: usize = 16 * 1024 * 1024;

/// Immutable endpoint and trust configuration. No cookies or keys are cached.
pub struct WorkloadClient {
    endpoint: String,
    audience: String,
    socket: PathBuf,
    roots: Option<Vec<Certificate>>,
}

impl WorkloadClient {
    /// Use the KBS base URL, without the /kbs/v0 suffix. HTTPS uses the system
    /// verifier unless a PEM bundle is supplied, in which case only its roots
    /// are trusted. Literal http://127.0.0.1 is for same-host testing only.
    pub fn new(
        url: &str,
        audience: &str,
        socket: impl Into<PathBuf>,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self> {
        let base = Url::parse(url).map_err(|_| anyhow!("invalid KBS URL"))?;
        ensure!(
            base.has_host()
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none()
                && !url.contains(['\\', '@'])
                && !url.chars().any(char::is_whitespace),
            "invalid KBS URL"
        );
        // URL parsers may normalize alternative IPv4 spellings to loopback.
        let local = url.strip_prefix("http://").is_some_and(|s| {
            s.split(['/', ':']).next() == Some("127.0.0.1") && base.host_str() == Some("127.0.0.1")
        });
        ensure!(
            base.scheme() == "https" || (local && ca_pem.is_none()),
            "HTTPS required except for explicit http://127.0.0.1 without a CA"
        );
        ensure!(!audience.trim().is_empty(), "missing KBS audience");
        let roots = if let Some(pem) = ca_pem {
            let certs =
                Certificate::from_pem_bundle(pem).map_err(|_| anyhow!("invalid KBS CA bundle"))?;
            ensure!(!certs.is_empty(), "empty KBS CA bundle");
            Some(certs)
        } else {
            None
        };
        Ok(Self {
            endpoint: format!("{}/{KBS_PREFIX}", base.as_str().trim_end_matches('/')),
            audience: audience.into(),
            socket: socket.into(),
            roots,
        })
    }

    fn session_builder(&self) -> reqwest::ClientBuilder {
        let mut builder = Client::builder()
            .tls_backend_rustls()
            .cookie_store(true)
            .no_proxy()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .timeout(TIMEOUT);
        if let Some(roots) = &self.roots {
            builder = builder.tls_certs_only(roots.iter().cloned());
        }
        builder
    }

    /// Fetch one resource, specified as repo/type/tag. The result contains
    /// plaintext and is zeroized on drop. Never log the returned buffer.
    pub async fn get_resource(&self, resource: &str) -> Result<Zeroizing<Vec<u8>>> {
        let client = self
            .session_builder()
            .build()
            .map_err(|_| anyhow!("cannot create KBS session"))?;
        self.fetch(client, resource).await
    }

    async fn fetch(&self, client: Client, resource: &str) -> Result<Zeroizing<Vec<u8>>> {
        let path = format!("resource/{resource}");
        validate_resource(&path)?;
        let key = TeeKeyPair::new()?;
        let public = serde_json::to_value(key.export_pubkey()?)?;
        let request = Request {
            version: KBS_PROTOCOL_VERSION.into(),
            tee: Tee::Tdx,
            extra_params: json!({
                "supported-hash-algorithms": ["sha384"],
                "workload-profile": PROFILE,
            }),
        };
        let auth = client
            .post(format!("{}/auth", self.endpoint))
            .json(&request);
        let response = send(auth, "KBS auth").await?;
        ensure!(
            response
                .cookies()
                .any(|c| c.name() == "kbs-session-id" && !c.value().is_empty()),
            "missing KBS session cookie"
        );
        let challenge: Challenge = serde_json::from_slice(&body(response, MAX_CHALLENGE).await?)
            .map_err(|_| anyhow!("invalid KBS challenge"))?;
        ensure!(
            challenge.extra_params["workload-profile"] == PROFILE,
            "KBS did not negotiate the workload profile"
        );
        ensure!(!challenge.nonce.is_empty(), "missing KBS nonce");
        if let Some(selected) = challenge.extra_params.get("selected-hash-algorithm") {
            ensure!(selected == "sha384", "unsupported KBS hash algorithm");
        }
        let request = json!({
            "nonce": challenge.nonce,
            "tee-pubkey": public,
            "resource": path,
        });
        let attestation = timeout(TIMEOUT, self.broker_request(&request))
            .await
            .context("workload broker timeout")??;
        validate_attestation(&attestation, &request, &self.audience)?;

        // The EAR stays in KBS. Reject a server that negotiated this profile
        // but then switched back to a portable token response.
        let attest = client
            .post(format!("{}/attest", self.endpoint))
            .json(&attestation);
        let response = send(attest, "KBS attest").await?;
        let ack = body(response, MAX_CHALLENGE).await?;
        validate_ack(&ack)?;
        let get = client.get(format!("{}/{path}", self.endpoint));
        let response = send(get, "KBS resource").await?;
        let encrypted = body(response, MAX_RESOURCE_JWE).await?;
        decrypt(&key, &encrypted)
    }

    async fn broker_request(&self, request: &Value) -> Result<Value> {
        let mut stream = UnixStream::connect(&self.socket)
            .await
            .context("cannot connect to workload broker")?;
        let mut message = serde_json::to_vec(request)?;
        message.push(b'\n');
        stream
            .write_all(&message)
            .await
            .context("broker write failed")?;
        let mut reply = Vec::new();
        BufReader::new(stream.take(MAX_ATTESTATION as u64 + 1))
            .read_until(b'\n', &mut reply)
            .await
            .context("broker read failed")?;
        ensure!(
            reply.len() <= MAX_ATTESTATION && reply.last() == Some(&b'\n'),
            "missing or oversized workload attestation"
        );
        serde_json::from_slice(&reply).map_err(|_| anyhow!("invalid broker reply"))
    }
}

/// Validate the canonical KBS policy path used by both SDK and broker.
pub fn validate_resource(resource: &str) -> Result<()> {
    let path = resource
        .strip_prefix("resource/")
        .context("invalid resource plugin")?;
    ensure!(
        path.split('/').count() == 3
            && path.split('/').all(|part| {
                !part.is_empty()
                    && !part.starts_with('.')
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            }),
        "expected a resource in repo/type/tag form"
    );
    Ok(())
}

fn validate_ack(body: &[u8]) -> Result<()> {
    ensure!(
        serde_json::from_slice::<Value>(body).ok() == Some(json!({})),
        "expected an empty workload acknowledgement"
    );
    Ok(())
}

fn validate_attestation(reply: &Value, request: &Value, audience: &str) -> Result<()> {
    let runtime = &reply["runtime-data"];
    let workload = &runtime["workload"];
    let evidence = &reply["tee-evidence"];
    ensure!(
        runtime["nonce"] == request["nonce"]
            && runtime["tee-pubkey"] == request["tee-pubkey"]
            && workload["resource"] == request["resource"]
            && workload["profile"] == PROFILE
            && workload["audience"] == audience
            && runtime["workload-signature"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
            && evidence["primary_evidence"].is_object()
            && evidence["additional_evidence"] == "",
        "missing or mismatched workload binding"
    );
    Ok(())
}

async fn send(request: reqwest::RequestBuilder, stage: &str) -> Result<reqwest::Response> {
    let response = request
        .send()
        .await
        .map_err(|_| anyhow!("{stage} request failed"))?;
    let status = response.status();
    ensure!(status == StatusCode::OK, "{stage} failed (HTTP {status})");
    Ok(response)
}

async fn body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow!("KBS read failed"))?
    {
        ensure!(chunk.len() <= limit - data.len(), "oversized KBS response");
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn decrypt(key: &TeeKeyPair, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // Never fall back to a plaintext plugin response, even on HTTP 200.
    let jwe: Response = serde_json::from_slice(body).map_err(|_| anyhow!("expected KBS JWE"))?;
    let epk = jwe
        .protected
        .other_fields
        .get("epk")
        .context("missing JWE ephemeral key")?;
    ensure!(
        jwe.protected.alg == "ECDH-ES+A256KW"
            && jwe.protected.enc == "A256GCM"
            && epk["kty"] == "EC"
            && epk["crv"] == "P-256"
            && jwe.aad.is_none()
            && jwe.encrypted_key.len() == 40
            && jwe.iv.len() == 12
            && jwe.tag.len() == 16,
        "invalid workload JWE"
    );
    key.decrypt_response(jwe)
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("workload JWE decryption failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    // Exercise the real HTTP client and cookie jar over a temporary Unix socket.
    async fn exchange(kbs: &UnixListener, route: &str, response: &str, payload: &str) -> Value {
        let (stream, _) = kbs.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim(), format!("{route} HTTP/1.1"));
        let mut length = 0;
        let mut cookie = false;
        loop {
            line.clear();
            stream.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.trim().split_once(':').unwrap();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap(),
                "cookie" => {
                    assert!(value.trim() == "kbs-session-id=fixture");
                    cookie = true;
                }
                "attestation" | "authorization" => panic!("unexpected bearer credentials"),
                _ => {}
            }
        }
        assert_eq!(cookie, !route.ends_with("/auth"));
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        let reply = format!(
            "HTTP/1.1 {response}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        }
    }

    #[tokio::test]
    async fn rcar_uses_broker_binding_and_session_cookie_but_rejects_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let kbs_path = dir.path().join("kbs");
        let broker_path = dir.path().join("broker");
        let kbs = UnixListener::bind(&kbs_path).unwrap();
        let broker = UnixListener::bind(&broker_path).unwrap();
        let sdk = WorkloadClient::new("http://127.0.0.1", "aud", broker_path, None).unwrap();
        let http = sdk.session_builder().unix_socket(kbs_path).build().unwrap();
        let server = async {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let challenge = json!({
                "nonce": STANDARD.encode([0; 32]),
                "extra-params":{"workload-profile": PROFILE}
            });
            let auth = exchange(
                &kbs,
                "POST /kbs/v0/auth",
                "200 OK\r\nSet-Cookie: kbs-session-id=fixture",
                &challenge.to_string(),
            )
            .await;
            assert_eq!(auth["tee"], "tdx");
            assert_eq!(auth["version"], "0.4.0");
            assert_eq!(auth["extra-params"]["workload-profile"], PROFILE);
            let (mut peer, _) = broker.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut peer)
                .read_line(&mut line)
                .await
                .unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req.as_object().unwrap().len(), 3);
            assert_eq!(req["nonce"], challenge["nonce"]);
            assert_eq!(req["resource"], "resource/demo/key/a");
            let key = &req["tee-pubkey"];
            assert_eq!(key["crv"], "P-256");
            assert_eq!(key["alg"], "ECDH-ES+A256KW");
            assert_eq!(key["kty"], "EC");
            assert!(key.get("d").is_none());
            let reply = json!({
                "runtime-data": {
                    "nonce":req["nonce"], "tee-pubkey":key, "workload-signature":"fixture",
                    "workload": {"resource":req["resource"], "profile":PROFILE, "audience":"aud",
                        "id":"A", "instance":"1-2", "uid":2001, "exe_sha256":"a".repeat(64)}
                },
                "tee-evidence":{"primary_evidence":{"quote":"fixture"}, "additional_evidence":""}
            });
            peer.write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
            let attest = exchange(&kbs, "POST /kbs/v0/attest", "200 OK", "{}").await;
            assert_eq!(attest, reply);
            exchange(
                &kbs,
                "GET /kbs/v0/resource/demo/key/a",
                "200 OK",
                "plaintext",
            )
            .await;
        };
        let (result, _) = timeout(Duration::from_secs(5), async {
            tokio::join!(sdk.fetch(http, "demo/key/a"), server)
        })
        .await
        .unwrap();
        assert_eq!(result.err().unwrap().to_string(), "expected KBS JWE");
    }

    #[test]
    fn reject_portable_credentials_in_workload_ack() {
        assert!(validate_ack(b"{}").is_ok());
        for body in [r#"{"token":"unexpected"}"#, "[]", "null", ""] {
            assert!(validate_ack(body.as_bytes()).is_err());
        }
    }

    #[tokio::test]
    async fn reject_legacy_or_redirected_auth_before_contacting_broker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kbs");
        let kbs = UnixListener::bind(&path).unwrap();
        let sdk = WorkloadClient::new("http://127.0.0.1", "aud", dir.path().join("absent"), None)
            .unwrap();
        for (status, expected) in [
            (
                "200 OK\r\nSet-Cookie: kbs-session-id=fixture",
                "KBS did not negotiate",
            ),
            ("200 OK", "missing KBS session cookie"),
            ("302 Found\r\nLocation: /other", "KBS auth failed (HTTP 302"),
        ] {
            let http = sdk
                .session_builder()
                .unix_socket(path.clone())
                .build()
                .unwrap();
            let server = exchange(
                &kbs,
                "POST /kbs/v0/auth",
                status,
                r#"{"nonce":"n","extra-params":""}"#,
            );
            let (result, _) = timeout(Duration::from_secs(5), async {
                tokio::join!(sdk.fetch(http, "demo/key/a"), server)
            })
            .await
            .unwrap();
            assert!(result.err().unwrap().to_string().starts_with(expected));
        }
    }

    #[test]
    fn only_explicit_loopback_allows_http() {
        let client = |url: &str| WorkloadClient::new(url, "aud", "/run/broker.sock", None);
        assert_eq!(
            client("https://trustee.example/api/").unwrap().endpoint,
            "https://trustee.example/api/kbs/v0"
        );
        assert!(client("http://127.0.0.1:8090").is_ok());
        for url in [
            "http://trustee.example",
            "http://127.0.0.1.example",
            "http://localhost",
            "http://127.1",
            "http://2130706433",
            "https://user@trustee.example",
            "https://trustee.example?a=b",
            "https://trustee.example/#test",
            "file:///tmp",
        ] {
            assert!(client(url).is_err());
        }
        assert!(WorkloadClient::new("https://trustee.example", "aud", "s", Some(b"")).is_err());
        assert!(WorkloadClient::new("http://127.0.0.1", "aud", "s", Some(b"")).is_err());
    }

    #[test]
    fn resource_is_one_unambiguous_plugin_path() {
        assert!(validate_resource("resource/tenant-a/key/app_1.v2").is_ok());
        for path in [
            "demo/key/a",
            "other/demo/key/a",
            "/resource/demo/key/a",
            "resource/demo//a",
            "resource/demo/key/a/b",
            "resource/demo/key/..",
            "resource/demo/key/.a",
            "resource/demo/key/a?b",
            "resource/demo/key/a#c",
            "resource/demo/key/a%2fb",
            "resource/demo/key/a\\b",
        ] {
            assert!(validate_resource(path).is_err());
        }
    }

    #[test]
    fn reject_broker_substitution_and_legacy_evidence() {
        let request = json!({
            "nonce": "n", "tee-pubkey": {"kty":"EC"}, "resource": "resource/demo/key/a",
        });
        let reply = json!({
            "runtime-data": {
                "nonce":"n", "tee-pubkey":{"kty":"EC"}, "workload-signature":"test",
                "workload": {
                    "resource":"resource/demo/key/a", "profile":PROFILE, "audience":"aud"
                }
            },
            "tee-evidence": {"primary_evidence":{}, "additional_evidence":""}
        });
        assert!(validate_attestation(&reply, &request, "aud").is_ok());
        for pointer in [
            "/runtime-data/nonce",
            "/runtime-data/tee-pubkey",
            "/runtime-data/workload/resource",
            "/runtime-data/workload/profile",
            "/runtime-data/workload/audience",
            "/tee-evidence/additional_evidence",
        ] {
            let mut changed = reply.clone();
            *changed.pointer_mut(pointer).unwrap() = json!("changed");
            assert!(validate_attestation(&changed, &request, "aud").is_err());
        }
        let mut unsigned = reply;
        unsigned["runtime-data"]["workload-signature"] = Value::Null;
        assert!(validate_attestation(&unsigned, &request, "aud").is_err());
    }

    #[test]
    fn plaintext_and_invalid_jwe_are_never_delivered() {
        let key = TeeKeyPair::new().unwrap();
        assert!(decrypt(&key, b"plaintext").is_err());
        assert!(decrypt(&key, br#"{"resource":"plaintext"}"#).is_err());
        let malformed = Response {
            protected: kbs_types::ProtectedHeader {
                alg: "ECDH-ES+A256KW".into(),
                enc: "A256GCM".into(),
                other_fields: json!({"epk":{"kty":"EC","crv":"P-256"}})
                    .as_object()
                    .unwrap()
                    .clone(),
            },
            encrypted_key: vec![],
            iv: vec![0; 12],
            tag: vec![0; 16],
            aad: None,
            ciphertext: vec![0; 1],
        };
        assert!(decrypt(&key, &serde_json::to_vec(&malformed).unwrap()).is_err());
    }
}
