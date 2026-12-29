// SPDX-License-Identifier: Apache-2.0

use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
};

use super::KbsClient;
use crate::{token_provider::TestTokenProvider, KbsClientBuilder, KbsClientCapabilities};

const HOST: &str = "http://kbs.test";
const INFO: &str = r#"{"instance_id":"test-instance","ip":"192.0.2.1"}"#;

// Exercise both get_resource implementations without touching AA's runtime file.
async fn check_resource_headers<T>(mut client: KbsClient<T>)
where
    KbsClient<T>: KbsClientCapabilities,
{
    let dir = tempfile::tempdir().unwrap();
    client.instance_info_path = dir.path().join("instance_info.json");
    let socket = dir.path().join("kbs.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    client.http_client = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(socket)
        .build()
        .unwrap();

    let resource = "kbs:///default/key/example";
    for (uri, file, expected) in [
        (resource, None, None),
        (resource, Some(INFO), Some(INFO)),
        ("kbs+sample:///example", Some(INFO), None),
        (resource, Some("invalid"), None),
        (resource, Some("{\n}"), None),
    ] {
        if let Some(contents) = file {
            std::fs::write(&client.instance_info_path, contents).unwrap();
        }

        let serve = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut lines = BufReader::new(&mut stream).lines();
            assert!(lines
                .next_line()
                .await
                .unwrap()
                .unwrap()
                .starts_with("GET "));
            let mut values = Vec::new();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.is_empty() {
                    break;
                }
                let (name, value) = line.split_once(':').unwrap();
                if name.eq_ignore_ascii_case("AAInstanceInfo") {
                    values.push(value.trim().to_string());
                }
            }
            assert_eq!(values, expected.into_iter().collect::<Vec<_>>());
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                               Content-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await
                .unwrap();
            Ok::<(), crate::Error>(())
        };
        let (response, ()) =
            tokio::try_join!(client.get_resource(uri.try_into().unwrap()), serve).unwrap();
        assert_eq!(response, b"ok");
    }
}

#[cfg(feature = "background_check")]
#[tokio::test]
async fn rcar_resource_instance_info() {
    use crate::{evidence_provider::MockedEvidenceProvider, token_provider::TokenProvider};

    let (token, _) = TestTokenProvider::default().get_token().await.unwrap();
    let client =
        KbsClientBuilder::with_evidence_provider(Box::<MockedEvidenceProvider>::default(), HOST)
            .set_token(&token.content)
            .build()
            .unwrap();
    check_resource_headers(client).await;
}

#[cfg(feature = "passport")]
#[tokio::test]
async fn token_resource_instance_info() {
    let client = KbsClientBuilder::with_token_provider(Box::<TestTokenProvider>::default(), HOST)
        .build()
        .unwrap();
    check_resource_headers(client).await;
}
