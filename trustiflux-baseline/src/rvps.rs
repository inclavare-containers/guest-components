// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::Client;
use serde_json::{json, Map, Value};

type References = Map<String, Value>;

async fn query(client: &Client, url: &str, token: &str) -> Result<References> {
    let response = client
        .get(format!("{url}/rvps/query"))
        .bearer_auth(token)
        .send()
        .await
        .context("contact RVPS")?;
    ensure!(
        response.status().is_success(),
        "RVPS query failed ({})",
        response.status()
    );
    response.json().await.context("invalid RVPS query response")
}

// Sample registration replaces structured arrays. Preserve complete profiles,
// including pre-existing fields, and send only keys with new values.
fn changes(current: &References, observed: References) -> Result<References> {
    let mut changes = Map::new();
    for (key, values) in observed {
        let mut merged = match current.get(&key) {
            None => Vec::new(),
            Some(Value::Array(old)) => old.clone(),
            Some(_) => anyhow::bail!("expected an RVPS array for {key}"),
        };
        ensure!(
            merged.iter().all(|v| if key == "csv.profiles" {
                v.is_object()
            } else {
                v.is_string()
            }),
            "unexpected RVPS values for {key}"
        );
        let previous = merged.len();
        for value in values.as_array().context("expected a reference array")? {
            if !merged.contains(value) {
                merged.push(value.clone());
            }
        }
        if merged.len() > previous {
            changes.insert(key, Value::Array(merged));
        }
    }
    Ok(changes)
}

pub async fn enroll(client: &Client, url: &str, token: &str, observed: References) -> Result<()> {
    let current = query(client, url, token).await?;
    let count = observed.len();
    let updates = changes(&current, observed)?;
    if updates.is_empty() {
        println!("All {count} reference keys already enrolled");
        return Ok(());
    }

    let message = json!({
        "version": "0.1.0", "type": "sample",
        "payload": STANDARD.encode(serde_json::to_vec(&updates)?)
    });
    let response = client
        .post(format!("{url}/rvps/register"))
        .bearer_auth(token)
        .json(&json!({"message": message.to_string()}))
        .send()
        .await
        .context("register RVPS values")?;
    ensure!(
        response.status().is_success(),
        "RVPS registration failed ({})",
        response.status()
    );

    let stored = query(client, url, token).await?;
    let changed = updates.len();
    ensure!(
        changes(&stored, updates)?.is_empty(),
        "RVPS read-back missing expected values"
    );
    println!("Updated {changed} of {count} reference keys and verified storage");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_only_new_values_and_preserve_unknown_keys() -> Result<()> {
        let current = json!({
            "measurement.file./app": ["old"],
            "aael.tpm.required_files": ["/app"],
            "external": {"unrelated": true}
        });
        let observed = json!({
            "measurement.file./app": ["old", "new", "new"],
            "aael.tpm.required_files": ["/app"]
        });
        let updates = changes(
            current.as_object().unwrap(),
            serde_json::from_value(observed)?,
        )?;
        assert_eq!(
            json!(updates),
            json!({"measurement.file./app":["old","new"]})
        );
        Ok(())
    }

    #[test]
    fn refuse_to_replace_unexpected_rvps_types() {
        for existing in [json!("old"), json!([{}]), json!(null)] {
            let current = json!({"tdx.xfam":existing});
            let observed = json!({"tdx.xfam":["new"]});
            assert!(changes(
                current.as_object().unwrap(),
                serde_json::from_value(observed).unwrap()
            )
            .is_err());
        }
    }
}
