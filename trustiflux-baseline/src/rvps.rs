// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::Client;
use serde_json::{json, Map, Value};

type References = Map<String, Value>;

// A shared RVPS can already have separate SM3 (CSV) and SM-3 (Hygon TPM)
// approvals. Select the CSV key once so the write and read-back agree.
fn select_csv_boot_keys(current: &References, observed: &mut References) {
    if !observed.contains_key("csv.profiles") {
        return;
    }
    for component in crate::claims::BOOT.into_iter().chain(["kernel_cmdline"]) {
        let legacy = format!("measurement.{component}.SM3");
        if current.contains_key(&legacy) {
            if let Some(values) = observed.remove(&format!("measurement.{component}.SM-3")) {
                observed.insert(legacy, values);
            }
        }
    }
}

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

pub async fn enroll(
    client: &Client,
    url: &str,
    token: &str,
    mut observed: References,
) -> Result<()> {
    let current = query(client, url, token).await?;
    select_csv_boot_keys(&current, &mut observed);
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
    fn csv_only_reuses_legacy_keys_for_the_five_boot_components() -> Result<()> {
        let components = ["shim", "grub", "kernel", "initrd", "kernel_cmdline"];
        let mut current = References::new();
        let mut observed = References::new();
        for name in components {
            current.insert(format!("measurement.{name}.SM3"), json!(["old"]));
            observed.insert(format!("measurement.{name}.SM-3"), json!(["new"]));
        }
        current.insert("measurement.file./etc/app.SM3".into(), json!(["old"]));
        observed.insert("measurement.file./etc/app.SM-3".into(), json!(["new"]));
        let original = observed.clone();
        select_csv_boot_keys(&current, &mut observed);
        assert_eq!(observed, original);

        observed.insert("csv.profiles".into(), json!([{}]));
        select_csv_boot_keys(&current, &mut observed);
        assert!(observed.contains_key("measurement.file./etc/app.SM-3"));
        assert!(!observed.contains_key("measurement.file./etc/app.SM3"));
        let updates = changes(&current, observed.clone())?;
        for name in components {
            assert_eq!(
                updates[&format!("measurement.{name}.SM3")],
                json!(["old", "new"])
            );
        }
        current.extend(updates);
        assert!(changes(&current, observed)?.is_empty());
        Ok(())
    }

    #[test]
    fn invalid_legacy_csv_refs_prevent_canonical_writes() -> Result<()> {
        let current = serde_json::from_value(json!({
            "measurement.kernel.SM3": null,
            "measurement.kernel.SM-3": ["new"]
        }))?;
        let mut observed = serde_json::from_value(json!({
            "csv.profiles": [{}],
            "measurement.kernel.SM-3": ["new"]
        }))?;
        select_csv_boot_keys(&current, &mut observed);
        assert!(changes(&current, observed).is_err());
        Ok(())
    }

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
