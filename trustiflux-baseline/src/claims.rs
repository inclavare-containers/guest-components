// Copyright (c) 2026 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0

//! Project a Trustee EAR submodule onto the RVPS keys used by
//! attestation-service/src/token/ear_default_policy_cpu.rego.

use std::collections::BTreeMap;

use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

const INTEL_VENDOR: &str = "939a7233f79c4ca9940a0db3957f0607";
pub(super) const BOOT: [&str; 4] = ["grub", "shim", "kernel", "initrd"];

type References = BTreeMap<String, Vec<Value>>;

fn add(refs: &mut References, key: String, value: &Value) {
    let values = refs.entry(key).or_default();
    if !values.contains(value) {
        values.push(value.clone());
    }
}

fn lower_hex(value: &Value, len: usize) -> Result<&str> {
    let s = value.as_str().context("missing hex claim")?;
    ensure!(
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "expected {len} lowercase hex digits"
    );
    Ok(s)
}

/// Use only verifier claims, never guest-provided runtime_data_claims. Missing
/// logs leave the corresponding dimensions unappraised, e.g. on CSV v1.
pub fn extract(tee: &str, claims: &Value) -> Result<Value> {
    let c = claims
        .get(tee)
        .context("TEE missing from annotated evidence")?;
    let mut refs = References::new();
    match tee {
        "sgx" => {
            let header = &c["header"];
            let tcb = &c["tcb_verification"];
            let flags = lower_hex(&c["body"]["attributes.flags"], 16)?;
            ensure!(
                header["version"] == "0300"
                    && header["att_key_type"] == "0200"
                    && header["vendor_id"] == INTEL_VENDOR
                    && tcb["tcb_status_code"] == 0
                    && tcb["collateral_expired"] == false
                    && b"159d".contains(&flags.as_bytes()[1]),
                "SGX quote fails default hardware or configuration checks"
            );
            let mr = lower_hex(&c["body"]["mr_enclave"], 64)?;
            return Ok(json!({"sgx.mr_enclave": [mr]}));
        }
        "tdx" => {
            let quote = &c["quote"];
            let attributes = lower_hex(&quote["body"]["td_attributes"], 16)?;
            ensure!(
                quote["header"]["tee_type"] == "81000000"
                    && quote["header"]["vendor_id"] == INTEL_VENDOR
                    && b"02468ace".contains(&attributes.as_bytes()[1]),
                "unexpected TDX quote header or DEBUG enabled"
            );
            let xfam = &quote["body"]["xfam"];
            lower_hex(xfam, 16).context("tdx.xfam")?;
            add(&mut refs, "tdx.xfam".into(), xfam);
            uefi_boot(c, "SHA-384", 96, &mut refs)?;
        }
        "csv" => {
            let profile = csv_profile(c)?;
            lower_hex(&c["measure"], 64).context("csv.measure")?;
            add(&mut refs, "csv.measurement".into(), &c["measure"]);
            add(&mut refs, "csv.profiles".into(), &profile);
            if c["version"] == "1" {
                eprintln!("CSV v1 has no authenticated UEFI or AAEL measurements");
                return Ok(serde_json::to_value(refs)?);
            }
            uefi_boot(c, "SM-3", 64, &mut refs)?;
        }
        "tpm" | "hygontpm" => {
            if c["registrar_verified"] != true {
                eprintln!("{tee} registrar not verified; hardware and files cannot be appraised");
                ensure!(
                    c.get("verified_aael").is_none(),
                    "unexpected unregistered TPM AAEL"
                );
            }
            // Hygon TPM boot logs are informational only.
            if tee == "tpm" {
                tpm_boot(c, &mut refs)?;
            }
        }
        // SNP, SYSTEM and other devices have no active default RVPS checks.
        _ => return Ok(json!({})),
    }
    files(tee, c, &mut refs)?;
    ensure!(!refs.is_empty(), "no usable {tee} measurements");
    Ok(serde_json::to_value(refs)?)
}

fn csv_profile(c: &Value) -> Result<Value> {
    ensure!(
        matches!(c["version"].as_str(), Some("1" | "2")),
        "invalid CSV version"
    );
    let policy = &c["policy"];
    ensure!(
        policy["nodbg"] == 1 && policy["noks"] == 1,
        "unsafe CSV policy"
    );
    for (keys, max) in [
        (
            &["es", "nosend", "domain", "csv", "csv3", "asid_reuse"][..],
            1,
        ),
        (&["hsk_version", "cek_version"][..], 15),
        (&["api_major", "api_minor"][..], 255),
    ] {
        for &key in keys {
            ensure!(
                policy[key].as_u64().is_some_and(|n| n <= max),
                "invalid CSV policy.{key}"
            );
        }
    }
    let serial = c["serial_number"].as_str().context("missing CSV serial")?;
    ensure!(!serial.trim().is_empty(), "empty CSV serial");
    // One object per identity and policy. Never merge fields across profiles.
    Ok(json!({
        "vm_id": lower_hex(&c["vm_id"], 32)?,
        "vm_version": lower_hex(&c["vm_version"], 32)?,
        "serial_number": serial,
        "cek_body_sha256": lower_hex(&c["cek_body_sha256"], 64)?,
        "user_pubkey_digest": lower_hex(&c["user_pubkey_digest"], 64)?,
        "policy": policy
    }))
}

fn uefi_boot(c: &Value, alg: &str, len: usize, refs: &mut References) -> Result<()> {
    let Some(events) = c.get("uefi_event_logs") else {
        eprintln!("no UEFI event log; skipping boot and command line measurements");
        return Ok(());
    };
    for event in events.as_array().context("invalid UEFI event log")? {
        let details = &event["details"];
        let mut record = |component: &str| -> Result<()> {
            // Check the platform's replayed bank. CSV CCEL reports SM3 even
            // when the RVPS key uses SM-3.
            let digest = &event["digests"][0];
            let matches_bank = digest["alg"] == alg || (alg == "SM-3" && digest["alg"] == "SM3");
            ensure!(
                matches!(event["index"].as_u64(), Some(1..=4)) && matches_bank,
                "{component} outside the replayed CCEL bank"
            );
            lower_hex(&digest["digest"], len).context("invalid CCEL digest")?;
            let key = format!("measurement.{component}.{alg}");
            add(refs, key.clone(), &digest["digest"]);
            // Rego parses boot components as single values. It accepts any
            // matching command line, including both GRUB variants in one log.
            ensure!(
                component == "kernel_cmdline" || refs[&key].len() == 1,
                "ambiguous UEFI {component}"
            );
            Ok(())
        };
        match event["type_name"].as_str() {
            Some("EV_EFI_BOOT_SERVICES_APPLICATION") => {
                for path in details["device_paths"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    for name in ["grub", "shim"] {
                        if path.contains(name) {
                            record(name)?;
                        }
                    }
                }
            }
            Some("EV_IPL") => {
                let text = details["string"].as_str().unwrap_or_default();
                if text.contains("Kernel") {
                    record("kernel")?;
                }
                if text.contains("Initrd") {
                    record("initrd")?;
                }
                if ["grub_cmd linux", "kernel_cmdline", "grub_kernel_cmdline"]
                    .iter()
                    .any(|prefix| text.starts_with(prefix))
                {
                    record("kernel_cmdline")?;
                }
            }
            _ => {}
        }
    }
    for name in BOOT.into_iter().chain(["kernel_cmdline"]) {
        if !refs.contains_key(&format!("measurement.{name}.{alg}")) {
            eprintln!("missing UEFI {name} measurement");
        }
    }
    Ok(())
}

fn tpm_boot(c: &Value, refs: &mut References) -> Result<()> {
    // The verifier currently replays only SHA-1 and SHA-256. Do not enroll
    // other banks just because their parsed values appear in the same EAR.
    let mut boot = false;
    let mut cmdline = false;
    for (alg, len) in [("SHA-1", 40), ("SHA-256", 64)] {
        for name in BOOT.into_iter().chain(["kernel_cmdline"]) {
            let key = format!("measurement.{name}.{alg}");
            if let Some(digest) = c.get(&key) {
                lower_hex(digest, len).context("invalid TPM digest")?;
                add(refs, key, digest);
            }
        }
        boot |= BOOT
            .iter()
            .all(|name| refs.contains_key(&format!("measurement.{name}.{alg}")));
        cmdline |= refs.contains_key(&format!("measurement.kernel_cmdline.{alg}"));
    }
    if !boot {
        eprintln!("no complete TPM boot measurements in a single replayed bank");
    }
    if !cmdline {
        eprintln!("missing TPM kernel command line measurement");
    }
    Ok(())
}

fn files(tee: &str, c: &Value, refs: &mut References) -> Result<()> {
    let required = format!("aael.{tee}.required_files");
    // Raw uefi_event_logs can contain AAEL entries without a verified payload.
    if let Some(verified) = c.get("verified_aael") {
        for event in verified.as_array().context("invalid verified_aael")? {
            let data = &event["details"]["data"];
            if data["domain"] != "file" {
                continue;
            }
            let path = data["operation"].as_str().context("missing file path")?;
            ensure!(
                !path.trim().is_empty() && !path.contains(char::is_control),
                "invalid file path"
            );
            let digest = &data["content"];
            let len = digest.as_str().context("missing file digest")?.len();
            ensure!(
                matches!(len, 40 | 64 | 96 | 128),
                "invalid file digest length"
            );
            lower_hex(digest, len).context("invalid file digest")?;
            add(refs, required.clone(), &data["operation"]);
            add(refs, format!("measurement.file.{path}"), digest);
        }
    }
    if !refs.contains_key(&required) {
        eprintln!("no verified {tee} file measurements; skipping {required}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, hash: &str) -> Value {
        json!({"details":{"data":{"domain":"file", "operation":path, "content":hash}}})
    }

    fn tdx() -> Value {
        json!({"tdx":{"quote":{
            "header":{"vendor_id":INTEL_VENDOR, "tee_type":"81000000"},
            "body":{"td_attributes":"0000001000000000", "xfam":"e742060000000000"}
        }}})
    }

    #[test]
    fn tdx_uses_the_first_ccel_digest_and_only_verified_files() {
        let mut claims = tdx();
        let boot = |kind: &str, details: Value, byte: &str| {
            json!({"index":2, "type_name":kind, "details":details,
                "digests":[{"alg":"SHA-384", "digest":byte.repeat(48)}, {"alg":"SHA-1"}]})
        };
        let app = "EV_EFI_BOOT_SERVICES_APPLICATION";
        claims["tdx"]["uefi_event_logs"] = json!([
            boot(
                app,
                json!({"device_paths":["HD", "File(grubx64.efi)"]}),
                "11"
            ),
            boot(app, json!({"device_paths":["File(shimx64.efi)"]}), "22"),
            boot("EV_IPL", json!({"string":"grub_linuxefi Kernel"}), "33"),
            boot("EV_IPL", json!({"string":"grub_linuxefi Initrd"}), "44"),
            boot("EV_IPL", json!({"string":"grub_cmd linux ..."}), "55"),
            boot("EV_IPL", json!({"string":"grub_kernel_cmdline ..."}), "66"),
            file("/unverified", &"aa".repeat(32))
        ]);
        let event = file("/etc/aa", &"77".repeat(32));
        claims["tdx"]["verified_aael"] = json!([
            event, event, file("/etc/aa", &"88".repeat(32)),
            {"details":{"data":{"domain":"other"}}}
        ]);
        assert_eq!(
            extract("tdx", &claims).unwrap(),
            json!({
                "tdx.xfam":["e742060000000000"],
                "measurement.grub.SHA-384":["11".repeat(48)],
                "measurement.shim.SHA-384":["22".repeat(48)],
                "measurement.kernel.SHA-384":["33".repeat(48)],
                "measurement.initrd.SHA-384":["44".repeat(48)],
                "measurement.kernel_cmdline.SHA-384":["55".repeat(48), "66".repeat(48)],
                "aael.tdx.required_files":["/etc/aa"],
                "measurement.file./etc/aa":["77".repeat(32), "88".repeat(32)]
            })
        );
        claims["tdx"]["uefi_event_logs"][0]["index"] = json!(9);
        assert!(extract("tdx", &claims).is_err());
    }

    #[test]
    fn csv_enrolls_one_whole_profile_and_only_v2_logs() {
        let profile = json!({
            "vm_id":"00".repeat(16), "vm_version":"00".repeat(16), "serial_number":"test",
            "user_pubkey_digest":"00".repeat(32), "cek_body_sha256":"12".repeat(32),
            "policy":{"nodbg":1, "noks":1, "es":0, "nosend":1, "domain":0, "csv":0,
                "csv3":1, "asid_reuse":0, "hsk_version":1, "cek_version":2, "api_major":0, "api_minor":3}
        });
        let mut claims = json!({"csv":profile});
        let measure = "34".repeat(32);
        claims["csv"]["version"] = json!("1");
        claims["csv"]["measure"] = json!(measure);
        assert_eq!(
            extract("csv", &claims).unwrap(),
            json!({
                "csv.profiles":[profile], "csv.measurement":[measure]
            })
        );
        claims["csv"]["version"] = json!("2");
        claims["csv"]["uefi_event_logs"] = json!([{
            "index":3, "type_name":"EV_IPL", "details":{"string":"kernel_cmdline ..."},
            "digests":[{"alg":"SM3", "digest":"56".repeat(32)}]
        }]);
        claims["csv"]["verified_aael"] = json!([file("/bin/aa", &measure)]);
        let refs = extract("csv", &claims).unwrap();
        assert_eq!(
            refs["measurement.kernel_cmdline.SM-3"],
            json!(["56".repeat(32)])
        );
        assert!(refs.get("measurement.kernel_cmdline.SM3").is_none());
        assert_eq!(refs["aael.csv.required_files"], json!(["/bin/aa"]));
        claims["csv"]["uefi_event_logs"][0]["digests"][0]["alg"] = json!("SM-3");
        assert_eq!(extract("csv", &claims).unwrap(), refs);
        claims["csv"]["uefi_event_logs"][0]["digests"][0]["alg"] = json!("SHA-256");
        assert!(extract("csv", &claims).is_err());
        claims["csv"]["uefi_event_logs"][0]["digests"][0]["alg"] = json!("SM3");
        claims["csv"]["policy"]["noks"] = json!(0);
        assert!(extract("csv", &claims).is_err());
        claims["csv"]["policy"]["noks"] = json!(1);
        claims["csv"]["cek_body_sha256"] = Value::Null;
        assert!(extract("csv", &claims).is_err());
    }

    #[test]
    fn only_tpm_uses_replayed_flat_boot_claims() {
        let mut claims = json!({"tpm":{
            "measurement.kernel.SHA-1":"ab".repeat(20),
            "measurement.kernel_cmdline.SHA-256":"cd".repeat(32),
            "measurement.grub.SHA-384":"ee".repeat(48),
            "measurement.file./raw":"ff".repeat(32)
        }});
        assert_eq!(
            extract("tpm", &claims).unwrap(),
            json!({
                "measurement.kernel.SHA-1":["ab".repeat(20)],
                "measurement.kernel_cmdline.SHA-256":["cd".repeat(32)]
            })
        );
        claims["tpm"]["registrar_verified"] = json!(true);
        claims["tpm"]["verified_aael"] = json!([file("/bin/aa", &"aa".repeat(32))]);
        let refs = extract("tpm", &claims).unwrap();
        assert_eq!(refs["aael.tpm.required_files"], json!(["/bin/aa"]));
        claims["hygontpm"] = claims["tpm"].clone();
        assert_eq!(
            extract("hygontpm", &claims).unwrap(),
            json!({
                "aael.hygontpm.required_files":["/bin/aa"], "measurement.file./bin/aa":["aa".repeat(32)]
            })
        );
        claims["hygontpm"]["verified_aael"] = json!([file("/bin/aa", "")]);
        assert!(extract("hygontpm", &claims).is_err());
    }

    #[test]
    fn sgx_requires_appraisable_quote_and_only_enrolls_mrenclave() {
        let mr = "3c".repeat(32);
        let mut claims = json!({"sgx":{
            "header":{"version":"0300", "att_key_type":"0200", "vendor_id":INTEL_VENDOR},
            "body":{"attributes.flags":"0500000000000000", "mr_enclave":mr},
            "tcb_verification":{"tcb_status_code":0, "collateral_expired":false}
        }});
        assert_eq!(
            extract("sgx", &claims).unwrap(),
            json!({"sgx.mr_enclave":[mr]})
        );
        for flags in ["0000000000000000", "0700000000000000"] {
            claims["sgx"]["body"]["attributes.flags"] = json!(flags);
            assert!(extract("sgx", &claims).is_err());
        }
    }

    #[test]
    fn no_references_for_software_snp_or_unrelated_devices() {
        for tee in ["system", "snp", "nvidia"] {
            let claims = json!({(tee): {"measurement.kernel.SHA-256":"ff".repeat(32)}});
            assert_eq!(extract(tee, &claims).unwrap(), json!({}));
            assert!(extract("tdx", &claims).is_err());
        }
    }
}
