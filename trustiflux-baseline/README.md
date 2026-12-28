# Trustiflux baseline enrollment

Use this optional RPM **only during trusted provisioning** of a known-good
guest. It takes one AA GetEvidence sample, submits it to Trustee's REST
Attestation Service (AS), and registers the default policy's reference
values in RVPS. There is no polling or automatic learning after deployment.

## Provisioning

1. Install `trustiflux-baseline` and its matching `attestation-agent` RPM.
   Configure the Trustee Gateway base URL including `/api`. Both services
   read `TRUSTEE_URL` from the optional `/etc/trustiflux/trustee.env`.
   Alternatively use `[aa_instance.heartbeat].trustee_url` in
   `/etc/trustiflux/attestation-agent.toml`. The tool falls back to
   `[token_configs.kbs].url` when it points at the same Gateway.
   Environment variables override the TOML file. A variable set only inside
   one systemd unit is private to that unit.

   ```ini
   TRUSTEE_URL=https://trustee.example.org/api
   ```

2. Configure system CA trust for the Gateway. Only numeric loopback addresses
   allow HTTP. The optional AA `TRUSTEE_API_KEY` applies to attestation only.
   The Gateway must expose the REST AS with the default EAR policy, its
   ES256 signer certificate at `/api/attestation-service/certificate`,
   and the KBS-backed RVPS query and register APIs against the same RVPS.
   An AS using an ephemeral key without a certificate cannot enroll values.
3. Start AA and finish all expected boot and file measurements. If another
   service extends AAEL, order enrollment after that service too. On TPM,
   arrange registrar verification before collecting evidence.
4. Provision a **short-lived** KBS management bearer token in
   `/run/trustiflux-baseline/token` (root-owned directory mode 0700, file
   mode 0600). Supply just the token, without a Bearer prefix. Never place
   the signing key, a permanent admin credential or this file in the image.
   The token authorizes writes. Possession can grant broader management
   rights, so restrict access to a provisioning window and isolate tenants.
5. Run the one-shot unit and remove the token immediately afterwards.

   ```sh
   systemctl daemon-reload
   systemctl start trustiflux-baseline.service
   journalctl -u trustiflux-baseline.service
   rm -f /run/trustiflux-baseline/token
   ```

For unattended provisioning, run `systemctl enable trustiflux-baseline`
in the image and supply the credential before the unit starts. Without it
systemd skips the unit. To enroll an approved change, provide a fresh
credential and start the unit again. Never enroll automatically on an
attestation failure. An authentic quote does not establish that a new
measurement is safe to approve.

## Default policy coverage

The AS checks the hardware evidence against fresh runtime data. The tool
verifies the EAR signature and expiration with the public certificate
retrieved directly from that Gateway, then checks the runtime binding.
It does not accept externally supplied tokens or keys from JWT headers.
A first appraisal may be non-affirming because RVPS is empty.

| Evidence | Reference keys when present |
| --- | --- |
| TDX | `tdx.xfam`, boot, command line, files |
| TPM (including SNP with SVSM TPM) | boot, command line, files |
| Hygon TPM | files |
| CSV | `csv.measurement`, `csv.profiles`, plus boot, command line and files for V2 |
| SGX | `sgx.mr_enclave` |
| Other platforms and devices | No active reference keys in the default EAR policy |

For CSV, Trustee supplies `measure`, the VM ID and version, serial number,
CEK body SHA-256, user public key digest and policy bits. No manual
certificate hashing or profile assembly is needed. The default policy
still requires `nodbg` and `noks` to be set.

Boot and command line keys are `measurement.<component>.<algorithm>`
for `shim`, `grub`, `kernel`, `initrd` and `kernel_cmdline`. Only verified
file events populate `aael.<tee>.required_files` and
`measurement.file.<path>`. Adding a path makes it mandatory for that TEE.
Missing measurements are reported and never synthesized. Successful
registration alone does not guarantee KBS release, especially for CSV V1
or guests without measured files.

For CSV V2, upgrade Trustee's active appraisal policy to accept both
`SM-3` and `SM3` before deploying this tool. An older policy that only
looks up `SM3` will miss newly enrolled `SM-3` values. Check any persisted
policy during the upgrade.

New CSV boot and command line keys use `SM-3`, for example
`measurement.kernel.SM-3`. If RVPS already has `measurement.kernel.SM3`,
the tool continues to use that key, even when both spellings exist.
This preserves separate CSV and Hygon TPM approvals in existing stores.
The tool makes this choice independently for each of the five components.
With only `SM-3` present, the two platforms share the same list for that
component. File paths and other reference keys are unchanged.

Unchanged values cause no write. New values retain earlier approvals.
A CSV profile is a complete identity and policy tuple, including the CEK
body hash computed by Trustee. Revoke old values separately when retiring
a baseline. Serialize writers per RVPS during provisioning. The API has
no compare-and-swap for structured arrays. A read-back checks that updated
keys contain the expected values but cannot prevent competing updates.

The installed AA must support the platform. This package does not change its
attester features.

### TPM file measurements

The AA 1.8.1 RPM measures files into PCR16. Trustee 1.11.2 only appraises
AA events in PCR17. With that combination, boot and command line enrollment
can succeed while file enrollment is skipped and the default KBS policy
denies access.

With [Trustee #263](https://github.com/openanolis/trustee/pull/263),
keep the existing AA configuration. The verifier accepts a single AAEL
register, PCR16 or PCR17.
PCR16 requires a signed PCR17 containing only zeros or only ones. Mixed
AAEL registers and failed replays cannot produce verified file events.
PCR16 is resettable at locality 0 on PC Client TPMs.

After upgrading Trustee, run the unit again during trusted provisioning
with the required files already measured. It adds missing
`aael.tpm.required_files` and `measurement.file.<path>` values and keeps
earlier approvals. The unit never enrolls raw events. TPM registration,
file measurements and the normal KBS checks still apply.

Run the tests with `cargo test --locked -p trustiflux-baseline`.
