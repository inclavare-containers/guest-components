# Workload-bound secrets in a shared TDX guest

Use this optional package when a payment service and a billing service run
in the same Linux TDX VM, but only the payment service may read
`resource/demo/key/a`. It requires a matching Trustee KBS with the
`tdx-workload-v1` profile and a CPU-only TDX Attestation Agent (AA).
The guest kernel, launcher, AA and workload broker are trusted.

| Caller | Guest UID | Workload ID | Expected access to the payment key |
| --- | --- | --- | --- |
| A, payment service | 21001 | `pay` | Allowed after platform and workload appraisal |
| B, billing service | 21002 | `billing` | Denied by KBS policy |
| C, unrelated process | Unregistered | Any | Denied locally |

Each request uses a new P-256 key pair inside the caller. The broker checks
the Unix socket sender and hashes the caller's executable. It asks AA for a
quote binding the KBS nonce, public key, workload and exact resource path.
The broker signs that quote with its enrolled Ed25519 key. KBS verifies the
signature, obtains a verified attestation result from the Attestation Service
(AS), checks the resource grant and encrypts the response for the caller.
Only the caller holds the private decryption key. The shared CDH daemon and
its `GetResource` API are outside this flow.

## 1. Set up the guest trust boundary

Complete these controls **before** starting untrusted workloads.

- Use an authenticated deployment manifest and a trusted launcher. Reserve one
  non-root guest UID per workload. Never reuse it for another tenant, a shell,
  a sidecar or an arbitrary subprocess. Check UID mappings across containers
  and user namespaces from the broker's PID and user namespaces.
- Protect the executable, interpreter, loader, shared libraries, plugins,
  configuration, arguments and environment. Block arbitrary execution under
  the approved UID, including `LD_PRELOAD` and writable library paths.
  The broker measures `/proc/<pid>/exe`. A script exposes its interpreter,
  and a CLI wrapper exposes the CLI. Neither identifies its invoker or the
  complete container. Use the in-process SDK in the application.
- Prevent cross-workload access to memory, debugging, core dumps, inherited
  or passed descriptors, shared volumes and privileged container management.
  Block credential changes, ptrace and capabilities that bypass these controls.
  Keep the AA socket, REST forwarding, raw TDX devices, TSM paths and ordinary
  CDH socket inaccessible to workloads. Expose only the broker socket to
  the approved client group. Do not proxy it through a shared process.
- Include the guest boot chain, launcher, broker, AA and enforcement policy in
  the platform integrity checks. A quote records a point in time. A compromised
  guest administrator or kernel can impersonate a process or read its memory.
  Use separate trust domains if these components are outside your trust model.

## 2. Build and install

Build the package separately on Linux using the repository toolchain. The
regular CDH Makefile and RPM targets do not install these binaries. A separate
Cargo invocation also keeps feature selection independent of other CDH builds.
Run the following from the repository root.

```sh
cargo test --locked -p cdh-workload
cargo build --locked --release -p cdh-workload --bins
```

Install the approved artifacts as root in the guest. Adjust the source paths
if using a custom Cargo target directory or an explicit target triple.

```sh
install -d -m 0700 /etc/cdh-workload
install -m 0755 target/release/cdh-workload-broker /usr/local/bin/
install -m 0755 target/release/cdh-workload-client /usr/local/bin/
```

## 3. Enroll the broker

Generate one Ed25519 signing key **inside the trusted guest** at enrollment.
Keep its unencrypted PKCS#8 PEM on protected storage with root-only access,
or provision it into protected memory at boot from a sealed store. Persist
the same identity across restarts. Do not bake a private key into an image,
clone it across guests or send it to KBS.

```sh
set -eu
umask 077
cd /etc/cdh-workload
test ! -e signing.pem
openssl genpkey -algorithm ED25519 -out signing.pem
chmod 0600 signing.pem
openssl pkey -in signing.pem -pubout -out broker-public.pem
```

Register only `broker-public.pem` through an authenticated provisioning
channel. Bind the approved public key to the intended guest, launcher and
deployment. Never accept a key supplied by the requesting workload. For a
rotation, drain outstanding requests, replace the private key and the KBS
pin together, restart all affected instances and retire the old key.

## 4. Configure the dedicated KBS

Use a separate KBS instance, resource repository and session store for this
profile. Keep the protected keys off every legacy resource path. All replicas
must have the same pin, audience, AS trust anchors and policy, with consistent
session state. A workload request consumes its session on authorization.
Start a new handshake for each retry.

Merge this section into the matching Trustee KBS configuration.

```toml
[workload]
audience = "pay-test"
broker_public_key = "/etc/trustee/broker-public.pem"
```

- Enable the built-in AS with EAR and TDX verification, configure a positive session
  timeout, authenticate management APIs and use HTTPS. Set
  `admin.insecure_api = false`, `attestation_token.insecure_key = false`,
  configure `attestation_token.trusted_certs_paths` for the EAR signing
  certificate and leave `attestation_token.extra_teekey_paths` and
  `attestation_token.trusted_jwk_sets` empty.
- Install Trustee's `policy/tdx_workload.rego` as the active resource policy.
  Replace its empty `grants` object with the approved entries. Keep the
  ordinary `allow` decision false. The payment example needs a single grant.

```rego
grants := {
    "resource/demo/key/a": {
        "id": "pay",
        "uid": 21001,
        "exe_sha256": "REPLACE_WITH_APPROVED_PAY_SHA256"
    }
}
```

Provision the resource using the authenticated management API. The sample
policy also requires an affirmative EAR under the default AS policy, TDX TCB
checks and approved boot and file measurements. Configure the AS reference
values and required files from the approved guest build. The process digest
does not replace these checks. Check the policy actually loaded by KBS,
especially when policy storage is persistent.

## 5. Start the broker

Copy [broker.toml](examples/broker.toml) to
`/etc/cdh-workload/broker.toml` with mode `0600`. Replace each placeholder
with the lowercase SHA-256 of the final, approved executable. Use the same
digest for the KBS grant. Account for any stripping or packaging step.
The template fails validation until the digests are set.

Create a dedicated access group with the configured GID (24000 here) and
assign it to A and B through the launcher. C needs no membership. The broker
creates `/run/cdh-workload/broker.sock` as `root:24000` with mode `0660`.
Use absolute paths with root-owned directories that deny group and other
writes. Avoid symlinks. Keep a single hard link to the private key. The AA
endpoint must be a root-owned Unix socket. Ensure the broker can read the
callers' procfs entries across UIDs under your kernel and security policy.

The [systemd unit](examples/cdh-workload-broker.service) assumes the RPM
`attestation-agent.service` and its ttRPC socket. Adjust the unit name
and AA path together for other installations. As root in the guest, run
these commands from the repository root.

```sh
install -m 0644 confidential-data-hub/workload/examples/cdh-workload-broker.service \
  /etc/systemd/system/cdh-workload-broker.service
systemctl daemon-reload
systemctl enable --now cdh-workload-broker.service
systemctl is-active cdh-workload-broker.service
stat -c '%a %u %g' /run/cdh-workload/broker.sock
```

The broker refuses to replace an existing socket. systemd removes the
dedicated runtime directory on stop or restart. Keep the key and configuration
outside that directory. For a manual start, pre-create the directory as
root with mode `0755` and run
`cdh-workload-broker --config /etc/cdh-workload/broker.toml`. Remove any
stale socket only after confirming that its previous owner has stopped.

## 6. Request the resource and verify isolation

Link the `cdh-workload` crate into the application and call it from a Tokio
runtime. The base URL excludes `/kbs/v0`. Supply a private CA bundle as
`Some(pem_bytes)` or use the system roots with `None`.

```rust
use cdh_workload::WorkloadClient;

async fn fetch() -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    let client = WorkloadClient::new(
        "https://kbs.example:8443",
        "pay-test",
        "/run/cdh-workload/broker.sock",
        None,
    )?;
    client.get_resource("demo/key/a").await
}
```

For a **disposable test deployment**, authorize the approved CLI digest in
both the broker and the KBS grant. Use the trusted launcher to run the same
command once under each test UID. Never authorize a general-purpose CLI
in place of the production application.

```sh
cdh-workload-client --url https://kbs.example:8443 \
  --audience pay-test --resource demo/key/a
```

The default CLI prints only a success message. Avoid `--stdout` and
`--output` for isolation checks. Keep request bodies, cookies, tokens and
secrets out of logs. Test A, B and C against the table above. Also check an
unapproved executable under A's test UID, an incorrect resource path and a
different broker pin. Each must fail. Restore the application grants after
the test. A new policy cannot revoke plaintext already delivered.

### Optional two-container test

Use a disposable guest with Python 3.6+, runc and a trusted dynamically
linked test client. The [OCI smoke test](tests/oci.py) creates read-only
root filesystems, separate PID, mount, UTS and IPC namespaces, no capabilities
and a shared network namespace. Only the broker socket is mounted. Run
the test as root. It runs the client under each non-root UID and captures
the raw output privately for comparison. Do not enable command tracing.

1. In a test-only deployment, register the same CLI digest for both UIDs.
   Add a matching grant for `resource/demo/key/b` with ID `billing` and
   UID 21002. Keep all platform checks enabled.
2. Generate two independent 32-byte random fixtures called `a` and `b` in
   a root-only directory. Provision copies at `demo/key/a` and `demo/key/b`
   in the test KBS. Supply the test CA and the directory to the script.
3. Expect each authorized read to match the fixture and both cross-reads
   to fail with HTTP 403 and empty stdout. If platform appraisal fails,
   stop and investigate the platform before testing workload authorization.

```sh
python3 confidential-data-hub/workload/tests/oci.py \
  --client /usr/local/bin/cdh-workload-client --ca /etc/trustee/kbs-ca.pem \
  --fixtures /root/test-fixtures --url https://127.0.0.1:8443 --audience pay-test
```

## Operational limits

- The broker compares `SO_PEERCRED` with `SCM_CREDENTIALS` on each read,
  rejects descriptor passing, pins the process directory and rechecks UID,
  executable device/inode and start ticks during attestation. The instance
  label `pid-startticks` is local to a guest boot. A trusted launcher must
  still prevent same-UID code substitution.
- The broker accepts one newline-terminated JSON request per connection,
  up to 4096 bytes, with a 3-second read deadline, a 55-second overall timeout
  and eight concurrent requests. The executable limit is 512 MiB. The SDK
  limits the attestation and encrypted response to 16 MiB each. Check KBS
  and reverse-proxy payload limits for large event logs.
- The profile uses an EC P-256 recipient, SHA-384 report data and a single
  CPU-only TDX quote. GPU or additional device evidence needs a different
  profile. The client rejects unnegotiated sessions and plaintext responses.
