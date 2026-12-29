%define release 1
%global config_dir /etc/trustiflux
%global libdir /usr/lib

Name:		trustiflux
Version:	1.8.2
Release:	%{release}%{?dist}
Summary:	A daemon service running inside TEE (Trusted Execution Environment) to confidential resource related APIs

License:	Apache-2.0
URL:		https://github.com/inclavare-containers/guest-components
Source0:	https://github.com/inclavare-containers/guest-components/archive/refs/tags/v%{version}.tar.gz
Source1:	https://github.com/inclavare-containers/guest-components/releases/download/v%{version}/guest-components-v%{version}-vendor.tar.gz
BuildRoot:  %{_tmppath}/%{name}-%{version}-build

ExclusiveArch:	x86_64 aarch64
%global rust_target %{_arch}-unknown-linux-gnu
%ifarch aarch64
%global attester_features cca-attester,system-attester,tpm-attester
%else
%global attester_features tdx-attester,system-attester,tpm-attester,csv-attester,hygon-dcu-attester
BuildRequires: libtdx-attest-devel
Requires: libtdx-attest tee-primitives
%endif

%if 0%{!?with_rustup:1}
BuildRequires: cargo >= 1.88.0
BuildRequires: rust >= 1.88.0
%endif
BuildRequires:	clang perl protobuf-devel git libgudev-devel tpm2-tss-devel openssl-devel
Requires: tpm2-tss

%description
A daemon service running inside TEE (Trusted Execution Environment) to confidential resource related APIs

%package -n attestation-agent
Summary:	Attestation Agent is a daemon service running inside TEE (Trusted Execution Environment) to provide attestation related APIs.

%description -n attestation-agent
Attestation Agent is a daemon service running inside TEE (Trusted Execution Environment) to provide attestation related APIs.

%package -n trustiflux-baseline
Summary: One-shot enrollment of Trustee reference values from Attestation Agent
Requires: attestation-agent = %{version}-%{release}

%description -n trustiflux-baseline
Collect attestation evidence during provisioning and enroll its verified
measurements in Trustee RVPS without replacing previously approved values.

%package -n trustiflux-api-server
Summary:	REST API server exporting attestation and confidential data hub endpoints.
Requires: attestation-agent = %{version}-%{release}
Requires: confidential-data-hub = %{version}-%{release}

%description -n trustiflux-api-server
trustiflux-api-server exposes attestation-agent and confidential-data-hub ttRPC services over HTTP.

%package -n confidential-data-hub
Summary:	Confidential Data Hub is a daemon service running inside TEE (Trusted Execution Environment) to provide confidential resource related APIs.
Requires: attestation-agent = %{version}-%{release}

%description -n confidential-data-hub
Confidential Data Hub is a daemon service running inside TEE (Trusted Execution Environment) to provide confidential resource related APIs.


%prep
%autosetup -n guest-components-%{version}
tar -xvf %{SOURCE1} 

%build
# Alibaba Cloud Linux 8 ships GCC 10, which is affected by GCC PR95189 and
# rejected by aws-lc-sys at release optimization levels. Keep the default
# compiler on newer distributions because their RPM LTO flags are GCC-specific.
%if 0%{?rhel} == 8
export CC=clang
export CXX=clang++
%endif

# RPM builds use the distribution OpenSSL from openssl-devel. Apply this to
# every Cargo invocation so optional dependency features cannot accidentally
# switch later components back to a vendored OpenSSL build.
export OPENSSL_NO_VENDOR=1

# Keep compiler diagnostics and panic locations useful without embedding the
# package builder's home directory or RPM build root in delivered binaries.
rust_path_remap_flags="--remap-path-prefix=${HOME}=/usr/src --remap-path-prefix=%{_builddir}=/usr/src/debug/guest-components-%{version}"
export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }${rust_path_remap_flags}"

# building the attestation-agent
cargo build -p attestation-agent --bin ttrpc-aa --release --no-default-features --features bin,ttrpc,rust-crypto,coco_as,kbs,instance_info,%{attester_features} --target %{rust_target}
cargo build -p attestation-agent --bin ttrpc-aa-client --release --no-default-features --features bin,ttrpc,eventlog --target %{rust_target}

# building the optional baseline enrollment service
cargo build -p trustiflux-baseline --release --target %{rust_target}

# building the confidential-data-hub
cargo build -p confidential-data-hub --release --bin cdh-oneshot --no-default-features --features "bin,aliyun,kbs" --target %{rust_target}
cargo build -p confidential-data-hub --release --bin ttrpc-cdh --no-default-features --features "bin,aliyun,kbs,resource_injection,ttrpc" --target %{rust_target}
cargo build -p confidential-data-hub --release --bin ttrpc-cdh-tool --no-default-features --features "bin,ttrpc" --target %{rust_target}

# building the api-server-rest
cargo build -p api-server-rest --release --target %{rust_target}


%install
rm -rf %{buildroot}
mkdir -p %{buildroot}

# installing the attestation-agent
install -d -p %{buildroot}%{libdir}/systemd/system
install -m 644 dist/rpm/attestation-agent.service %{buildroot}%{libdir}/systemd/system/attestation-agent.service
install -d -p %{buildroot}/etc/trustiflux
install -m 644 dist/rpm/attestation-agent.toml %{buildroot}%{config_dir}/attestation-agent.toml
install -d -p %{buildroot}%{_prefix}/bin
install -m 755 target/%{rust_target}/release/ttrpc-aa %{buildroot}%{_prefix}/bin/attestation-agent
install -m 755 target/%{rust_target}/release/ttrpc-aa-client %{buildroot}%{_prefix}/bin/attestation-agent-client

# installing the baseline service and its shared AA environment file hook
install -m 755 target/%{rust_target}/release/trustiflux-baseline %{buildroot}%{_bindir}/trustiflux-baseline
install -m 644 dist/rpm/trustiflux-baseline.service %{buildroot}%{libdir}/systemd/system/
install -D -m 644 dist/rpm/trustiflux-baseline.conf %{buildroot}%{libdir}/systemd/system/attestation-agent.service.d/trustiflux-baseline.conf

# install dracut modules
install -d -p %{buildroot}%{libdir}/dracut/modules.d/99attestation-agent
install -m 755 dist/dracut/modules.d/99attestation-agent/module-setup.sh %{buildroot}%{libdir}/dracut/modules.d/99attestation-agent
install -m 644 dist/dracut/modules.d/99attestation-agent/attestation-agent.service %{buildroot}%{libdir}/dracut/modules.d/99attestation-agent
install -m 644 dist/dracut/modules.d/99attestation-agent/attestation-agent.toml %{buildroot}%{libdir}/dracut/modules.d/99attestation-agent
install -m 644 dist/dracut/modules.d/99attestation-agent/attestation-agent-platform-detect.sh %{buildroot}%{libdir}/dracut/modules.d/99attestation-agent
install -m 644 dist/dracut/modules.d/99attestation-agent/attestation-agent-platform-detect.service %{buildroot}%{libdir}/dracut/modules.d/99attestation-agent

# installing the confidential-data-hub
install -d -p %{buildroot}/etc/trustiflux
install -m 644 dist/rpm/confidential-data-hub.toml %{buildroot}%{config_dir}/confidential-data-hub.toml
install -d -p %{buildroot}%{libdir}/systemd/system
install -m 644 dist/rpm/confidential-data-hub-daemon.service %{buildroot}%{libdir}/systemd/system/confidential-data-hub-daemon.service
install -d -p %{buildroot}%{_prefix}/bin
install -m 755 target/%{rust_target}/release/cdh-oneshot %{buildroot}%{_prefix}/bin/confidential-data-hub
install -m 755 target/%{rust_target}/release/ttrpc-cdh %{buildroot}%{_prefix}/bin/confidential-data-hub-daemon
install -m 755 target/%{rust_target}/release/ttrpc-cdh-tool %{buildroot}%{_prefix}/bin/confidential-data-hub-client

# installing the api-server-rest
install -d -p %{buildroot}%{libdir}/systemd/system
install -m 644 dist/rpm/trustiflux-api-server.service %{buildroot}%{libdir}/systemd/system/trustiflux-api-server.service
install -d -p %{buildroot}%{config_dir}
install -m 644 dist/rpm/trustiflux-api-server.toml %{buildroot}%{config_dir}/trustiflux-api-server.toml
install -d -p %{buildroot}%{_prefix}/bin
install -m 755 target/%{rust_target}/release/api-server-rest %{buildroot}%{_prefix}/bin/trustiflux-api-server

# install dracut modules
install -d -p %{buildroot}%{libdir}/dracut/modules.d/99confidential-data-hub
install -m 755 dist/dracut/modules.d/99confidential-data-hub/module-setup.sh %{buildroot}%{libdir}/dracut/modules.d/99confidential-data-hub
install -m 644 dist/dracut/modules.d/99confidential-data-hub/confidential-data-hub.toml %{buildroot}%{libdir}/dracut/modules.d/99confidential-data-hub

%clean
rm -rf %{buildroot}

%files -n attestation-agent
%{_bindir}/attestation-agent
%{_bindir}/attestation-agent-client
%dir %{config_dir}
%config(noreplace) %{config_dir}/attestation-agent.toml
%{libdir}/systemd/system/attestation-agent.service
%dir %{libdir}/dracut/modules.d/99attestation-agent
%{libdir}/dracut/modules.d/99attestation-agent/module-setup.sh
%{libdir}/dracut/modules.d/99attestation-agent/attestation-agent.service
%{libdir}/dracut/modules.d/99attestation-agent/attestation-agent.toml
%{libdir}/dracut/modules.d/99attestation-agent/attestation-agent-platform-detect.sh
%{libdir}/dracut/modules.d/99attestation-agent/attestation-agent-platform-detect.service

%files -n trustiflux-baseline
%doc trustiflux-baseline/README.md
%{_bindir}/trustiflux-baseline
%{libdir}/systemd/system/trustiflux-baseline.service
%dir %{libdir}/systemd/system/attestation-agent.service.d
%{libdir}/systemd/system/attestation-agent.service.d/trustiflux-baseline.conf

%files -n trustiflux-api-server
%dir %{config_dir}
%config(noreplace) %{config_dir}/trustiflux-api-server.toml
%{_bindir}/trustiflux-api-server
%{libdir}/systemd/system/trustiflux-api-server.service

%files -n confidential-data-hub
%{_bindir}/confidential-data-hub
%{_bindir}/confidential-data-hub-daemon
%{_bindir}/confidential-data-hub-client
%config(noreplace) %{config_dir}/confidential-data-hub.toml
%{libdir}/systemd/system/confidential-data-hub-daemon.service
%dir %{libdir}/dracut/modules.d/99confidential-data-hub
%{libdir}/dracut/modules.d/99confidential-data-hub/confidential-data-hub.toml
%{libdir}/dracut/modules.d/99confidential-data-hub/module-setup.sh

%changelog
* Tue Dec 29 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.8.2-1
- Include AA instance metadata in KBS resource reads from AA and CDH
  so Trustee Gateway can record the same client IP as for attestation
- Add the optional trustiflux-baseline RPM for one-shot enrollment of
  Trustee RVPS reference values during trusted provisioning
- Use SM-3 for new CSV boot and command line keys and keep existing SM3 keys

* Tue Dec 01 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.8.1-1
- Attestation: bind NVIDIA GPU evidence to the primary quote and fix H20
  certificate extraction and zero-device fallback
- Security: require authenticated AES-256-GCM layer key wrapping and
  RSA-OAEP-256 for RSA resource responses and OCI JWE recipients
- Image verification: require SHA-2 simple-signing digests and SHA-256
  dm-verity data-block digests
- Preserve OCI layer options when adding recipients, and generate test
  credentials and cryptographic fixtures at runtime

* Thu Nov 12 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.8.0-1
- CDH/KMS: support attested KMS sessions, authenticated CA bootstrap and
  binary secret responses with explicit credential validation
- Resource APIs: forward generic resource types and opaque provider options
  while validating backend settings and preserving legacy requests
- Attestation: make additional device evidence configurable without disabling
  primary platform attestation
- RPM: support native aarch64 AA/CDH packages and require Rust/Cargo >= 1.88
- Security: update Rust and Go dependencies, including Tokio I/O safety and
  the TTRPC client logrus denial-of-service fix

* Mon Nov 09 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.7.2-alpha
- Attestation: allow disabling additional device attestation through AA
  configuration, including Hygon DCU/HCU evidence in KBS token requests
- Preserve primary platform attestation and enable device attestation by default

* Mon Oct 12 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.7.1-1
- Attestation: publish mixed Hygon DCU adapter support using public
  openanolis/csv-rs and normalize chip IDs for local certificate lookup
- Attestation: retain SM3 for Hygon TPM primary evidence and use the default
  SHA-384 algorithm for additional device evidence
- RPM: preserve AA/CDH configuration, require matching AA/CDH package versions,
  and remap builder-specific source paths

* Mon Sep 21 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.7.1-beta
- Attestation: update csv-rs to Hygon's latest secure-adapter revision and
  normalize fixed-width chip IDs for local certificate lookup
- Packaging: require the matching attestation-agent from confidential-data-hub
  so composite-attestation clients cannot be version-skewed
- Packaging: preserve existing AA and CDH TOML configuration across upgrades
- Packaging: remap builder-specific source paths in delivered Rust binaries

* Thu Sep 17 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.7.1-alpha
- Attestation: use the hardware-validated csv-rs revision for mixed Hygon DCU
  systems and current driver ioctl ABI
- Attestation: keep Hygon TPM primary evidence on SM3 while hashing additional
  device evidence with the protocol-default SHA-384 algorithm

* Mon Sep 14 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.7.0-1
- Attestation Agent/TDX: prefer sysfs runtime measurements and report runtime
  measurement capability
- CDH/Trustee: support plugin resource URIs, AA passport tokens, plaintext
  plugin responses, and additional offline KBC resources
- CDH sealed secrets: add signing and verification configuration and generate
  signing keys when required
- Image pull: add source and security configuration, JWE support, integrity
  validation, AA measurements, and insecure-registry handling
- Secure storage: manage encrypted block storage in Rust while preserving
  legacy block-device requests
- Build: raise the Rust and RPM toolchain baseline to 1.88 and resolve the new
  compiler and Clippy diagnostics

* Thu Aug 20 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.6.0-1
- Attestation Agent: support SVSM vTPM measurements in SNP evidence
- Attestation Agent: preserve compatibility with plain SNP attestation
- CDH: serialize environment-dependent configuration tests to avoid global
  environment races

* Wed Jul 29 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.5.2-1
- Attestation: add pure-Go attester and attestation-agent libraries
- CDH: add Aliyun KMS remote-attestation client and configuration improvements
- KBS protocol: align end-to-end tests with the current KBS configuration
- Initdata processor: add AAEL support and move under attestation-agent
- Image pull: add benchmarks and kernel command-line configuration
- Hygon TPM: align SM2 AK parameters and canonicalize Keylime UUIDs
- Build: fix minimal attester feature combinations
- Containers: handle the retired AnolisOS kernel-6 repository and refresh CA certificates

* Mon May 18 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> - 1.5.1-1
- Attester: add Hygon TPM tee type with sm2/sm3 keylime support
- Test: gate live image verification cases behind opt-in env
- Release: use RV release manifest bundles in RPM releases
- Release: keep SLSA provenance in RPM release workflow
- CI: refactor RPM build workflow and remove SLSA3 provenance

* Thu Apr 9 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.5.0-1
- feat(attestation-agent): add IP to instance info from ECS metadata
- feat(cdh,api-server-rest): add challenge-attestation resource injection APIs
- fix(systemd): add startup ordering for trustiflux-api-server dependencies

* Mon Jan 19 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.4.9-1
- Attestation: system attester supports AAEL runtime measurements
- Attestation agent: get_token supports additional_data (optional)
- AA instance info: add EAS model id and instance id
- Release: add GuanFu workflow for AnolisOS23 and update RPM packaging

* Mon Dec 29 2025 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.4.8-1
- kbs protocol: support carry attest token via Attestation header
- Release CI: support push event to RVDS
- RPM spec: add api-server-rest as trustiflux-api-server
- Sample attester: Support dummy measurement register
- Support trustee API key
- slsa provenance: use absolute path as file measurement name
- Add CDH daemon and fix timeout nits
- API Server: support /aa/aael API
- Update CI: use script for long shell operations

* Mon Dec 1 2025 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.4.6-1
- CI: Add SLSA provenance generation logic
- AA instance info: aliyun ecs type support fqdn as instance name

* Wed Nov 12 2025 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.4.5-1
- TPM attester: Support TCG format AAEL
- TPM attester: support keylime agent AK

* Sat Oct 11 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.4.4-1
- TDX Attester: fix CCEL generation

* Wed Sep 17 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.4.3-1
- Dracut: fix dracut module

* Tue Sep 16 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.4.2-1
- TDX Attester: fix GPU attester error

* Fri Sep 5 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.4.1-1
- TDX Attester: fix CCEL algorithm

* Thu Aug 28 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.4.0-1
- Kbs Protocol: update to v0.4.0
- Hardware: add Hygon csv and hygon dcu support

* Thu Jul 3 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.3.1-1
- Dracut: remove dependency on sysinit.target for AA
- AA: Support configuring CoCoAS and KBS URL via ENV
- AA: get as token support config policy id via ENV
- AA: support instance information reporting to trustee
- AA: add AAInstanceInfo HTTP header when access /attest and /attestation API of trustee
- TDX attester: Add GPU attestation support

* Fri Jun 13 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.2.1-4
- Spec: use config files in source code

* Wed Jun 11 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.2.1-3
- Spec: fix dracut path to lib dir

* Mon May 26 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.2.1-2
- Spec: use upstream source tar ball for RPM build

* Thu May 22 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.2.1-1
- AA: fix dracut bugs
- AA: fix tpm parsed evidence bugs

* Tue May 20 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.2.0-1
- AA: add TPM attestation key and quote in evidence

* Wed Feb 19 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.1.0-1
- CDH: Add support for OIDC RAM
- Dracut: Fix wrong path

* Thu Jan 9 2025 Xynnn007 <mading.ma@alibaba-inc.com> -1.0.0-1
- First release
