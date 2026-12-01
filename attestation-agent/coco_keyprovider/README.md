# CoCo Keyprovider

CoCo Keyprovider is a very simple keyprovider tool, which can help to generate CoCo-compatible encrypted images.
The encrypted image can be decrypted using the following Key Broker Client (KBC):
 * cc-kbc
 * offline-fs-kbc
 * offline-sev-kbc
 * online-sev-kbc
 * sample kbc (toy KBC still supported for historical reason)

The following guide will help make an encrypted image using [skopeo](https://github.com/containers/skopeo) and CoCo keyprovider, inspect the image as well as decrypt it.

## Encryption

### Docker

A docker image provides prebuilt CoCo keyprovider and skopeo to simplify image encryption:

```bash
$ docker run ghcr.io/confidential-containers/coco-keyprovider /encrypt.sh -h
usage: /encrypt.sh [-k <b64-encoded key>] [-i <key id>] [-s <source>] [-d <destination>]
```

Source and destination have to be provided as [container/image](https://github.com/containers/image/blob/main/docs/containers-transports.5.md) transport URIs.

This example will encrypt an image from docker/library and buffer the resulting encrypted image in a local `./output` folder:

```bash
head -c 32 /dev/urandom | openssl enc > image_key
mkdir output
docker run -v "$PWD/output:/output" ghcr.io/confidential-containers/staged-images/coco-keyprovider:latest /encrypt.sh \
	-k "$(base64 < image_key)" \
	-i kbs:///some/key/id \
	-s docker://nginx:stable \
	-d dir:/output
```

The image can then be pushed to a registry using skopeo:

```bash
skopeo copy dir:output docker://ghcr.io/confidential-containers/nginx-encrypted
```

Alternatively, an authorization file can be mounted to the container to be able to access private registries directly:

```bash
docker run -v ~/.docker/config.json:/root/.docker/config.json ghcr.io/confidential-containers/staged-images/coco-keyprovider:latest /encrypt.sh \
	-k "$(base64 < image_key)" \
	-i kbs:///some/key/id \
	-s docker://private.registry.io/nginx:stable \
	-d docker://private.registry.io/nginx:encrypted
```

### Detailed instructions

If you are following [the sample KBC example](#example-1-encrypting-for-sample-kbc),
create a fresh 32-byte key before starting the keyprovider. Pass the same file
path to the sample KBC process through `COCO_SAMPLE_KEY_FILE`.

```bash
umask 077
export COCO_SAMPLE_KEY_FILE="$(mktemp)"
openssl rand -out "$COCO_SAMPLE_KEY_FILE" 32
```

Build and run CoCo keyprovider at localhost on port 50000:

```shell
$ cd attestation-agent/coco_keyprovider
$ RUST_LOG=coco_keyprovider cargo run --release -- --socket 127.0.0.1:50000 &
```

Skopeo leverages the [Ocicrypt](https://github.com/containers/ocicrypt) library to encrypt/decrypt images. Create an [Ocicrypt keyprovider](https://github.com/containers/ocicrypt/blob/main/docs/keyprovider.md) configuration file as shown below and export the `OCICRYPT_KEYPROVIDER_CONFIG` variable:

```shell
$ cat <<EOF > ocicrypt.conf
{
  "key-providers": {
    "attestation-agent": {
      "grpc": "127.0.0.1:50000"
}}}
EOF

$ export OCICRYPT_KEYPROVIDER_CONFIG="$(pwd)/ocicrypt.conf"
```

Use the skopeo's *copy* command to copy the original image and encrypt it. This tool may copy images from/to different storages using various transport protocols (e.g. docker, oci, docker-archive,...etc) but not all storages support encrypted images. Also beware that skopeo will not warn that the image was left unencrypted in case of failure. In our experience, two scenarious will produce a correct encrypted image:
 * copying to oci image on the current directory
 * copying directly to a remote image registry using the docker protocol, as long as the destination registry support encrypted images. Examples of image registry services that support encrypted images are [docker.io](https://docker.io) and [ghcr.io](https://ghcr.io).

The following example copy *busybox* and encrypt to *busybox_encrypted* image in the current directory:

```shell
$ skopeo copy --insecure-policy --encryption-key provider:attestation-agent:<parameters> docker://busybox oci:busybox_encrypted
```

Or we can directly push the encrypted image to the remote image registry:

```shell
$ skopeo copy --insecure-policy --encryption-key provider:attestation-agent:<parameters> docker://busybox docker://docker.io/myrepo/busybox:encrypted
```

On the examples above the `--insecure-policy` option is not needed for encryption, it only disables the system's trust policy to avoid any errors with image validation, so it can be ommitted if your system's policy is properly configured. The `--encryption-key` specifies the encryption protocol that will be explained on the next section.

### The encryption protocol explained

As shown on the previous section, the encryption protocol (`--encryption-key`) passed to skopeo has the `provider:attestation-agent:<parameters>` format.

The `<parameters>` is a key-value list separated by double colons (e.g. key1=value1::key2=value2). Here are the defined keys:
- `sample`: Optional, defaults to `false`. When enabled, the provider reads a raw 32-byte KEK from the file specified by `COCO_SAMPLE_KEY_FILE`. The sample KBC must use the same key file.
- `keyid`: Required if `sample` is not enabled. It is a Key Broker Service (KBS) Resource URI (see the specification below). When decryption occurs, the `keyid` value is used to index the Key Encryption Key (KEK).
- `keypath`: Required if `sample` is not enabled. A local filesystem path, absolute path recommended. Specify the KEK to encrypt the image in local filesystem. KEK will be read from filesystem and then used to encrypt the image. This key's length must be 32 bytes.
- `algorithm`: Optional. If specified, it must be `A256GCM`, the authenticated key wrapping algorithm used in annotations.

The `keyid` parameter refers an KBS Resource URI and must follow one of the following formats,
- `kbs:///<repository>/<type>/<tag>`
- `kbs://<kbs-addr>/<repository>/<type>/<tag>`
- `<kbs-addr>/<repository>/<type>/<tag>`
- `/<repository>/<type>/<tag>`

Where:
- `kbs-addr`: is the `address[:port]` of the KBS
- `repository`: is the resource's repository (e.g. docker.io)
- `type`: is the resource type (e.g. key)
- `tag`: is the resource tag or identifier (e.g. key\_id1)

### Examples

This section contain encrypting examples.

#### Example 1: encrypting for sample kbc

Start the keyprovider and sample KBC with the shared key file from the previous
section. Set `COCO_SAMPLE_REGISTRY_AUTH_FILE` for the sample KBC when the demo
needs private registry authentication. Then encrypt the image:

```shell
$ skopeo copy --insecure-policy --encryption-key provider:attestation-agent:sample=true docker://busybox oci:busybox_encrypted:sample
```

#### Example 2: encrypting for Offline fs, Offline SEV and Online SEV KBC

For `offline-fs-kbc`, `offline-sev-kbc` and `online-sev-kbc` the KBS address is ommitted and the encryption key created upfront. This key can be then provisioned in a KBS as, for example, on the [simple-kbs](https://github.com/confidential-containers/simple-kbs) for `online-sev-kbc`.

So create a random 32-bytes key file:

```shell
$ head -c32 < /dev/random > key1
```

Use key of path `key1`, and keyid `kbs:///default/key/key_id1` to encrypt an image. In this way sample is disabled, and will use A256GCM (AES-256-GCM):

```shell
$ skopeo copy --insecure-policy --encryption-key provider:attestation-agent:keypath=$(pwd)/key1::keyid=kbs:///default/key/key_id1::algorithm=A256GCM docker://busybox oci:busybox_encrypted:default
```

### Inspecting the image

Use `skopeo inspect --raw` and `jq` to inspect the OCI manifest generated by
Example 2. This prints the media type, key ID, and algorithms for each encrypted
layer:

```bash
skopeo inspect --raw oci:busybox_encrypted:default | jq -e '
  .layers[]
  | select(.mediaType | endswith("+encrypted"))
  | . as $layer
  | ($layer.annotations["org.opencontainers.image.enc.keys.provider.attestation-agent"]
     | @base64d | fromjson) as $key
  | ($layer.annotations["org.opencontainers.image.enc.pubopts"]
     | @base64d | fromjson) as $options
  | {
      mediaType: $layer.mediaType,
      keyId: $key.kid,
      keyWrap: $key.wrap_type,
      layerCipher: $options.cipher
    }
'
```

The media type of an encrypted layer ends in `+encrypted`. The key provider
annotation records the KBS key ID and the key wrapping algorithm. Example 2 uses
`kbs:///default/key/key_id1` and `A256GCM`. The `pubopts` annotation records the
cipher used for the layer content.

For an image stored in a registry, pass its `docker://` URI to `skopeo inspect`.

## Decryption

Let's show how the image created on [example two](#example-2-encrypting-for-offline-fs-offline-sev-and-online-sev-kbc) can be decrypted.

Build and run Attestation Agent (AA) at localhost on port 48888:

```shell
$ cd attestation-agent
$ make KBC=offline_fs_kbc && make DESTDIR="$(pwd)" install
$ RUST_LOG=attestation_agent ./attestation-agent --keyprovider_sock 127.0.0.1:48888 &
```

Create a new ocicrypt.conf and re-export OCICRYPT_KEYPROVIDER_CONFIG:

```shell
$ cat <<EOF > ocicrypt.conf
{
  "key-providers": {
    "attestation-agent": {
      "grpc": "127.0.0.1:48888"
}}}
EOF
$ export OCICRYPT_KEYPROVIDER_CONFIG="$(pwd)/ocicrypt.conf"
```

Ensure the key is recorded in the `/etc/aa-offline_fs_kbc-keys.json`. In the example two in [encryption](#encryption), `"default/key/key_id1":"<base64-encoded-key>"` should be included in `/etc/aa-offline_fs_kbc-keys.json`:

```shell
$ cd attestation-agent/coco_keyprovider
$ ENC_KEY_BASE64="$(cat key1 | base64)"
$ cat <<EOF > aa-offline_fs_kbc-keys.json
{
  "default/key/key_id1": "${ENC_KEY_BASE64}"
}
EOF
$ sudo cp aa-offline_fs_kbc-keys.json /etc/
```

Decrypt the image:

```shell
$ skopeo copy --insecure-policy --decryption-key provider:attestation-agent:offline_fs_kbc::null oci:busybox_encrypted:default oci:busybox_decrypted
```

The decrypted image should have the layers's `MIMEType` equal to `application/vnd.oci.image.layer.v1.tar+gzip` as:

```shell
$ skopeo inspect oci:busybox_decrypted | jq -r '.LayersData[].MIMEType'
application/vnd.oci.image.layer.v1.tar+gzip
```

## Related tools

### Test Key Generation and Offline-Fs-KBC

`tools/generate_keys.sh` is a helper script to generate ten different base64-encoded KEK. Also, it can help to generate the `aa-offline_fs_kbc-keys.json` used by offline-fs-kbc.
**Warning**: `jq` is required, so please install jq before use the script. For example on ubuntu, `apt install jq` could help.

#### Generate `aa-offline_fs_kbc-keys.json`

```bash
tools/generate_keys.sh generate > aa-offline_fs_kbc-keys.json
```

The script writes a JSON object whose values are newly generated base64-encoded KEKs.
For example, the value at `default/key/key_id1` is the KEK used below.

#### Use the Generated Key to Encrypt Image

If we want to use key of id `default/key/key_id1` in `aa-offline_fs_kbc-keys.json` to encrypt an image, we firstly export the key content to file `key1`

```
tools/generate_keys.sh export aa-offline_fs_kbc-keys.json default/key/key_id1 key1
```

> **Warning** : As in current code we do not actually use the `<kbs-addr>` in a KBS Resource URI. When using skopeo to encrypt the image, we can specify the `keyid` in format `kbs:///<repo>/<type>/<tag>`, e.g. `kbs:///default/key/key_id1`.
