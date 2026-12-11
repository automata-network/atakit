# atakit CLI v0.8.1

Atakit creates, deploys, and manages workloads on confidential virtual machines.
This release targets Automata Linux v0.4.1 and v0.4.1-debug with workload
manifest format 17.

## Changes in v0.8.1

- Enforce TLS 1.3 `X25519MLKEM768` and format-3 Exported Keying Material (EKM) channel binding on `/tls-attestation`.
- Cache AMD KDS VCEK certificates locally with jittered `429 Too Many Requests` retry/backoff.
- Support non-interactive disk passphrase inputs (`--passphrase-file` and `--passphrase-fd`) and saved trust-pack disk unlock with strict PCR 23 and workload policy enforcement.
- Add `atakit trust-pack fetch-roots` for downloading and fingerprinting official vendor trust roots and CRLs.
- Support `--no-chain` and target `chain = ""` overrides for explicit-trust workflows without clearing shared defaults.
- Enforce strict canonical hash-ordering for `workload-spec.json` requirements and allowed values.
- Support explicit existing disk reattachment (`--attach-disk`) across AWS, Azure, and GCP, local image publisher inspection (`atakit image inspect`), and local CVM emulator workflows.

## Installation

Choose the binary for your operating system from this release:

- `atakit-v0.8.1-linux-amd64`
- `atakit-v0.8.1-macos-arm64`

Verify the binary against its matching `.sha256` file before installation.
After installation, `atakit --version` must print `atakit 0.8.1`.
Use `atakit --help` to list commands.

## Compatibility

Automata Linux v0.4.1 and v0.4.1-debug require workload manifest format 17 and
format-3 EKM-bound TLS attestation. Cloud machine types and disk options must be
supported by the selected image and cloud provider. Operators supply their own
cloud credentials and keys.
