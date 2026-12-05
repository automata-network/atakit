# atakit CLI v0.8.0

Atakit creates, deploys, and manages workloads on confidential virtual machines.
This release targets Automata Linux v0.4.0 and v0.4.0-debug with workload
manifest format 17.

## Changes in v0.8.0

- Support explicit reattachment of existing GCP persistent disks via `--attach-disk`.
- Accept signed workload and collateral `.atatp` trust packs in `atakit cloud verify-session`.
- Support format-3 session verification, workload manifest format 17, and optional GPU attestation checks (`--require-gpu`).
- Enforce workload platform attributes on unlock and upload TLS connections and reject `STATIC(0)` workload PCR 23 policies where prohibited.

## Installation

Choose the binary for your operating system from this release:

- `atakit-v0.8.0-linux-amd64`
- `atakit-v0.8.0-macos-arm64`

Verify the binary against its matching `.sha256` file before installation.
After installation, `atakit --version` must print `atakit 0.8.0`.
Use `atakit --help` to list commands.

## Compatibility

Automata Linux v0.4.0 and v0.4.0-debug require workload manifest format 17.
v0.8.0 verifiers and v0.7.9 verifiers do not cross-verify sessions across release
formats. Cloud machine types and disk options must be supported by the selected
image and cloud provider. Operators supply their own cloud credentials and keys.
