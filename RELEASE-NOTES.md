# atakit CLI v0.7.9

Atakit creates, deploys, and manages workloads on confidential virtual machines.
This release targets Automata Linux v0.3.9 and v0.3.9-debug with workload
manifest format 16.

## Changes in v0.7.9

- Deploy or resume a cloud workload using signed trust packs.
- Build and inspect workload trust packs that use the signed platform allowlist.
- Use the same default platform list when a workload omits the list or leaves it empty.

## Installation

Choose the binary for your operating system from this release:

- `atakit-v0.7.9-linux-amd64`
- `atakit-v0.7.9-macos-arm64`

Verify the binary against its matching `.sha256` file before installation.
After installation, `atakit --version` must print `atakit 0.7.9`.
Use `atakit --help` to list commands.

## Compatibility

Automata Linux v0.3.9 and v0.3.9-debug require workload manifest format 16.
Cloud machine types and disk options must be supported by the selected image
and cloud provider. Operators supply their own cloud credentials and keys.
