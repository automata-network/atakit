# atakit CLI v0.8.3

Use atakit CLI v0.8.3 with Automata Linux v0.4.2 or v0.4.2-debug.
Both images require workload format 18 at startup and after reboot.
Automata Linux v0.4.1 still requires format 17.

## Changes

- Set the size of each container's private shared memory with `shm-size`.
  Use `shared-dirs` and explicit access grants to share files or sockets.
- Select a network for each baby container slot with `network = "parent"`,
  `"none"` or `"workload"`. The local emulator supports format 18.
- Let Anvil estimate gas and choose a compatible Ethereum hardfork for
  chain registration in the emulator. The default is `--hardfork auto`,
  with Osaka as the minimum. Repeated local launches ignore Anvil options.
- Keep shared directory paths literal in Compose and use the same volume
  and network names for services and baby containers.
- Use signed trust packs across cloud commands. The CLI checks the owner
  key before initialization, even with registration off. Live status now
  recognizes local sessions when a chain supplies verification data.
- Share Azure upload storage across images in one subscription and region.
  Each image reference has its own upload path. Use a hyphenated Azure
  subscription ID and a region code such as `eastus`.
- Verify live sessions or supplied evidence with verifierd v0.1.0. Supply
  chain settings or signed trust packs with each request. The session
  bundle route for trust packs also supports offline verification.

## Installation

Download `atakit-v0.8.3-linux-amd64` or `atakit-v0.8.3-macos-arm64` and
the matching `.sha256` file. Verify the checksum before installation.
Run `atakit --version` and check that it prints `atakit 0.8.3`.

## Deployment checks

With active registration and a known base image, `cloud deploy` checks
that the registry contains the selected machine variant even if the
publisher signature is unavailable. A missing variant stops both
`--check-only` and `--yes`. Existing unsigned records still produce a
warning. Portal selects the exact Azure SEV-SNP firmware after boot.
