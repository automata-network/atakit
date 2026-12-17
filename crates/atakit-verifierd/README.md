# atakit-verifierd

## Use the published container image

Atakit pulls the public [verifierd v0.1.0 image](https://github.com/orgs/automata-network/packages/container/package/atakit-verifierd)
for Linux AMD64 during `atakit workload build` and bundles it in the
workload archive. No GHCR login is required. Add `"atakit-verifierd"`
to the parent service's `depends_on` list and pin the dependency by digest.

```toml
[dependencies.atakit-verifierd]
image = "ghcr.io/automata-network/atakit-verifierd@sha256:edb348f440bd878750eeb4f28ee516c99f82bfc8abbd6260bd136b537ed6cf13"
```

**Check the image before building.** Confirm the pinned manifest digest
against a release source you trust. After pulling the image, run
`podman image inspect --format '{{.Digest}}' "$image"` with `image` set to
the full reference above. Stop if the result differs from the trusted
digest. Atakit bundles that verifier in the `.atawl` and measures its
identity. Use `atakit workload info <archive.atawl>` to check the
dependency reference before publishing.

For a local test, publish the port only on loopback.

```sh
podman run --rm --platform linux/amd64 -p 127.0.0.1:9100:9100 \
  ghcr.io/automata-network/atakit-verifierd@sha256:edb348f440bd878750eeb4f28ee516c99f82bfc8abbd6260bd136b537ed6cf13
```

Check readiness with `curl -fsS http://127.0.0.1:9100/v1/health` in a
second terminal. Pass the trust source with each verification request.

## Configure the listener

Start `atakit-verifierd` to serve HTTP on `0.0.0.0:9100`. Use only on
a trusted network. Set `VERIFIERD_LISTEN=unix:/run/verifier/verifier.sock`
for a private Unix socket instead. The containing directory must exist.
Use `--config /path/to/verifierd.toml` for TOML settings. Do not combine
the file with any `VERIFIERD_*` environment variable.

For example, this configuration shares a Unix socket with a trusted client
and limits which Portal addresses the client can select.

```toml
listen = "unix:/run/verifier/verifier.sock"
pccs-url = "https://api.trustedservices.intel.com"
[portal]
allowed-ports = [2024]
allowed-cidrs = ["10.0.0.0/8"]
```

These restrictions apply only to `target_portal`. Callers choose
`chain.rpc_url` independently. Only give trusted callers access to the
daemon and use network rules to restrict outbound RPC traffic when needed.
Encode `chain.session_registry` as a nonzero 20-byte address with a
`0x` prefix and lowercase hexadecimal digits.

Each POST accepts up to 8 MiB of JSON. Supply `base_image`, `workload`,
the evidence inputs and the selected trust source on every request.

| Evidence | Registry | Signed archives |
|---|---|---|
| `target_portal` | `/v1/verify/portal/chain` | `/v1/verify/portal/trust-packs` |
| `session_evidence` and `expected_challenge` | `/v1/verify/session-bundle/chain` | `/v1/verify/session-bundle/trust-packs` |

Supply `chain` with `rpc_url`, `chain_id` and `session_registry`, or
`trust_packs` with one `workload` and a nonempty `collateral` array.
Each pack has a trusted `publisher_pubkey` and unpadded Base64url `data`.
Use `GET /v1/health` and `GET /v1/config` to check readiness and the
Portal destination restrictions. See the [verifier specification](../../docs/atakit-verifierd-spec.md) for the full contract.

Both trust-pack routes check AMD revocation lists or Intel TDX data online
on each verification by default. A failed lookup fails verification even
when the pack contains a copy.

Only `/v1/verify/session-bundle/trust-packs` accepts the top-level JSON
boolean `offline` (default `false`). With `"offline": true`, verifierd makes
no outbound requests and returns HTTP 422 for missing required collateral.
Include a matching Intel snapshot for TDX or packed revocation lists
and an evidence certificate table for GCP
SEV-SNP. AWS and Azure SEV-SNP require online certificate retrieval. Supply
`nvidia_collateral` for offline GPU verification.

## Test verification

Run `cargo test --locked -p atakit-verifierd` from the workspace root.
The offline tests send signed synthetic G4 sessions through the HTTP router.
They check session identity and instance selection against a local registry.
They also build signed workload and collateral packs and check which pack
supplied the GCP root. A local listener detects any attempted Intel lookup
for both online and offline requests.

To compare all four routes, use a live Portal with a locally bound session,
a registry and current signed packs that describe the same workload.
Save two complete verification requests in a private directory.

- `portal-chain.json` contains a request for `/v1/verify/portal/chain`.
- `session-bundle-trust-packs.json` contains a request for
  `/v1/verify/session-bundle/trust-packs` with fresh evidence from that Portal.

Use the same base image, workload and optional verification settings in
both requests. Keep the session active throughout the test. The test
swaps the trust inputs to exercise the other two routes. It compares the
session identity, key and source records and checks each pack summary.
Only the test reads `ATAKIT_VERIFIERD_TEST_DIR`. The normal Portal
destination restrictions apply.

```bash
ATAKIT_VERIFIERD_TEST_DIR=/path/to/requests cargo test --locked \
  -p atakit-verifierd --test verification same_local_session_on_all_four_routes -- --ignored
```

For a GCP Intel TDX test, use a `c3-standard-4` target with
`registration = "off"`. Publish the workload policy to the test registry
and build the workload pack from the same archive. Keep the base image
measurements identical in both sources. Deploy with `--no-chain` and the
signed packs. This leaves the session locally bound, so both sources can
verify it. The chain routes still need the registry in each request.

For offline verification, include a matching Intel TDX snapshot in the collateral
pack via `tdx_dcap_collateral = ["./tdx.json"]`. For deployment and routes
that support Intel's HTTP service, pass
`--tdx-dcap-pccs-url https://api.trustedservices.intel.com` during deployment
and set `VERIFIERD_PCCS_URL=https://api.trustedservices.intel.com` for the
test. Fetch the supplied bundle from the attested Portal connection with
a fresh 32-byte challenge. Keep that challenge as `expected_challenge`.

## Build the verifier

```sh
cargo build --release --locked -p atakit-verifierd
```

The verifier is a supporting tool. This CLI release publishes the `atakit`
binary; container image publication has a separate release process.

## Package the container image locally

The package script builds a static x86-64 GNU/Linux binary and places it in a
pinned distroless runtime image:

```bash
./crates/atakit-verifierd/package-image.sh
```

The default output is `target/atakit-verifierd.tar`, in Open Container
Initiative archive format. Pass another output path as the first argument when
a workload project expects the archive elsewhere:

```bash
./crates/atakit-verifierd/package-image.sh /path/to/workload/images/atakit-verifierd.tar
```

The script refuses to overwrite an existing archive. It also refuses a binary
with a dynamic program interpreter or a shared library dependency. Before it
starts the build, it checks the pinned runtime image's platform, non-root user,
and certificate path. The packaged process runs as UID and GID 1000, which fit
inside atakit-portal's 2,000-ID mapping for each workload service. Its working
directory is `/`, rather than the pinned distroless image's `/home/nonroot`,
which UID 1000 cannot enter. The script checks both final image settings before
it writes normalized archive metadata so the same image contents produce the
same archive checksum.
