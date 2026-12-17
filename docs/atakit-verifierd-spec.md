# atakit-verifierd API and Configuration Specification

For verifierd v0.1.0 setup, see the [public image and listener configuration](../crates/atakit-verifierd/README.md).

`atakit-verifierd` lets a workload verify the current session of another atakit
portal, or verify a challenge-bound session evidence bundle received through a
caller-owned transport. It uses the same verification code as
`atakit cloud verify-session`. It returns the verified session public key. It
does not exchange application keys, hold workload secrets, submit transactions,
or proxy peer traffic.

## 1. HTTP API

All four POST routes require JSON objects with named fields. Positional arrays
cannot replace request objects. The path chooses exactly one evidence
source and one trust source. Supply both application references on every
call. The daemon retains no caller authority, archives or results across
calls. Omit optional parameters when unused. Reject duplicate, unexpected,
null or missing required parameters. Keep the nulls required by format 3
inside the evidence object.

| Evidence | Registry | Signed packs |
|---|---|---|
| Live Portal | `POST /v1/verify/portal/chain` | `POST /v1/verify/portal/trust-packs` |
| Supplied session | `POST /v1/verify/session-bundle/chain` | `POST /v1/verify/session-bundle/trust-packs` |

Use `Content-Type: application/json`. The daemon also accepts types such as
`application/vnd.example+json`. It ignores case in the media type and
requires a nonempty subtype name before `+json`. Each body may contain up to 8 MiB (8,388,608
bytes) including all encoded archives and evidence. Above this size the
daemon returns HTTP 413, including when streaming a body without a declared
length. Invalid JSON, wrong content type and malformed inputs return 400.
Failed checks and invalid signed archives return 422.

### 1.1 Live Portal routes

The chain request below uses example identities. For the trust pack route,
replace the `chain` member with [`trust_packs`](#32-trust-pack-mode).

```json
{
  "chain": {
    "rpc_url": "https://rpc.example",
    "chain_id": 560048,
    "session_registry": "0x3333333333333333333333333333333333333333"
  },
  "target_portal": { "host": "peer.example", "port": 2024 },
  "base_image": "0x1111111111111111111111111111111111111111111111111111111111111111/automata-linux:v0.4.2-debug",
  "workload": "0x2222222222222222222222222222222222222222222222222222222222222222/peer-attestation-demo:v0.0.7"
}
```

The four fields shown are required. The daemon rejects unknown fields at both
levels. `target_portal.host` MUST contain exactly one DNS name or IP address. It MUST
NOT contain a URL scheme, path, query, credentials, port, or surrounding
whitespace. `target_portal.port` MUST be an integer from 1 through 65535.
`base_image` and `workload` MUST use the canonical
`<publisher>/<name>:<version>` form. The publisher is a 32-byte fingerprint
in lowercase `0x` hex. The name must start with an ASCII letter or digit
and may then include hyphens. The version starts with `v` followed by at
least one ASCII letter, digit, period, hyphen or underscore. All four
routes reject invalid references with HTTP 400 before any network lookup.

`target_portal` is untrusted routing input. It selects where verification is
attempted. It does not select the measurement policy, workload policy, trust
anchors, session binding, or accepted identity. Those values come from the
selected trust authority and the verified evidence.

A successful chain response has HTTP status 200 and this shape. Pack responses add the `trust_packs` summaries defined below.

```json
{
  "verified": true,
  "session_id": "0x...",
  "session_key_fingerprint": "0x...",
  "session_public_key": { "type_id": 3, "key": "0x04..." },
  "workload_id": "0x...",
  "base_image_id": "0x...",
  "binding_mode": "chain",
  "binding_chain_id": 560048,
  "binding_registry": "0x...",
  "attestation_mode": "hardware",
  "sources": { "inputs": {} },
  "gpu": {"status": "not_supplied", "driver_reference": null, "vbios_reference": null, "driver_reference_tag_id": null, "vbios_reference_tag_id": null},
  "checks": []
}
```

The daemon recomputes `workload_id` and `base_image_id` from the requested
canonical references. It returns the verified session identity and records
the sources used for the checks.

A malformed request or destination rejected by the destination policy has
HTTP status 400. A failed portal or session verification has HTTP status 422.
When all eight verification slots are occupied, the daemon returns HTTP status
429 without resolving or connecting to the requested portal. A verification
that exceeds 360 seconds returns HTTP status 504. Every failure uses the
following `SessionVerificationFailure` shape.

```json
{
  "checks": [],
  "errors": ["reason"]
}
```

When the shared verifier returns a `SessionVerificationFailure`, the daemon MUST return its `checks` and `errors` without translating them into another error format.

Errors produced before portal TLS attestation succeeds MUST NOT return the
remote response body, response headers, certificate bytes, destination DNS
results, or local trust configuration. The daemon returns a fixed error
category instead. This prevents a caller-selected HTTPS service from using an
error response as a read channel.

### 1.2 Session bundle routes

Both routes verify a session evidence bundle the caller already holds.
They skip Portal address resolution, peer connections and Portal TLS checks.

This example uses the chain route and abbreviates the evidence. For the
pack route, replace the `chain` member with `trust_packs`.

```json
{
  "chain": {
    "rpc_url": "https://rpc.example",
    "chain_id": 560048,
    "session_registry": "0x3333333333333333333333333333333333333333"
  },
  "session_evidence": {
    "evidence_bundle": { "format": 3, "gpu_attestation": null },
    "request_binding": {
      "challenge": "<32-byte unpadded base64url>",
      "signature": "0x..."
    }
  },
  "expected_challenge": "<32-byte unpadded base64url>",
  "base_image": "0x1111111111111111111111111111111111111111111111111111111111111111/automata-linux:v0.4.2-debug",
  "workload": "0x2222222222222222222222222222222222222222222222222222222222222222/peer-attestation-demo:v0.0.7"
}
```

All four verification routes accept an optional `expected_gcp_instance` with `project`, `zone`, and unsigned 64-bit `instance_id`. A pin requires an exact Google-certified plain-SEV instance match. Public verifiers may omit it. Google includes these values in the served certificate. The trusted workload policy must explicitly allow `gcp-sev`. Trust packs must include the Google AK roots for this profile.

Every successful plain-SEV verification records `gcp-sev-certified-instance`. A matched caller pin adds `gcp-sev-instance`. Live verification pins the resolved socket address for every Portal connection and checks that TLS and session evidence use the same AK certificate. This adds `gcp-sev-tls-ak`.

All four routes return HTTP 413 when the body exceeds the route’s byte limit and HTTP 400 for a stream read error. All four routes return HTTP 504 if the body takes more than 30 seconds to arrive or the total verification deadline expires first. All four routes accept `require_gpu` (default false) and optional `nvidia_collateral`. Supplying collateral requires `require_gpu: true`, otherwise the daemon returns HTTP 400. The object requires `driver_reference`, `vbios_reference` and `revocation_responses`. The first two fields contain unpadded base64url XML files, up to 64 KiB decoded each. The third holds up to 16 unordered unpadded base64url OCSP responses, up to 8 KiB decoded each. Every entry must parse. The verifier checks all required responses. It never downloads missing or stale entries to supplement supplied files. With `offline: true`, setting `require_gpu: true` without `nvidia_collateral` returns HTTP 422 before session checks. Otherwise, a required check without supplied files authenticates the local GPU report before fetching collateral from NVIDIA within the request deadline. The daemon keeps no cross-request GPU cache.

Successful responses include `gpu`. Its `status` is `not_supplied` for null evidence and `not_checked` for present evidence when the caller omits the GPU requirement. All four reference fields are null in these states. A passing required check returns `verified`. The GPU signature authenticates the fields used to construct the NVIDIA lookup IDs `driver_reference` and `vbios_reference`. The NVIDIA reference signing chain authenticates `driver_reference_tag_id` and `vbios_reference_tag_id`, the respective XML `SoftwareIdentity/@tagId` values. Malformed supplied collateral encoding returns HTTP 400 before verification. Failed required checks return HTTP 422 with the passed session checks and a failed `gpu-verification` check. The `sources.inputs` map records the vendor endpoint for downloaded files and `kind: "request"` with the SHA-256 digest for supplied files.

Unknown fields are rejected in the
top-level object, `session_evidence`, `request_binding`, and every object inside
`evidence_bundle`. `session_evidence` MUST be the exact JSON shape returned by
`GET /session/evidence-bundle`: one format-3 `evidence_bundle` object and one
`request_binding` object. `evidence_bundle.pcr_values`,
`evidence_bundle.event_log_hashes`, and every PCR policy array are limited to
24 entries. Each `sha256` or `sha384` array inside one event-log entry is
limited to 65,535 hashes, and one bundle is limited to 131,070 event hashes in
total. Every SHA-256 event hash MUST be a `0x`-prefixed 32-byte hexadecimal
value. Every SHA-384 event hash MUST be a `0x`-prefixed 48-byte hexadecimal
value. `expected_challenge` MUST be the canonical unpadded base64url encoding
of exactly 32 bytes. `base_image` and `workload` use the same canonical
reference rules as the live routes.

The daemon resolves the measurement policy, workload policy, and trust anchors
from the chain or signed packs supplied for this request.

Only `POST /v1/verify/session-bundle/trust-packs` accepts the optional
top-level boolean `offline`. Omitting it or setting it to `false` selects
online verification. The other three routes reject the field with HTTP 400,
even when it is `false`.

With `offline: true`, the daemon MUST make no outbound requests. It uses
only the supplied evidence, signed packs and optional GPU files. Missing
required collateral returns HTTP 422. For Intel TDX, the packs
must include a snapshot under `payload/tdx-dcap/` matching the quote's
`fmspc`, `pceId` and `pckCa`. GCP SEV-SNP requires the
certificate table in the evidence and revocation lists in the packs. AWS and
Azure SEV-SNP currently require additional certificates from AMD, so this
offline option rejects them. The daemon still checks validity periods.
Offline checks cannot detect revocations published after the supplied data.

The submitted `evidence_bundle.policy.platform_profile_id` and
`evidence_bundle.policy.measurement_variant_id` never select trusted policy.
The trusted measurement policy selects exactly one profile by `cloud` and
`tee`, then exactly one variant by `machine_type`; the shared session verifier
compares the submitted identifiers and PCR policy projection with those
independently selected values.

The trust authority does not select a required session binding. The daemon
verifies and reports the session's actual `binding_mode`, `binding_chain_id`,
and `binding_registry`, but does not add a local-versus-chain acceptance
policy. This does not skip binding verification. A chain-bound session still
requires verifier-selected chain coordinates, and its signed chain ID and
`SessionRegistry` address MUST match those coordinates. A caller that relies
on chain registration must separately require a chain-bound session and check
the current registry state when that state matters to its authorization.

The shared session verifier requires `request_binding.challenge` to equal
`expected_challenge`, and verifies that `request_binding.signature` is the
verified session key's signature over the request-binding domain, that
challenge, and the SHA-256 hash of the RFC 8785 canonical `evidence_bundle`.
The response is the same `VerifyResponse` shape returned by
the live routes, including the verified session public key and trust-input
provenance.

Success proves that the submitted session evidence is valid under the selected
authority and that its verified session key signed the exact bundle for the
expected challenge. It does not prove that the session belongs to an IP
address, DNS name, or transport endpoint. A caller that derives
`expected_challenge` from a connection transcript owns the transcript format,
freshness, direction separation, and proof that each participant possesses its
channel private key. A separate portal `/sign-message` signature may bind the
verified session to that channel public key.

A malformed request has HTTP status 400. A failed trust, policy, evidence,
binding, or challenge verification has HTTP status 422. All four verification
endpoints share the same eight verification slots. When all slots are occupied,
the daemon returns HTTP status 429. A request that exceeds the shared 360-second
total limit returns HTTP status 504. Every failure uses the
`SessionVerificationFailure` shape, and a shared-verifier failure is returned
without translation. On all four routes, the daemon acquires
a verification slot and starts the total deadline before collecting or parsing
the request body. It parses the JSON on a blocking worker. If blocking JSON
parsing or synchronous cryptographic verification is still running after an
HTTP 504 response, it continues to occupy its verification slot until the
worker exits. A timed-out worker therefore cannot let the daemon start more
than eight blocking verifications at once.

For the live routes, the portal's successful
`GET /session/evidence-bundle` response is limited to 8 MiB. A non-successful
portal response is limited to 64 KiB. Exceeding either limit fails the request
without buffering the remaining response. The daemon parses a successful
response through the bounded typed bundle before retaining the exact signed
JSON value. It performs that parsing on a blocking worker that keeps its
verification slot until parsing exits, including after an HTTP timeout.

The complete live and supplied session
verification workflows run on permit-owning blocking workers. Those workers
drive asynchronous network requests through the Tokio runtime, but all portal
response parsing, supplied-evidence parsing, base64url, ABI, CBOR, certificate,
quote, policy, and cryptographic processing runs outside Tokio worker threads.
An HTTP timeout detaches a worker instead of stopping it, so the worker keeps
its verification slot until it exits. The portal TLS response and decoded
provider evidence use the structural and size limits in
`tls-attestation-spec.md`.

### 1.3 `GET /v1/health`

A running process returns HTTP status 200 and `{"status":"ok"}`.

### 1.4 `GET /v1/config`

Return only the effective restrictions on outbound Portal connections.
With the default settings the daemon returns this JSON.

```json
{"portal_allowed_ports":[2024],"portal_allowed_cidrs":null}
```

Never return file paths, service URLs or per-request trust inputs here.

## 2. Dynamic portal destinations

This section applies only to the two live Portal routes.

The caller supplies the portal host and port for each request. The daemon
parses the endpoint before it parses the two application references. It then
applies this sequence before opening a portal connection:

1. The port MUST appear in the allowed-port set. The default set is only
   `2024`.
2. A DNS name is resolved once. The daemon selects one permitted socket
   address and retains it for the complete request.
3. Unspecified, multicast, broadcast, and known cloud metadata addresses are
   always rejected.
4. Loopback and link-local addresses are rejected unless an explicit CIDR
   entry permits them.
5. When an allowed-CIDR set is present, the selected address MUST belong to
   that set. When it is absent, public and private unicast addresses are
   accepted.
6. The daemon opens one HTTP/2 connection directly to the selected socket
   address without resolving the name again.
   It uses that connection for both TLS attestation and current-session evidence.

Portal HTTP clients MUST NOT follow redirects or use process proxy variables.
Before portal TLS attestation succeeds, the daemon sends only the TLS
handshake and a fixed `GET /tls-attestation?nonce=<fresh-random-nonce>`
request. Format-3 attestation binds the evidence to the connection using TLS
exported keying material (EKM). After verification, the daemon requests
challenge-bound current-session evidence on the same HTTP/2 connection.

`VERIFIERD_PORTAL_ALLOWED_PORTS` optionally replaces the default port set. Its
value is a nonempty JSON array of nonzero integers. For example:

```text
VERIFIERD_PORTAL_ALLOWED_PORTS=[2024,12024]
```

`VERIFIERD_PORTAL_ALLOWED_CIDRS` optionally restricts resolved addresses. Its
value is a nonempty JSON array of IPv4 or IPv6 CIDR strings. It can also
explicitly permit loopback or link-local verification for a local test. For
example:

```text
VERIFIERD_PORTAL_ALLOWED_CIDRS=["10.0.0.0/8","2001:db8::/32"]
```

These variables restrict network destinations. They are not a trust authority
and MUST NOT alter policy or evidence verification.

This destination policy limits which Portal addresses `atakit-verifierd` can contact. It does
not provide workload-wide exfiltration protection. The CVM portal currently
allows workload containers to make outbound connections. Workload-wide or
per-container outbound restrictions require a separate portal network policy.

The daemon scans the complete environment at startup. Any unknown `VERIFIERD_*` name is an error. This makes a misspelled security setting fail startup instead of being silently ignored.

`VERIFIERD_*` names are reserved in unmeasured env files. Workload archive creation and portal startup MUST reject them there. They may be supplied through measured manifest `environment` or measured `env-file` input.

## 3. One trust authority

The caller must choose trusted inputs independently of a peer. The daemon
uses the selected authority for both live TLS and session checks. A
locally bound session can verify with either authority. A chain-bound
session requires matching chain and registry coordinates. Pack routes
reject chain-bound sessions. Applications requiring active registration
also check `isSessionActive(session_id)` on the expected registry.

`VERIFIERD_PCCS_URL` is not a trust authority. It selects a direct HTTP Intel
Provisioning Certificate Caching Service whose vendor-signed collateral is
verified locally. All online routes can use it. When it is absent, the daemon
uses Automata on-chain PCCS through its default collateral RPC endpoint.
Read-only collateral contract calls do not make the registry the measurement
or workload policy authority.

The daemon parses the selected Intel TDX collateral source configuration at
startup. It constructs the source client, queries the source, and constructs
or validates `IntelTdxDcapCollateral` only after a peer presents Intel TDX
evidence. AMD SEV-SNP verification does none of those source operations and
does not reject an otherwise valid Intel TDX source that it never uses.

AMD certificate retrieval remains platform-specific. GCP evidence may carry
VCEK, ASK, and ARK. Azure may retrieve VCEK, ASK, ARK, and certificate
revocation lists from AMD KDS. AWS evidence may carry VLEK and may retrieve
ASVK, ARK, and certificate revocation lists from AMD KDS. Chain mode checks
that SHA-256 of the resolved ARK is approved by `SnpAttestation.rootCerts`.
Pack routes check the resolved ARK against their configured
roots. There is no AMD on-chain collateral reader.

### 3.1 Chain mode

Require `chain.rpc_url` (HTTP or HTTPS), `chain.chain_id` (unsigned 64-bit
integer) and `chain.session_registry` (nonzero 20-byte address in lowercase
`0x` hex). Check the reported chain ID when creating each RPC client for
registry discovery, direct contract reads, base image measurements and
workload policy. Reuse one checked client for the contract reads within
a single lookup, including all AMD root slots. Return the registry address
in lowercase hex in `sources.inputs`. The caller must trust the RPC service.
Reads may span blocks.

Only allow callers trusted to select outbound destinations. The deployment
controls outbound access, including private RPC services. Portal restrictions
do not apply to RPC. Direct calls and registry providers refuse redirects,
limit each response to 8 MiB and time out each HTTP request after 60 seconds.
The daemon omits RPC URLs from the returned chain source and errors.

### 3.2 Trust-pack mode

Require exactly one `trust_packs.workload` object and a nonempty
`trust_packs.collateral` array. Each object requires exactly two fields.

| Field | Required value |
|---|---|
| `publisher_pubkey` | Trusted uncompressed secp256k1 public key, 65 bytes in lowercase hex beginning with `0x04` |
| `data` | Entire compressed `.atatp` archive encoded in canonical unpadded Base64url |

Verify each [archive](atatp-archive-spec.md#verification-procedure) against
its supplied publisher and expected role. Reject duplicate digests, conflicting
claims and identity mismatches. Bind the workload signer to the workload
publisher and verify the selected base image measurements against the base
image publisher. Check pack validity at selection and after the final GPU
check. A malformed matching Intel snapshot fails verification.

For both trust-pack routes, online verification MUST fetch the applicable AMD
SEV-SNP certificate revocation list or Intel TDX verification data from the
configured source on each verification, even if the packs contain that data.
If the lookup fails, verification fails. The daemon MUST NOT fall back to the
packed copy. The source may itself serve a snapshot. A successful lookup
does not guarantee that the source has seen the latest vendor update.

Across all archives in one call, allow 64 MiB of decompressed tar data and
1,024 entries including index and signature files. Limit each entry to 4 MiB
and each compression ratio to 100:1. Return 413 for any exceeded limit.

Successful pack responses add `trust_packs.workload` and
`trust_packs.collateral` in the same order as the request. Each summary
contains `kind`, `issuer`, `revision`, `publisher_pubkey`,
`publisher_key_fingerprint`, `digest`, `not_before` and `not_after`.
The digest is SHA-256 over the canonical `trust-pack.json` bytes. Compare
the returned digest with an independently approved value before using the
session key if an exact revision matters. The daemon remembers no revision.

Each pack entry in `sources.inputs` lists the issuers and digests that supplied
that input, in request order. The resolver uses the selected root and AMD
CPUID when available. For Azure MAA, it reports the packs that supplied
candidate certificates. The signature check selects the key later.

A pack read failure names `trust_packs.workload` or the zero-based
`trust_packs.collateral[i]`. HTTP 422 distinguishes an expired pack from
one that is not yet valid. The caller decides when to replace a pack.

Trust-pack mode rechecks each pack validity window for every verification. It
uses the exact Azure MAA signing certificates in the collateral trust pack.
It does not discover MAA certificates dynamically or fill a missing trusted
root, MAA certificate, policy, or other trust input from registry contracts.
A missing trusted input fails closed. With the current inputs, this mode can
authenticate local-bound sessions but lacks the trusted chain coordinates
needed to authenticate chain-bound claims.

## 4. Startup and shutdown

Start `atakit-verifierd` with defaults or measured environment settings.
For TOML use `atakit-verifierd --config /path/to/verifierd.toml`. See
[listener configuration](../crates/atakit-verifierd/README.md#configure-the-listener).
The daemon reads one source once, validates before binding and rejects
unknown settings. Supplying any `VERIFIERD_*` variable together with
`--config` fails startup. It never scans for files or connects to a chain
during startup. No trust mode is configured.

| TOML | Environment | Default |
|---|---|---|
| `listen` | `VERIFIERD_LISTEN` | `0.0.0.0:9100` |
| `pccs-url` | `VERIFIERD_PCCS_URL` | Automata on-chain PCCS |
| `portal.allowed-ports` | `VERIFIERD_PORTAL_ALLOWED_PORTS` | `[2024]` |
| `portal.allowed-cidrs` | `VERIFIERD_PORTAL_ALLOWED_CIDRS` | No added range restriction |

Use TOML arrays or JSON array strings in the environment. Use an IP
address and port for TCP or `unix:/absolute/path.sock` on Unix. The socket
directory must already exist, with verifierd as its only writer. Give
clients a read-only mount of the directory and a matching group for mode
`0660`. Exclude untrusted containers from that directory. Serve all routes
on one listener. Never fall back to TCP. Only replace a stale socket after
a refused connection and an identity check. On Ctrl-C or SIGTERM stop
gracefully and remove the socket if the path still names the same socket.

## 5. Container package

The shipped Linux x86-64 container package MUST contain a static PIE
`atakit-verifierd` executable. The executable MUST have no ELF program
interpreter and no `DT_NEEDED` shared-library entries.

The runtime image MUST be pinned by digest. It MUST run as a non-root user and
provide the certificate bundle named by `SSL_CERT_FILE`, because chain and
off-chain collateral modes make HTTPS requests. The current package uses
`gcr.io/distroless/static-debian12` as user 1000 with
`SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`.
