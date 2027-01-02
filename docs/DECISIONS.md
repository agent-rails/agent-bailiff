# Decisions

This log records design decisions for agent-bailiff. Each entry records what was decided and why. Later entries supersede earlier ones where they differ.

Each entry is headed `D<n>. <title>` and has a Decision section and a Why section. An amendment is headed `D<n>, amendment: <topic>`, follows its entry and changes it where they differ. Some entries add sections: Limits, Rejected, Bundled zstd, Memory bound, Inherited state, Start cost, At 10 times the load, Not goals, or Revisit when.

Contents:

- [Index of decisions](#index-of-decisions)
- [Credits](#credits)
- [Deferred](#deferred)

## Index of decisions

| ID | Title |
|---|---|
| D1 | [A decision core and a separate credential custodian](#d1-a-decision-core-and-a-separate-credential-custodian) |
| D2 | [The clearance is necessary, not sufficient](#d2-the-clearance-is-necessary-not-sufficient) |
| D3 | [Two chained agentgateway processors](#d3-two-chained-agentgateway-processors) |
| D4 | [Unix sockets with peer uid checks](#d4-unix-sockets-with-peer-uid-checks) |
| D5 | [Per-component Ed25519 keys, pinned by key id](#d5-per-component-ed25519-keys-pinned-by-key-id) |
| D6 | [A separate docket sink](#d6-a-separate-docket-sink) |
| D7 | [Ledger shared read-only through a group](#d7-ledger-shared-read-only-through-a-group) |
| D8 | [Exactly-once is not a core property](#d8-exactly-once-is-not-a-core-property) |
| D9 | [Credential tiers](#d9-credential-tiers) |
| D10 | [Control from the docket](#d10-control-from-the-docket) |
| D11 | [Suspension checked at decide and at the custodian](#d11-suspension-checked-at-decide-and-at-the-custodian) |
| D12 | [Pinned dependencies](#d12-pinned-dependencies) |
| D13 | [A Bailiff-owned effector for infrastructure operations](#d13-a-bailiff-owned-effector-for-infrastructure-operations) |
| D14 | [Constrained impersonation, with generated admission and a drift check](#d14-constrained-impersonation-with-generated-admission-and-a-drift-check) |
| D15 | [Restart through a full-comparison admission policy](#d15-restart-through-a-full-comparison-admission-policy) |
| D16 | [One custodian key for docket entries and releases](#d16-one-custodian-key-for-docket-entries-and-releases) |
| D17 | [Release-verifying admission for catalog writes](#d17-release-verifying-admission-for-catalog-writes) |
| D18 | [Traces from the verified docket, off the call path](#d18-traces-from-the-verified-docket-off-the-call-path) |
| D19 | [Each call carries its own authority](#d19-each-call-carries-its-own-authority) |
| D20 | [Credential echo redaction at the custodian](#d20-credential-echo-redaction-at-the-custodian) |
| D21 | [Scopes pair tools with resources](#d21-scopes-pair-tools-with-resources) |
| D22 | [Credential checks at provisioning](#d22-credential-checks-at-provisioning) |
| D23 | [Python images raise libzstd1, OpenSSL, glibc and shadow to a floor](#d23-python-images-raise-libzstd1-openssl-glibc-and-shadow-to-a-floor) |
| D24 | [Channel authentication on the single host](#d24-channel-authentication-on-the-single-host) |
| D25 | [Provider privilege check before a credential is stored](#d25-provider-privilege-check-before-a-credential-is-stored) |
| D26 | [A bounded wait on the credential store](#d26-a-bounded-wait-on-the-credential-store) |
| D27 | [Response admission: claim, then size, then slot](#d27-response-admission-claim-then-size-then-slot) |
| D28 | [Echoes outside the result, and streams past the in-flight window](#d28-echoes-outside-the-result-and-streams-past-the-in-flight-window) |
| D29 | [Scan call results in worker processes](#d29-scan-call-results-in-worker-processes) |
| D30 | [Speak only MCP 2026-07-28 at the gateway](#d30-speak-only-mcp-2026-07-28-at-the-gateway) |
| D31 | [Refuse releases of a credential an upstream reflected](#d31-refuse-releases-of-a-credential-an-upstream-reflected) |
| D32 | [Per-tenant response admission and in-flight byte share](#d32-per-tenant-response-admission-and-in-flight-byte-share) |
| D33 | [Refuse a repeat restart in the release webhook](#d33-refuse-a-repeat-restart-in-the-release-webhook) |
| D34 | [Bind each gateway-bound service to one upstream origin](#d34-bind-each-gateway-bound-service-to-one-upstream-origin) |
| D35 | [Withhold upstream error text and side messages at the gateway](#d35-withhold-upstream-error-text-and-side-messages-at-the-gateway) |
| D36 | [Short-lived scan workers, under a seccomp allowlist](#d36-short-lived-scan-workers-under-a-seccomp-allowlist) |
| D36, amendment: zygote | [Scan workers forked from a zygote](#d36-amendment-zygote) |
| D36, amendment: spare workers | [Two scan workers per response worker](#d36-amendment-spare-workers) |
| D36, amendment: tenant reuse | [Scan workers reused for one tenant](#d36-amendment-tenant-reuse) |

## Credits

- The split between deciding a call and delivering the credential, and the credential proxy models, come from the IETF Internet-Draft [Credential Broker for Agents (CB4A)](https://datatracker.ietf.org/doc/draft-hartman-credential-broker-4-agents/), draft-hartman-credential-broker-4-agents-00 by Kenneth G. Hartman (2026-03-29; an individual draft, now expired).
- The use of agentgateway's processors for credential injection, and the focus on protecting the credential store, follow the agentgateway blog series:
  - [Credential Injection Patterns for AI Agents](https://agentgateway.dev/blog/2026-07-27-credential-injection-ai-agent-egress-cb4a/)
  - [Credential Injection Patterns for AI Agents: Part 2, Securing the Vault](https://agentgateway.dev/blog/2026-08-03-protecting-token-vault-kms-credential-injection/)
- agent-bailiff takes no code from either. It plugs into agentgateway only through its public `ExtMcp` processor interface.

## D1. A decision core and a separate credential custodian

### Decision

Decide holds no credentials and no credential encryption key; it holds only its own signing key, and issues a signed clearance. The custodian holds the credentials and re-verifies the authority itself before every decrypt.

### Why

If the component that decides also holds the keys, one compromise exposes every credential. With the split, a compromised decide obtains only credentials covered by authority the caller can present, at a bounded rate.

## D2. The clearance is necessary, not sufficient

### Decision

The custodian verifies the clearance and then re-verifies the chain, leaf proof and request digest from the call itself. It takes the credential binding and header name from its own table and refuses if the clearance disagrees.

### Why

A clearance signed by a compromised decide must not be enough to release a credential.

## D3. Two chained agentgateway processors

### Decision

Decide and the custodian are separate `ExtMcp` processors, decide first and the custodian last on the request phase. Decide returns only metadata (the clearance); the custodian returns the credential as a header mutation. D20 adds a response-phase processor.

### Why

A processor's header mutation is the only way to inject a header in agentgateway v1.8.1. Gateway metadata is access-logged and visible to CEL, so it must never carry a secret.

## D4. Unix sockets with peer uid checks

### Decision

Each processor listens on a Unix socket in a 0750 directory with the gateway's group, checks the peer uid on accept, and relays to its gRPC server on a private socket. check-config requires `unix:` targets.

### Why

grpcio 1.85.1 does not expose the peer uid, and the custodian must accept only the gateway.

## D5. Per-component Ed25519 keys, pinned by key id

### Decision

`agent-bailiff init` generates the decide, custodian and control keys, each under that component's uid; the docket's init writes a sink config with the pinned writer public keys. Verifiers pin peer public keys by key id in config they own. Records are Ed25519 over agent-warrant's canonical JSON, with `typ`, `v` and `kid` in the payload. Decoding is strict.

### Why

No component can sign as another, and a verifier never takes keys from the party it verifies.

## D6. A separate docket sink

### Decision

A sink process under its own uid verifies each record's signature, sequence and previous hash, appends with `O_APPEND`, fsyncs, then acknowledges. No acknowledgement means the caller refuses.

### Why

The record of a decision must sit out of reach of the component that made it. It is tamper-evident, not tamper-proof; see [DOCKET.md](DOCKET.md).

## D7. Ledger shared read-only through a group

### Decision

Decide owns the agent-warrant ledger and writes it in shared-group mode (0640). The custodian opens it read-only (`TaskLedger.open_read_only`). The read-only open was added to agent-warrant, which owns the ledger file checks (released in agent-warrant 0.2.0).

### Why

The custodian must see reservations and revocations without being able to write them. The fix belonged in the library that owns the file checks.

## D8. Exactly-once is not a core property

### Decision

Decide reserves and marks an op_id issued, and the custodian claims it once. An issued operation that expires without an outcome is moved to `outcome_unknown` by reconciliation.

Reconciliation also reads expired issued operations from the ledger (`issued_expired`, at most 100 per pass), so operations left by a restart or another decide process are recorded with reason `untracked_issued_expired` in a new trace. For those, the docket entry is written before the ledger changes, so a failed append is retried on the next pass. Operations still being issued are skipped.

### Why

The ledger stops an op_id from being issued twice, which gives at-most-once issuance. `ExtMcp` gives no exactly-once execution at the target; that needs a target that honours an idempotency key, so it is a per-target capability.

## D9. Credential tiers

### Decision

Each release records a tier:
- `target-bound`: narrowed or minted at the target;
- `gateway-bound`: long-lived, never given to the agent;
- `exposed`: would reach the agent.

`gateway-bound` is implemented, and for catalog tools so is `effector` (D13): no credential is released. check-config refuses stdio, SSE and OpenAPI upstreams for services with a credential binding, because they cannot carry the released header.

### Why

Most targets accept only long-lived keys, so a per-operation credential cannot be assumed. For `gateway-bound`, the upstream MCP server is trusted.

## D10. Control from the docket

### Decision

Control revokes or suspends from one signed docket line, runs as decide's uid against decide's config, and records its own entry in the source record's trace. Levels: `link`, `task`, `tenant`, `root`.

### Why

An operator acts on what the trace shows, and the action joins the same trace. An `agent_key` level was removed because agent-warrant has no revocation of a key across chains, and the level revoked only one binding.

## D11. Suspension checked at decide and at the custodian

### Decision

The suspension directory is `<ledger>.suspension`, shared like the ledger. Its path is derived from the ledger path. Decide checks it before issuing a clearance; the custodian checks it just before claiming a release. Its parent must be owned by root or decide, be in the ledger group, and not be group or other writable.

### Why

With suspension checked only at decide, a clearance issued just before a suspension still released its credential until it expired.

## D12. Pinned dependencies

### Decision

Runtime dependencies are pinned exactly. CI installs only from a hash lock. The agentgateway proto and release binary are fetched at a pinned commit and version and checked by sha256, not vendored.

Every pinned image, checksum-pinned download and npm package has an entry in `.github/upstream-signers.toml`, which names the signer its upstream release pipeline uses or marks it unsigned. The `pins` workflow runs `scripts/verify_provenance.py` from the merge commit's first parent:

- Pull requests: each changed signed pin is checked with cosign against the signer named in the base policy (`--mode pr`). A changed unsigned image is probed and fails if upstream now signs it; a new image may enter as unsigned this way without a base entry. Any other changed pin missing from the base or head policy fails.
- Weekly: every pin must have an entry, and up to five unsigned image pins, rotating by week, are probed for a new signature (`--mode weekly`). Unchanged signed pins are not re-verified: the digest cannot change, and a keyless signature has no revocation list to check.
- Manual dispatch: every pin must have an entry, and every signed pin is verified (`--mode all`).

Upstream signers, as of the date each was checked:

| Upstream | Kind | Signer or reason unsigned | Checked (UTC) | Revisit when |
| --- | --- | --- | --- | --- |
| `ghcr.io/agentgateway/agentgateway` | image | `agentgateway/agentgateway` `release.yml` at the tag, GitHub Actions issuer | 2026-12-16 | upstream renames its release workflow |
| `ghcr.io/github/github-mcp-server` | image | `github/github-mcp-server` `docker-publish.yml` at the tag, GitHub Actions issuer | 2026-12-16 | upstream renames its publish workflow |
| `registry.k8s.io/pause` | image | `krel-trust@k8s-releng-prod.iam.gserviceaccount.com`, Google issuer | 2026-12-16 | Kubernetes release signing changes |
| `dl.k8s.io/release` | blob | `krel-staging@k8s-releng-prod.iam.gserviceaccount.com`, Google issuer, `.sig` and `.cert` | 2026-12-16 | upstream publishes a bundle, or cosign drops `--signature`/`--certificate` |
| `github.com/aquasecurity/trivy/releases/download` | blob | `aquasecurity/trivy` `reusable-release.yaml` at the tag, GitHub Actions issuer, `.sigstore.json` | 2026-12-16 | upstream renames its release workflow |
| `github.com/sigstore/cosign/releases/download` | blob | `keyless@projectsigstore.iam.gserviceaccount.com`, Google issuer, `.sigstore.json` | 2026-12-17 | cosign release signing changes |
| `docker.io/library/python` | image | Docker Official Image; no cosign signature, only unsigned build provenance | 2026-12-16 | the weekly probe finds a signature |
| `docker.io/library/node` | image | Docker Official Image; no cosign signature, only unsigned build provenance | 2026-12-16 | the weekly probe finds a signature |
| `docker.io/library/busybox` | image | Docker Official Image; no cosign signature, only unsigned build provenance | 2026-12-16 | the weekly probe finds a signature |
| `docker.io/gitea/gitea` | image | no cosign signature published | 2026-12-16 | the weekly probe finds a signature |
| `docker.gitea.com/gitea-mcp-server` | image | no cosign signature published | 2026-12-16 | the weekly probe finds a signature |
| `docker.io/jaegertracing/jaeger` | image | no cosign signature published | 2026-12-16 | the weekly probe finds a signature |
| `github.com/agentgateway/agentgateway/releases/download` | blob | release binaries carry no signature or attestation; the signed image holds a different build | 2026-12-16 | upstream attests its release binaries |
| `@anthropic-ai/claude-code`, `@anthropic-ai/claude-code-darwin-arm64`, `@anthropic-ai/claude-code-darwin-x64`, `@anthropic-ai/claude-code-linux-arm64`, `@anthropic-ai/claude-code-linux-arm64-musl`, `@anthropic-ai/claude-code-linux-x64`, `@anthropic-ai/claude-code-linux-x64-musl`, `@anthropic-ai/claude-code-win32-arm64`, `@anthropic-ai/claude-code-win32-x64` | npm | registry signatures only, no publisher provenance (`dist.attestations` is null) | 2026-12-16 | the registry lists attestations for a published version |

Identities were recorded as first observed, so a wrong one stays wrong until reviewed. Unsigned pins are trusted by digest and tag match only.

A new signed upstream, and a new unsigned download or npm package, needs a policy-first pull request: add the entry alone, merge it, then add the pin. A new unsigned image can be added with its pin, because the pull request probes it.

The `main` ruleset has no bypass actors (read 2027-01-02). A repository admin gets past the required check (break-glass) by removing `upstream-tags` from the ruleset, merging, and adding it back. Every other required check must still pass; a revert to an older download can also fail `image-scan`. While `upstream-tags` is off, any pull request can merge without it, so add it back at once and review anything else merged in that window. This is for when:

- upstream renames its signing workflow or identity: the pull request that records the new one fails the check too, so it needs break-glass;
- a signed image or download becomes unsigned, or a signed pin is dropped from the policy;
- a revert restores a digest whose `.sig` upstream has since deleted.

A weekly probe that hits a transient registry error reads as "no signature found" (cosign exit 10), so an image that starts signing can go unnoticed until the rotation next reaches it.

### Why

Supply-chain integrity, and no copied gateway code. A digest proves the bytes did not change after review; the signer check proves the digest was signed by the identity recorded for that upstream (its release workflow at the tag, or its signing service account). It is not build provenance.

## D13. A Bailiff-owned effector for infrastructure operations

### Decision

For Kubernetes, agent-bailiff runs its own MCP server, the effector, as the gateway's upstream for catalog tools. The custodian signs a single-use release instead of releasing a credential; the effector verifies it, rebuilds the request from an operation catalog and makes the call itself. One catalog produces the routes, tool schemas, RBAC and admission policies. Third-party MCP servers are used only for tools that need no credential.

### Why

Passing a reusable token to a separate MCP server lets that server, or anything that captures the token, act beyond the approved call. An `ExtMcp` hook cannot return a result, so the effector has to be the upstream.

## D14. Constrained impersonation, with generated admission and a drift check

### Decision

The effector's service account uses Kubernetes constrained impersonation (beta in v1.36) of synthetic users `bailiff:<tenant>:<identity>`, with the op-id as a user extra. Admission policies are load-bearing: writes only through the catalog, only in the tenant's namespaces, replicas in range, one op-id. The effector refuses calls unless a check at most 120 s old found exactly the generated set, including no legacy `impersonate` grant anywhere.

### Why

Minted service-account tokens outlive a single call, and Kubernetes falls back to a legacy `impersonate` grant even when constrained grants exist, so the grants must be checked across all namespaces. Impersonated users carry `system:authenticated`, so writes are tied to the tenant at admission as well as by RBAC.

## D15. Restart through a full-comparison admission policy

### Decision

The catalog offers `restart_deployment`: a forced server-side apply of the pod template's `restartedAt` and `bailiff.dev/restart-op` annotations. The second annotation carries the release op-id, distinguishes separate restarts issued in one second, and makes a retry of the same release a no-op.

Admission confines the restart identity to those annotations and requires the marker to equal the request's single op-id extra. The drift check withdraws restart when the cluster's Deployment schema has fields the policy does not compare.

### Why

Kubernetes has no narrow restart API. A rolling restart is a patch to the whole Deployment, which RBAC cannot narrow, and pod eviction cannot be scoped to one Deployment's pods. A policy that checks only part of the object let other pod template annotations through. Comparing every field, including other field managers' entries, does not, and pinning the schema withdraws restart from the effector on a version with new fields. The op-id marker also prevents two separately released operations in the same second from collapsing into one identical template update.

Deleting pods, scoped by their owner, was also tested: it can be confined to one Deployment's pods, but takes them all down at once and ignores PodDisruptionBudgets, so a stolen token could cause outages where a restart only rolls. Restart was deferred until this was tested on a cluster.

## D16. One custodian key for docket entries and releases

### Decision

The custodian signs docket entries and effector releases with one key.

### Why

The record type is inside the signed payload and checked on verify, so a docket entry cannot pass as a release. Both keys would sit in the same process and directory, so a second key adds no isolation. A release-only key pays off once keys can live apart, with a KMS or OpenBao backend.

## D17. Release-verifying admission for catalog writes

### Decision

Kubernetes admission requires a signed, 10-second custodian release for each catalog write. The webhook uses the same pure release-and-clearance verifier as the effector, pins both signing key sets, and compares the full admitted operation and old-to-new object change.

The webhook is stateless: a captured, still-live release may be replayed and may undo a later write; suspension does not invalidate a release already issued. The verifier's skew limit applies only to the issue time: a release is accepted from that many seconds before its issue time until its expiry, on the verifier's clock.

A stolen effector token alone cannot create a valid release.

Rollback changes the webhook to Audit mode; deleting its registration is not a safe rollback.

### Why

Admission can verify signatures and the exact object change without requiring API-server flags or a state store in the write path.

The remaining replay and suspension window is explicitly accepted to keep admission stateless; on the verifier's clock it lasts no longer than the release lifetime plus the skew limit, and a verifier clock behind the custodian's moves it later in real time by the lag without lengthening it.

## D18. Traces from the verified docket, off the call path

### Decision

Spans are built by a separate exporter that follows the docket, verifies each record against pinned writer keys and sends it over OTLP/HTTP. Decide, the custodian and the gateway emit no spans. Automated responses, such as a revoke rule, follow the same verified docket with their own checkpoint and act through `Control` as their own docket writer.

### Why

Emitting spans on the call path would add a dependency that can slow or fail calls, and would produce a second, unsigned record that could disagree with the docket. Building spans from verified records keeps one source of truth, and a stopped exporter changes no decision.

A separate writer for automation avoids two processes sharing one writer sequence, which the docket client does not lock across processes.

## D19. Each call carries its own authority

### Decision

A component that holds a credential uses it for an agent call only when the call carries authority for it. The agent presents a task root signed by the issuer and bound to the agent's key, and a leaf proof over the tool, resource, arguments and a nonce. The decide and custodian processors each map the call to a tool and resource through their own route table, fixed or built from the arguments, and each verifies the chain and proof (D2). Decide checks scope, budget and revocation before it issues a clearance; the custodian releases the credential for that one operation.

A delegated link can narrow scope, budget and expiry, within the root's `max_depth` (agent-warrant `chain.py`).

Components still hold standing authority: the custodian holds the upstream credential, and the effector calls Kubernetes with its own service account token, which it can use only to impersonate `bailiff:<tenant>:<identity>` (D14).

### Why

This is the confused deputy problem described by Norm Hardy ([The Confused Deputy](https://doi.org/10.1145/54289.871709), ACM SIGOPS Operating Systems Review 22(4), 1988): a component that holds authority is tricked into using it for a requester who lacks it.

A gateway that injects a credential into any call it forwards is such a deputy. Requiring authority bound to the request, as a capability, removes that ambient authority from the call path.

Splitting decision from release (D1) means a compromised decide cannot release a credential on its own. Each allow, release and verified refusal is a signed docket entry (D6), and control can revoke a link, task, tenant or root named in one (D10).

### Limits

The defence stops at what the call designates and what the docket sees. Arguments that do not build the route's resource reach the upstream unchecked, so a route with a coarse resource leaves the upstream able to act on objects the task did not name.

The proof does not cover `_meta` or `traceparent`.

The upstream MCP server holds the credential on every allowed call and is a deputy agent-bailiff does not constrain; what it does with the credential is not docketed.

A task that never made an allowed call has no docket record to revoke from.

An agent steered by injected instructions is itself a confused deputy for its user; the task scope bounds it but does not stop a call in scope. See [THREAT_MODEL.md](THREAT_MODEL.md).

## D20. Credential echo redaction at the custodian

### Decision

The custodian serves a third processor, the redactor, on its own socket, gRPC server and workers, on `tools/call` responses only, `failClosed`, before the refusal guard.

At each release the custodian keeps the released header value in memory, keyed by the hash of the verified clearance and bounded by `inflight_ttl` (180 s, at least the 120 s upstream timeout cap plus 30 s), `inflight_max` (4096 entries), `inflight_max_bytes` (8 MiB) and `inflight_per_tenant` (512). A full map refuses the release as `inflight_full`, before the upstream acts.

The redactor takes the entry for the clearance in the gateway metadata, replaces each echo of the value in the result's JSON strings and keys with `[redacted by agent-bailiff]`, and records an `alert` entry with reason `credential_echo` and the release entry as `parent_entry`.

It matches the raw header value, the token after an auth scheme, a Basic credential's decoded `user:pass` and password, their percent encodings and their base64 and base64url encodings at every byte offset, each only when it is at least 12 characters long. A shorter form is not matched; a credential with one is refused when stored and at release unless it carries an accepted exception (D22). Matching is literal and case-sensitive.

A result with no matching entry, a size over 2 MiB, unreadable JSON or a redacted size over 4 MiB fails the call with a `response_*` reason; the client reports `OutcomeUnknown`. The custodian records the refusal as a `refuse` entry under the release, or, for `response_unmatched`, under decide's entry when the clearance's signature verifies (see AGENTGATEWAY.md).

check-config requires the processor order decide, custodian, redactor, refusal guard, and `requestTimeout`, `backendRequestTimeout` and any `responseIdleTimeout` of at most 120 s.

Since D31 the first echo also trips the credential's echo breaker, and the custodian refuses its later releases until a different secret is stored.

### Why

An upstream can return the credential it received, and the result goes to the agent. Only the custodian holds the plaintext, and the gateway's response hook is the one place the result passes before any caller sees it.

Redacting keeps a result whose effect already happened; refusing it would hide that effect. The redactor runs before the guard so the guard sees the redacted result, and on its own workers so a large result does not delay releases. Redacting on the agent side would put the credential on the agent host.

Redaction is best-effort suppression of the listed literal forms, not a containment boundary: a hex dump, re-wrapped base64, Unicode lookalikes and a value split across strings are not found. The control is short-lived, target-bound credentials; effector releases and short-lived upstream credentials remove the asset instead of the echo and stay preferred where a target supports them.

JSON-RPC error text and event-stream side messages skip the response hook in agentgateway v1.8.1. The gateway's response transformation withholds both before any client sees them, but the redactor never scans them (D35).

## D21. Scopes pair tools with resources

### Decision

A task scope is `{"permissions": [{"tools": [...], "resources": [...], "max_cost_per_call": n}, ...]}` (agent-warrant 0.4.0).

A call is allowed only when one permission covers both its tool and its resource and its cost is at most that permission's cap; otherwise decide refuses it as `out_of_scope` (no permission covers the pair) or `cost_over_call_cap`.

A delegated link narrows per permission: each child permission must sit inside one parent permission, with a cap no higher.

agent-warrant bounds a scope at 16 permissions and 64 entries, and agent-bailiff's 4,096 B task file is the lower limit in practice; `task issue` refuses a larger scope before signing. Decide and the custodian share one scope check, `scope_pattern.scope_refusal`.

A v1 scope, with `tools`, `resources` and `max_cost_per_call` at the top level and no `permissions`, is read as one permission and accepted only on a root issued before `scope_v1_cutoff`, set in both decide's and the custodian's config; `init` writes 0, which accepts no v1 root. `task issue` issues v2 only. Decide logs each v1 root it accepts as `scope_v1_accepted`; the docket entry format is unchanged.

### Why

A v1 scope is a cross product. A task meant to read `payroll` and write `todo` must list both tools and both resources, so it can also write `payroll`. Binding tables already limit which tool and resource pairs a deployment releases credentials for (`no_binding`), but not per task or per delegation.

A list of permissions, each pairing tools with resources, is the shape of RFC 9396 `authorization_details`, which pairs `actions` with `locations` in each object ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)).

Listing explicit tool and resource pairs grows as tools times resources: 4 tools on 20 repos is 80 entries, past the 64-entry bound. A relationship store such as OpenFGA needs an online lookup, which breaks offline chain verification and attenuation.

Recording the scope version in the docket would change the entry codec, which old and new readers each refuse; v1 roots last at most 86,400 s, so docket entries before the cutoff plus that are the only v1 candidates. Raising the task file limit would put a larger root in a header on every call, through gateway header limits that were not measured.

Keeping v1 readable until a cutoff lets roots issued before an upgrade finish their work; an issuer key can still mint v1 roots, with free pairing, until the cutoff. See [UPGRADE.md](UPGRADE.md) for the cutoff and rollout order and [THREAT_MODEL.md](THREAT_MODEL.md) for the residuals.

## D22. Credential checks at provisioning

### Decision

`CredentialStore.put`, and so `put-credential`, refuses a value the custodian could not release: one that is not printable ASCII without leading or trailing space or tab. No flag overrides this, and at release such a value, stored by an earlier release, is refused as `credential_unavailable`.

It also refuses a valid header value echo redaction cannot cover: a Basic token, the only scheme the redactor decodes, that is not base64 of a UTF-8 `user:password`, a value with a form that contains a NUL character (a Basic user or password with one), and a value with a form under 12 characters, the forms being the ones the redactor matches (D20), computed by the same code.

`--accept-unredactable` stores only such a valid header value, with the exception `unredactable` in the row's `exception` column, which is also part of the AES-GCM associated data and the key-wrap context, and logs a warning naming the credential id and target. Storing it again without the flag clears the exception; the flag is refused for a credential that needs none.

At release the custodian runs the same check: a credential that fails it without an exception is refused as `credential_unredactable` and the problem is logged; one with an exception is released with a warning.

Opening a store adds the nullable column to a store that lacks it.

`custodian check-credentials` runs the release check over every stored row, and over every non-canary binding for a missing row, and lists, without the secret value, each one release would refuse, so an operator finds them before a restart rather than one release at a time; the custodian does not scan the store at startup, so one bad credential does not stop every tenant.

### Why

The release-time warning reached neither the agent nor the person who stored the credential, and came only once the credential was in use. The operator storing it is the one who can replace it.

Binding the exception into the encryption context means a write to the store file cannot add or remove an exception without the key encryption key, and a row an earlier `put-credential` rewrote under a recorded exception does not decrypt, instead of being released under a stale exception. The binding gives no freshness: restoring an earlier complete row for the same binding, which needs write access to the store file, still decrypts, with the exception that row was stored with.

Tokens of other schemes stay opaque: the redactor knows no structure in them, so a short field inside a longer token is neither matched nor checked. See [UPGRADE.md](UPGRADE.md) for stores written by an earlier release.

## D23. Python images raise libzstd1, OpenSSL, glibc and shadow to a floor

### Decision

The floors live in one table, `deploy/debian/floors.txt`: one row per package with its floor, the advisories it fixes and a recheck date. Every python image stage first runs `deploy/debian/upgrade.sh` on that table, which runs `apt-get install --only-upgrade` for every package in it and fails the build unless each is at least its floor: `libzstd1` at `1.5.7+dfsg-1+deb13u1` (CVE-2026-124851, DSA-6657-1), `libssl3t64`, `openssl` and `openssl-provider-legacy` at `3.5.10-1~deb13u1` (CVE-2026-107494, CVE-2026-124709), `libc6` and `libc-bin` at `2.41-12+deb13u6` (CVE-2026-136270, DSA-6693-1), and `login.defs` and `passwd` at `1:4.17.5-0+deb13u1` (CVE-2026-150246, DSA-6714-1). It then runs `apt-get dist-clean` as the base does.

A test requires the step directly after each python `FROM` and refuses a floor written into an image file. The image scan copies `/var/lib/dpkg/status` out of each built image without running it, reads each package in the table from that file with the runner's `dpkg-query`, and fails below a floor, on a package that is missing or not fully installed, or when the file is a link. The image still writes that file itself, as it does for trivy; the control on what an image file may do is review of the diff. CODEOWNERS names an owner for `**/Dockerfile*`, and for `/deploy/debian/`, which holds the table, but that owner's review is not required.

A test fails once a row's recheck date has passed or is more than 31 days away, the same window as `.trivyignore.yaml`. At the recheck, retire the row if the rule below holds, and otherwise move the date.

No image carries a JAR today. The scan runs with `--skip-java-db-update`, which makes trivy fail if one appears; then add the Java DB download to the database job (about 1 GB per cache entry, measured in run 45931977588).

The step upgrades only packages the image scan flags at HIGH or above; other pending Debian security updates in the base are left to the base image.

Remove a package from the step once every python stage pins a base digest whose installed version of it is at or above its floor, checked in the built image.

The `purls` in a `.trivyignore.yaml` entry do not narrow it for a finding without a PURL: trivy 0.76.2 matches such a finding regardless of `purls` (`pkg/result/ignore.go` lines 118 to 120), so only the literal path scopes it, and on 2026-12-17 every Go finding in the live-run image's kubectl carries a PURL.

### Why

The newest `python:3.13.18-slim` digest still ships `1.5.7+dfsg-1`, and its OpenSSL links libzstd. As of 2026-12-06 the tag's newest digest (`168d3a5d`, Docker Hub `last_updated` 2026-11-28) also ships OpenSSL `3.5.9-1~deb13u1`. On 2026-12-09 the tag still resolves to that digest, which ships glibc `2.41-12+deb13u5`. On 2026-12-17 it still does, and ships `login.defs` and `passwd` `1:4.17.4-2`. On 2026-12-23 the tag moved to `8ecf205d`, which ships every floor version on amd64 and arm64 (checked with `dpkg-query` on 2026-12-26); retiring the floors is a separate change. The Debian official images were updated 8 to 26 days apart from May to November 2026 (commits touching `library/debian` in docker-library/official-images), so waiting would block every merge behind the required image scan for up to weeks. A floor accepts later Debian fixes and later bases, which an exact pin refuses, and still fails loudly if the image would carry the affected version.

It covers only Debian's libzstd: the live-run image's `claude` and `agentgateway` binaries carry their own zstd, which this does not change.

### Bundled zstd

agentgateway v1.7.0 carries libzstd 1.5.7 without the CVE-2026-124851 fix, which is in zstd 1.6.0 (commit `0c9d297`, the only file it changes being `lib/decompress/zstd_decompress_block.c`); the CVE covers 1.5.1 through 1.5.7. This rests on its `Cargo.lock` and the vendored source, and strings in the binary only corroborate it. For `claude` 2.1.301 the same is inferred, not established: its exact build inputs are not public, so its libzstd version, whether libzstd is what decodes its responses, and whether it has the fix are unconfirmed.

Observed on the previous pin, `claude` 2.1.301 reports Bun v1.4.3 at revision `9ecafc1`, which oven-sh/bun does not have. The public `bun-v1.4.3` tag compiles zstd at commit `f8745da`, the v1.5.7 tag, with only a patch to its BMI2 probe; the binary contains that commit hash and strings matching libzstd's error messages. That is the evidence for the inference.

agentgateway v1.7.0 locks `zstd-sys 2.1.2+zstd.1.5.7`. Its vendored `zstd_decompress_block.c` is byte-identical to the one in `2.1.3+zstd.1.5.7`; it lacks `ZSTD_zeroLiteralsBufferPadding` and has 2 of the fix's 14 distinct added code lines (comment, blank and lone-brace lines excluded), while the one in `2.2.0+zstd.1.6.0` has all 14. Its `ruzstd 0.9.1`, used by `tiktoken`, is a separate Rust decoder, not libzstd. agentgateway v1.8.0 and v1.8.1 lock `zstd-sys 2.1.3+zstd.1.5.7`, which the paragraph above shows has the same unpatched libzstd 1.5.7; the decode run below was not repeated on v1.8.1.

agentgateway decodes zstd on LLM routes (`llm/mod.rs`), under the HTTP compression policy (`http/compression/mod.rs`), in OIDC session cookies after decryption (`http/oidc/session.rs`) and in MCP upstream responses (`mcp/upstream/streamablehttp.rs`, `mcp/upstream/sse.rs`, `mcp/session.rs`). Run on 2026-12-08, both the v1.7.0 linux-amd64 release binary and the arm64 variant of the v1.7.0 image then pinned decode an MCP upstream response sent with `Content-Encoding: zstd`, although the gateway asked for `identity`, and fail a malformed frame with libzstd's "Unsupported frame parameter". So an MCP upstream reaches the decoder: the loopback fake upstream in live-run, and the configured upstream of the quickstart `gateway`. All three quickstart agentgateway services, `gateway`, `gitea-mcp-tls` and `github-mcp-tls`, run this image; the two sidecars are HTTPS proxies with no MCP target and no compression policy, and whether they decode zstd was not tested.

Observed on the previous pin, `claude` 2.1.301 sends `Accept-Encoding: gzip, deflate, br, zstd` to its API base URL and decodes a zstd-encoded streaming response (run on 2026-12-08 against a fake API on loopback). So the API endpoint reaches a zstd decoder, not shown to be libzstd. In live-run, as launched and with the tools it exposes, `claude` reaches MCP only through the stdio shim: `run.py` (lines 510-519) passes only the generated stdio config with `--strict-mcp-config`, `--tools ""`, `--setting-sources ""` and a minimal environment.

As of 2026-12-08 no pin bump is known to fix either. agentgateway v1.8.0 and v1.8.1 (2026-12-01) lock `zstd-sys 2.1.3+zstd.1.5.7`; its main branch locks `2.2.0+zstd.1.6.0` since `c565a5f` (2026-12-07), which no release contains yet. claude-code 2.1.332 (npm `stable`), 2.1.337 (`latest`) and 2.1.339 (`next`) report Bun v1.4.6 at revisions `358d829`, `1ed812d` and `7fbdb33`, which oven-sh/bun does not have, and oven-sh/bun has no `bun-v1.4.6` tag. All three binaries contain strings matching libzstd's error messages but none of the v1.5.7, v1.6.0 or fix commit hashes, so their zstd is not established. Bun's main branch replaced libzstd with an in-tree Rust codec in `eaeb856` (2026-11-20), which `bun-v1.4.5` does not contain; that tag still builds zstd at `f8745da`.

The claude-code changelog for 2.1.325 lists "Fixed a security issue in how zstd-compressed responses are decoded", with no CVE, zstd version or Bun version named; it may or may not be this fix. No later entry through 2.1.339 names zstd (read 2026-12-08). On 2026-12-09 the owner chose to bump the live-run pin from 2.1.301 to 2.1.332 for that changelog fix. Its Bun v1.4.6 is still not public: oven-sh/bun has no `bun-v1.4.6` tag and no revision `358d829` (checked 2026-12-09). So whether the zstd in the pinned `claude` has the CVE-2026-124851 fix is not established.

Bump agentgateway to a release whose locked `zstd-sys` vendors all 14 of the fix's code lines, as `2.2.0+zstd.1.6.0` does. Make a further claude-code bump, or close this, only once its Bun is shown to carry libzstd with the full fix, or no libzstd. Recheck by 2026-12-26.

Accepted until fixed: the repo owner accepted this exposure on 2026-12-08. CVE-2026-124851 (NVD; GHSA-8hpw-86q9-rgx9, severity low, not reviewed by GitHub) discloses up to 64 KiB of the decoder's internal buffer, which may hold uninitialized memory or literals from earlier decompressions with the same context, to an attacker who can both submit the compressed data and observe the output. At the gateway every MCP upstream is a local container named in static configuration the agent cannot change: `127.0.0.1` in live-run (`run.py:336`), and in quickstart the stub upstream or the `gitea-mcp-tls` and `github-mcp-tls` sidecars, which proxy to `gitea-mcp` on `127.0.0.1:8080` and the pinned `github-mcp-server` v2.4.2 on `127.0.0.1:8082`. Sending that gateway a crafted frame takes a compromised local MCP container or an operator misconfiguration. At `claude` the accepted path is its remote API endpoint, the default Anthropic one. One way an attacker could observe leaked bytes, not tested: they land in a tool result and injected text asks the agent to echo them back. Whether residue from other sessions is reachable is not tested, and no proof of concept was run. At the recheck, with #130 kept open, the owner bumps the pins if a fixed release exists and otherwise decides the acceptance again.

No automated gate tracks this. trivy 0.74.0 finds no packages in the agentgateway binary, which has no cargo-auditable `.dep-v0` section (run locally on 2026-12-08; CI pins 0.76.2, not run on the binary), and the image scan checks only Debian's `libzstd1`. Tracking is #130 and the recheck date; a gate that fails when a pin drifts is a follow-up.

## D24. Channel authentication on the single host

### Decision

Plain http is allowed only to the literal addresses `127.0.0.1` and `[::1]`, in check-config, the client and the stdio proxy; `localhost` and a single-label service name are refused.

The quickstart serves TLS on every hop that carries a released credential, an agent's proof headers or a Gitea password:
- Agent to gateway: the gateway's MCP listener is `gateways.default` with `tls`. check-config allows only that listener, with `tls` holding only `cert` and `key`, and no `mcp.port` beside it. The client takes the CA as `cafile` and the proxy as `--gateway-ca`.
- Gateway to upstream: the stub serves TLS itself. gitea-mcp sits behind a sidecar built from the pinned agentgateway image, which owns the network namespace and serves TLS; gitea-mcp joins that namespace and binds `127.0.0.1`. For both, the gateway trusts only the install CA (`ca_file: install`, which bootstrap writes as `backendTLS.root`).
- gitea-mcp and bootstrap to Gitea: a Unix socket on a tmpfs volume. Gitea and bootstrap have no network; bootstrap runs `credential-check --unix-socket` (D25) over the same socket.

The `certs` init service makes the CA in memory, signs one leaf per TLS service, writes each leaf key mode 0440 in its service's group, and discards the CA key. A later run keeps a complete set; `certs issue --reissue` makes a new CA and set and deletes the earlier generation, keys included.

A reissue is not atomic across the volumes: each `current` switch is atomic, the set of five is not, since each service mounts only its own key volume. Instead it fails closed: a run interrupted after it writes the new generation leaves a volume with two generations, or volumes on different generations, which the next run refuses until `certs issue --reissue` recovers.

`cert-watch` turns unhealthy 30 days before a certificate expires and when a service serves an older one.

### Why

The earlier rule trusted a single-label name over plain http to resolve inside the host's container network. An absent name falls through to the host resolver, for example while its container restarts, so the name does not fix the peer; the kernel does fix a loopback peer. `localhost` is a name too: the client and the gateway resolve it after the check, and a hosts file or resolver can point it off loopback. TLS with a pinned CA fixes it on every other hop.

A CA key that is never written cannot be taken from the host later; the cost is that revoking a leaf means a reissue and a new `ca.pem` for every client. A sidecar from an image already pinned adds no image to the supply chain, and sharing its namespace keeps gitea-mcp's plain http on loopback.

Mutual TLS to upstreams was rejected, since the released credential already authenticates the gateway; automatic rotation, ACME and SPIFFE are fleet and multi-host concerns.

Public `https` upstreams keep the system roots, since the install CA signs only names in the stack. The OTLP hop to Jaeger stays plaintext; it carries docket metadata, never arguments or credentials. TLS adds no defence against prompt injection. See [THREAT_MODEL.md](THREAT_MODEL.md) and [UPGRADE.md](UPGRADE.md).

## D25. Provider privilege check before a credential is stored

### Decision

For a Gitea upstream, `agent-bailiff credential-check` reads the header value on stdin and asks the provider what the token can do: `GET /api/v1/token` for its scopes, then `/repos/search` filtered to private repositories and again unfiltered, paged under one deadline (`--timeout`, default 10 seconds) and an item cap (`--max-repos`, default 1000); the quickstart upstream config sets them with `check_timeout_seconds` (at most 60) and `max_repos` (at most 10000). It refuses a token whose scopes go beyond `required_permissions` (`write:x` covers `read:x`, `all` is always broader, `public-only` narrows and never grants), any reached repository outside `binding_resource` that is private or whose owner has `limited` or `private` visibility, a provider that does not answer within the deadline, a redirect, paging that drifts between pages, and a 429, each with no retry. Its messages never include the token, and name only scopes and repositories that match their expected form.

A pass prints the sha256 of the header value; `put-credential --expect-fingerprint` stores only a value with that fingerprint. The check runs with no store or key encryption key; `put-credential` stays offline.

`--unix-socket` reaches the provider over a Unix socket instead of the network: the API URL must then be `http`, its host is only the `Host` header, and the loopback rule for plain http does not apply, since no network hop carries the token.

`put-credential --accept-broader` stores a token the check refused, with `broader` in the row's exception set, and logs a warning. The set is sorted and comma-joined in the `exception` column and in the encryption context (D22), and the custodian dockets it as `credential_exceptions` on each release entry, `unredactable` included; an empty set leaves the field out.

In the quickstart, `bootstrap` checks the token over Gitea's Unix socket (`provider_api_url` `http://gitea/api/v1`) and `credential-put` stores it, both with no network, running as a pair over an in-memory volume only their uid can read. Bootstrap marks the volume when it starts, and `credential-put` waits 300 seconds for the checked token from that mark; every Gitea call, wait and check bootstrap makes before the hand-off gets at most what is left of a 295 second budget that starts before the mark, and bootstrap refuses rather than mint a token, start a check that the budget cannot cover, or hand off once it is spent.

Every Gitea request ends at its deadline, connect and send included, and the hand-off needs at least 1 second left to start.

After a refusal bootstrap writes `refused` first, so `credential-put` stops waiting, then deletes a minted token under its own 30 second deadline; a failed or interrupted delete is added as a note to the first error, not raised in its place.

Bootstrap deletes nothing once it has handed off the token, which it records in memory as it writes `checked` and never infers from `checked` on disk, since `credential-put` removes that file after storing the token; it then writes no `refused` either, since `credential-put` looks for `checked` and `refused` in turn and could miss `checked`, then find a `refused` written after it, storing nothing while the token stays live; it refuses to start beside a `checked` left by another run.

Bootstrap runs as PID 1, which the kernel sends no signal it has no handler for (pid_namespaces(7)), so without one a compose stop's SIGTERM did nothing and the SIGKILL 10 seconds later skipped this cleanup; bootstrap now raises a `Stopped` error on the first SIGTERM or SIGINT, outside the `Exception` hierarchy so no ordinary handler swallows it, that takes the same refusal path from the wait for `ready` until the hand-off and exits 1, and its compose `stop_grace_period` of 45 seconds covers the 30 second delete. Later signals are only recorded, so none cuts the `refused` mark or the delete short, and a first one that lands while `checked` is written is held until the hand-off is recorded, so it never deletes a handed-off token; a first one that lands as another error enters the refusal path, before stops are held there, is caught one handler further out, so the refusal still runs, once; SIGKILL after the grace stays the bound. `init: true` alone was rejected: it forwards SIGTERM to a child that still has no handler, so the cleanup is skipped all the same. Blocking SIGTERM with `pthread_sigmask` around the `checked` write was rejected: it masks only the calling thread, and with a second thread alive the Python handler still ran in the main thread while it was blocked (Python 3.13 on macOS); Gitea requests run a watchdog thread.

A stop while bootstrap waits for the store report or retires older tokens, with `credential-put` stopped too, leaves the minted token unstored in Gitea until a later successful run retires it, as does a stop timeout under the grace or a `docker kill`.

`credential-put` waits at most about 660 seconds: 300 for the mark, 300 for the checked token, 60 for `put-credential`.

The hand-off files carry no run identity, so one pair runs at a time per volume; two concurrent pairs on one volume, or another same-uid writer, are not detected, a non-goal here that [#151](https://github.com/agent-rails/agent-bailiff/issues/151) tracks.

Bootstrap replaces the stored token only when the check refuses it as `broader_scopes` or `token_rejected`; any other refusal aborts and keeps the stored token. It mints the replacement under a name unique to the run and deletes no token before the replacement is stored: once `credential-put` reports it stored, bootstrap deletes by id every other token named `bailiff-quickstart`, or `bailiff-quickstart-` and 16 hex characters, and if the check refuses the replacement or a later bootstrap step fails, it deletes only the replacement, by id, so the stored token stays live.

A store result in doubt never deletes the replacement: if `put-credential` fails or does not finish, `credential-put` reads the store back and reports the replacement stored, exiting non-zero, when the store holds its fingerprint, and not stored otherwise; only a not-stored report deletes it, and a report that does not reach bootstrap within its deadline fails bootstrap and leaves the replacement in Gitea.

A run that keeps the stored token deletes the other tokens of those names, sparing the one whose `token_last_eight` matches the stored token, so a replacement left in doubt is deleted on the next run unless the store holds it; a failure to list or delete fails bootstrap.

To list or mint tokens, every run that mints or keeps a token first resets the `agent` user's Gitea password to a new random value with the admin password.

A minted token whose answer is lost or malformed is deleted by its exact name, on the first page that lists it, before bootstrap fails; a token Gitea lists or mints without a positive integer id fails bootstrap and is neither deleted nor named.

After a refusal the store holds the last token that passed, and the custodian, whose dependency on the pair stays optional for the stub upstream, still starts and releases it; `docker compose up --wait` exits non-zero, and the operator must act on that exit code.

### Why

The upstream receives the credential on every allowed call, so what the token can do is what a compromised upstream can do with it. The primary bound is the token's user: a dedicated non-admin bot user that can read only the repositories the bindings cover, as the quickstart's `agent` user is.

Gitea scopes are per category and capped by that user's rights, so the check bounds reach by the binding resource, not by the task. Repository names are compared case-folded and renames are not followed. The check reports what the provider says at the moment it runs: rights granted to the user later, a repository renamed into the binding's name, or an organization made `limited` afterwards are not seen until it runs again. Reach into a `limited` organization comes with any account on the instance, not with this token; the fixes are that organization's visibility or `--accept-broader`.

Only the operator links the check to the store: the fingerprint catches a wrong token, it does not attest that the check ran.

Running the check inside the custodian would put the key encryption key on a networked process, and a signed check result would need a new key and trust root for one provider.

An earlier release cannot decrypt a row stored with an exception set; see [UPGRADE.md](UPGRADE.md#credential-checks). See [THREAT_MODEL.md](THREAT_MODEL.md) for the residuals.

## D26. A bounded wait on the credential store

### Decision

A read of the credential store, `CredentialStore.get` or `check`, waits at most 1 second (`READ_WAIT_SECONDS` in `custodian/store.py`) for the store's in-process lock, and then at most 1 second for a lock another connection holds on `credentials.db`, about 2 seconds in all.

The store sets its connection's SQLite busy timeout to 1 second for the read and back to 30 afterwards, both under the in-process lock.

Everything else keeps the 30 second busy timeout (`BUSY_TIMEOUT_SECONDS` in `custodian/files.py`): opening either file, `put`, and every use of `claims.db`. Both files stay in rollback-journal mode.

A read that runs out of either wait raises `CredentialStoreBusy`, a subclass of `CredentialUnavailable`, with the message `credential store is busy; retry`; the custodian refuses that release as `store_busy`, before the claim, so the operation can still be released on a later attempt.

Nothing retries inside the custodian, and the bound is not a config key. The agent still sees `release_refused`; the reason is in the docket and the custodian's log.

The quickstart bootstrap fails on a busy read; it does not treat it as "no credential stored".

A `check-credentials` or bootstrap run that finds the store locked as it opens it still waits up to 30 seconds and fails with `cannot open the credential store at <path>: it is busy (SQLITE_BUSY)`. See [UPGRADE.md](UPGRADE.md#store-lock-wait).

### Why

In rollback-journal mode a writer that is committing shuts out every reader, and a writer waiting behind a reader shuts out new readers while it waits ([File Locking And Concurrency In SQLite Version 3](https://www.sqlite.org/lockingv3.html)).

With a 30 second timeout on reads, a `put-credential` waiting behind a long read in another process kept a release waiting for up to 30 seconds, the request timeout of the quickstart gateway, and a store locked for longer was refused as `credential_unavailable`, the reason for a credential that is missing or does not decrypt.

The in-process lock made it worse: a read held the lock while SQLite waited, so reads queued and each began its own wait, the sixth of six waiting six timeouts. A short bound on reads turns the stall into a refusal an operator can tell apart.

The bound covers reads only because the release path is what stalled: a shorter wait for writes, for opening a file or for `claims.db` would make `put-credential`, service start and the canary deny write fail where they wait today, for no gain on that path.

Commit time was measured only on a macOS laptop, not on deployment storage: a store whose commits take longer than 1 second refuses releases during each write, which shows as `store_busy` in the docket. Each refused release writes one docket entry, so a client that retries against a busy store writes one entry per attempt.

### Rejected

Write-ahead logging was rejected for now. It would let readers run during a commit, but it changes the journal mode stored in each file, adds `-wal` and `-shm` files beside it that the owned-file checks do not pin, and breaks a backup that copies the one file ([Write-Ahead Logging](https://www.sqlite.org/wal.html)).

Retrying inside the custodian was rejected: it restores the stall it replaces.

A second connection for reads was rejected: another process's pending or exclusive lock blocks it exactly as it blocks the first.

### Revisit when

If `store_busy` refusals become common, revisit write-ahead logging with those costs in the plan.

## D27. Response admission: claim, then size, then slot

### Decision

The redactor handles a `tools/call` result in a fixed order. It first takes the in-flight entry for the clearance (D20), which frees the entry on every later exit. The custodian then refuses a result over 2 MiB (`MAX_RESULT_BYTES`) as `response_oversize`. Only then does the call take one of 16 admission slots, or get shed with `RESOURCE_EXHAUSTED`, and wait for one of `response_workers` (default 4, at most 16) scan worker processes (D29). A redacted result may be up to 4 MiB (`MAX_REDACTED_BYTES`).

A result with no entry is refused as `response_unmatched` before it takes a slot; at most 4 such refusals are recorded at once (`UNMATCHED_RECORD_LIMIT`), and one that arrives while 4 are being written is refused without a signature check or a docket entry and counted in a log line written at most once every 10 seconds.

check-config refuses a gateway `maxBufferSize` over 2 MiB. [AGENTGATEWAY.md](AGENTGATEWAY.md#response-check-order) has the order as a diagram.

### Why

The earlier order took the slot first and the entry last. A call shed for lack of a slot, or abandoned while it waited, left its entry and the released credential in memory until `inflight_ttl`, and counted against `inflight_max` and the tenant's share, so shed results could refuse later releases as `inflight_full`. A result with no entry held a slot and a scan worker's queue place before it was refused. Taking the entry first removes both.

The input cap matches the body limit agentgateway v1.8.1 already enforces, so the redactor no longer accepts scans the gateway never delivers: one 2 MiB result (an array of empty objects) peaked at 54 MiB of Python heap in the scan, measured with `tracemalloc` on 2026-11-29. The output cap stays at 4 MiB because redaction escapes a redacted string's characters outside ASCII and returns UTF-8, so it can grow a result.

The gate on unmatched records exists because claim-first moved that record ahead of the slot: without it a flood of unmatched or replayed results, or every result in flight across a custodian restart, would put up to 32 gRPC threads into docket appends behind the client lock releases use.

The limit of 4 comes from a probe on the prototype over the Unix socket at 115 unmatched results per second: limit 1 lost 34% of records, 2 lost 8%, 4 lost 0.2%. It was not measured through agentgateway.

The 0.2% was not reproduced for results sent in groups. `test_release_latency_under_an_unmatched_flood` in `tests/test_redactor_load_bench.py` reran limit 4 on 2026-12-02 (four runs, one laptop shared with other work, load average 4 to 8 at the start of each run, 8 sending threads, without agentgateway). The figures here and under "At 10 times the load" are the ranges seen in those four runs, not bounds. The bench schedules its threads to send either at the same moment or evenly spaced; it does not record when each call arrived. At 115 a second with the threads evenly spaced, 0 to 0.3% of unmatched results left no record, both called in process and sent to the redactor socket from another process. With the 8 threads sending at the same moment at the same rate, 22 to 30% left no record over the socket and 32 to 44% in process, which is consistent with a group of 8 meeting a limit of 4.

### Memory bound

The bound is not "16 slots times the body cap". The gRPC server deserializes each `McpResponse` (up to grpcio's 4 MiB receive limit) on one of 32 threads before the handler runs, so up to 32 bodies, 128 MiB, can be held whatever admission decides. The parse now runs in scan worker processes (D29), each capped at 256 MiB of address space on Linux; the worst 2 MiB result measured peaked at 111 MiB in one worker, so the default 4 workers add up to about 444 MiB beside the custodian, and 16 to about 1.8 GiB; the container limit must cover them, since `oom_score_adj` only makes a worker the OOM killer's preferred victim. A result with an echo is no longer parsed again in the custodian unless an echo is in a key: the custodian decodes the result and the strings its worker located (D29). The worst of the 2 MiB shapes measured on 2026-12-09 with `tracemalloc` peaked at 57 MiB in the custodian (123,351 twelve-character keys with an echo in a key, which adds the full parse), 39 MiB with an echo in a value among 139,808 twelve-character strings, and 8 MiB with an echo in a value beside an array of empty objects, against 54 MiB for the earlier rewrite of that array; with an echo in each of 74,898 strings it peaked at 40 MiB. The locate request peaked at or below the first scan in the worker in each shape measured (50 MiB against 54 MiB for the array).

### At 10 times the load

Results beyond the 16 slots are shed after the upstream acted; each has already freed its entry, so releases are not refused for it. At 1150 unmatched results per second the planning estimate was 34% of records lost at limit 4. The 2026-12-02 runs above measured more over the socket: 47 to 49% left no record with the flood alone (it reached 1025 to 1080 a second) and 56 to 57% with 1000 back-to-back releases beside it (924 to 936 a second). Called in process, 22 to 27% left no record alone and 44 to 47% beside the releases. The ranges for the two thread schedules overlapped at this rate. The count line keeps the flood visible. Up to 4 unmatched appends at once share the docket client lock with releases: one release took 2.4 ms p50 and 3.3 to 3.6 ms p99 with no flood, 2.4 to 3.0 ms p50 and 4.3 to 9.6 ms p99 at 115 a second, and 9.5 to 9.7 ms p50 and 14.2 to 16.5 ms p99 at 1150 a second over the socket (6.2 to 6.5 and 9.7 to 12.0 ms in process). Unmatched results are refused at the claim and never scanned, so these runs say nothing about scan capacity. D29 moves the scan off the request processor's GIL; in the two-tenant bench the worker arms shed at most 1 result at the 16 slots, while an upstream that echoes the credential in every large result still fills them (D29, Not goals).

### Not goals

- Fairness between tenants, superseded by D32. A per-tenant share was first planned and dropped: in the planning bench of 2026-11-29, with real scans, the noisy tenant never held more than one slot at a time, so the share did not bind, and the victim's refusals came from gRPC's concurrent-call limit before the handler ran. A bench through agentgateway on 2026-12-02 timed each stage of a call ([AGENTGATEWAY.md](AGENTGATEWAY.md#credential-echo-redaction)): as deployed, the victim's delay lay between the upstream writing its answer and the redactor's handler starting, the last mark recorded for each lost victim call was the upstream's write, and the handler's 16-slot limit shed nothing, so a share of 4 or more of those slots would not have bound. Where the results were lost was not traced. With the relay bypassed the noisy tenant filled all 16 slots in one of three runs, so a per-tenant share was not ruled out there. Later arms whose noisy results stall or crash the scan worker showed one tenant's results shedding another's at the 16 places (D32), which adds the share.
- A docket record for a shed or abandoned result. The entry is freed, the shed and abandon counts are logged at most once every 10 seconds, and the docket gets no entry naming the operation. The client reports `OutcomeUnknown`.
- A docket record for every unmatched result. The record is best-effort: a result refused while 4 records are being written leaves no entry naming its operation, and because a clean result writes no entry either, the docket cannot show which released calls were refused this way. The count line and the client's `OutcomeUnknown` are the only traces.
- Bounding a hung docket sink. A refusal's append runs on the calling thread before the refusal returns. A sink that does not answer holds up to 4 unmatched records, up to 32 input `response_oversize` records, which are appended before admission, and every scan-path refusal, and with them the scan workers. The docket client's timeout (5 seconds by default) applies to each blocking socket call and is not a deadline for an append: an append connects, sends and reads in a loop, fetches the head first when it has none and again after a chain refusal, and waits for one client lock with no timeout. A sink that keeps answering slowly, and the queue on the lock, therefore have no overall bound.

### Rejected

Freeing the entry from the shed path instead of claiming first (leaves the unmatched result holding a slot, and needs a second lookup); a blocking or timed wait on the unmatched gate (puts a wait back on the overload path); naming the tenant in the count line (the tenant is known only after the signature check that branch skips); raising grpcio's receive limit to carry a larger input cap (the gateway refuses the body first).

## D28. Echoes outside the result, and streams past the in-flight window

### Decision

agent-bailiff does not enforce that agents reach the gateway only through the bailiff client or the stdio proxy, and nothing in the gateway or the custodian sets a deadline on a whole call; the client's read deadline (30 s by default, counted from the response headers) ends only its own wait. With agentgateway v1.8.1 it narrows both gaps instead:

- check-config requires `frontendPolicies.accessLog.remove` to include `mcp.error.message`, refuses `config.logging` keys other than `level` and `format`, and refuses `config.tracing` and `config.metrics`, so the measured access line does not keep the upstream error message.
- The client and the proxy report a JSON-RPC error as `OutcomeUnknown` without its text and skip stream messages for other ids.
- A result that arrives after `inflight_ttl` is refused as `response_unmatched` and, within the limit in D27, recorded under decide's entry when the clearance verifies.

Revised 2026-12-26: a client that reaches the gateway directly, the agent's own uid included, no longer gets JSON-RPC error text or event-stream side messages; the gateway's response transformation withholds both (D35). An upstream can still act on a call whose result is later refused ([THREAT_MODEL.md](THREAT_MODEL.md#residual-risks)).

### Why

v1.7.0 has no enforcement point for either.

- A gateway listener binds an IP address (`gateways.*.bindAddress` in the v1.7.0 config schema), so a listener the agent uid cannot open is not available.
- Client certificates on the agent listener (`tls.root`) would bind the gateway to a client key, but the agent user runs the proxy ([ADOPT.md](ADOPT.md)), so the agent could read that key and nothing would be kept out. check-config allows only `cert` and `key` there (D24).
- The schema's MCP timeout policy has three fields. `requestTimeout` and `backendRequestTimeout` stop applying once the response headers arrive, and `responseIdleTimeout` bounds the gap between body frames, so a stream that keeps sending is not cut (`tests/test_agentgateway_e2e.py`). The schema's other timeout fields do not bound a whole response either, read from the v1.7.0 schema and source and not run: `mcp.targets[].policies.http.requestTimeout` sets the same backend request timeout, and check-config refuses it; both `maxConnectionDuration` fields let an in-flight request finish.
- A deadline in the custodian would not stop an upstream that has already acted. The `response_unmatched` entry, when it is recorded (D27), tells the operator which call to reconcile.
- The response hook does not run on errors or side messages. The upstream issue is agentgateway#4245; agentgateway#4345, which would close it, was open and unmerged on 2026-11-29.

The control against an upstream that echoes its credential stays a short-lived, target-bound credential where the target supports one (D20); target-bound minting is deferred.

### Revisit when

agentgateway ships response processing for errors and side messages (#370); it adds a listener or a deadline that can enforce either boundary; or a deployment runs the proxy under a uid the agent cannot use.

### Rejected

Client certificates on the agent listener today (the agent holds the key); a custodian-side call deadline (cannot undo an upstream action, and adds a refusal on calls that would have completed); our own patch to agentgateway (a collaborator's review of agentgateway#4345 on 2026-11-20 asks for an explicit error slot and per-method opt-in for notifications and server requests, the shape the redactor needs; no commit had followed it by 2026-11-29).

## D29. Scan call results in worker processes

### Decision

The custodian no longer parses a call result in its own interpreter unless an echo is in one of its keys. `response_workers` (default 4, at most 16) exec'd worker processes strict-parse each result and return its keys and strings joined by NUL; the custodian searches those bytes for the released credential's forms (D20). Only on a match does it ask the same worker to locate the result's strings of at least 12 characters, check that table and replace the strings that hold an echo in the upstream's bytes (see Locate on an echo below). The forms never leave the custodian. A worker failure refuses the result as `response_internal_error` by the deadline; the failed worker is killed and the next result to take its slot starts a new one, so the failing call does not hold an admission slot for a restart. In the custodian each result has one 5 s deadline that covers the wait for a worker, any replacement start, the scan and any locate request; a result with less than 300 ms left starts no replacement and is refused. The deadline is soft: the child's spawn and the kill and reap of a failed child are not timed, measured at most 18 ms late on one host. Workers start with an empty environment, `cwd` `/`, no inherited descriptors, a 5 s deadline per result, and on Linux a 256 MiB address-space cap and `oom_score_adj` 1000; each scans a probe result before it takes one. [AGENTGATEWAY.md](AGENTGATEWAY.md#scan-worker-processes) has the operating details, upgrade and rollback.

Workers share the custodian's trust domain: same uid, so a parser exploit can open the key file and the credential store, and every worker sees every tenant's results. The process boundary stops accidental inheritance only. Keeping the forms out of the worker and checking its locate table guard against a faulty worker, not a compromised one, which can read the credential store directly. D36 supersedes this paragraph on Linux: each worker serves at most 32 results of one tenant under a seccomp allowlist.

### Why

In the two-tenant bench (D27, [AGENTGATEWAY.md](AGENTGATEWAY.md#credential-echo-redaction)) the scan holding the request processor's GIL cost the victim tenant seconds before the redactor's handler and lost calls; with the scan replaced by a GIL-free sleep both mostly went away on emulated Linux. Measured on macOS, 2026-12-05, three runs per arm, through the relay (load average 4 to 10, results just under 2 MiB for the noisy tenant):

| Arm | Victim calls with no result | Release p99, times solo | Upstream write to handler, p50 | Noisy results per run |
|---|---|---|---|---|
| in process, 1 slot | 22/48, 24/49, 28/55 | 25.0, 17.2, 21.8 | 2.68 to 2.85 s | 366 to 380 |
| 4 workers | 21/60, 22/63, 6/50 | 13.7, 16.5, 11.3 | 1.61 to 1.67 s | 563 to 612 |
| 16 workers | 25/65, 8/49, 28/69 | 13.6, 11.9, 11.8 | 1.65 to 1.69 s | 586 to 640 |
| 4 workers, credential echoed in every noisy result | 27/37, 22/32, 15/27 | 59.9, 67.5, 68.7 | 4.93 to 5.13 s | 193 to 195 |

On macOS no arm meets the bar set for this change (no victim call without a result, release p99 at most 10 times solo), and neither did the GIL-free stand-in of 2026-12-04 (12 to 18 lost victim calls, release p99 9.1 to 10.4 times solo), so the remaining macOS loss is not the scan's. The worker arms shed nothing at the 16 slots, where the stand-in shed 14 to 20. The custodian's own work per 2 MiB result with workers is about 5 to 6 ms (pipe I/O and the search).

Measured in an amd64 `python:3.13-slim` container emulated on the same arm64 host (OrbStack, kernel 7.2.12, 2026-12-05, two runs per arm, load average 1.6 to 12, the worker address-space cap raised to 1 GiB inside the container because emulation needs more than 512 MiB; the 2 MiB scan alone takes about 270 ms against 152 ms native, so timings are not deployment figures):

| Arm | Victim calls with no result | Release p99, times solo | Upstream write to handler, p50 | Noisy results per run |
|---|---|---|---|---|
| in process, 1 slot | 16/29, 20/33 | 24.3, 16.9 | 2.53 s, 2.64 s | 451, 446 |
| 4 workers | 0/24, 0/24 | 5.3, 4.6 | 6.3 ms, 6.1 ms | 670 of 670, 668 of 668 |
| 16 workers | 0/24, 0/25 | 4.1, 4.4 | 17.8 ms, 12.6 ms | 662 of 662, 661 of 662 |
| 4 workers, credential echoed in every noisy result | 13/17, 14/18 | 35.0, 32.2 | 236 ms, 1.01 s | 143, 141; 306 and 284 shed or abandoned at the 16 slots |

On emulated Linux both worker arms meet the bar, the four-worker default included; 16 workers gave no further gain. With an echo in every result the bar is missed (see Not goals).

Victim p50 stays above 68 times solo in every arm on both hosts; the time lies before decide and is tracked on #216.

### Locate on an echo

Decided 2026-12-09 (#226). The echo arm above showed an upstream that echoes the credential in every large result forcing the custodian to parse each one again, holding its GIL. Now, only when the first reply holds a form, the custodian sends the same worker a locate request for the same result under the same deadline, so the worker learns one bit: whether the result held an echo. Workers share the custodian's uid, so that bit gives a worker nothing it could not read.

- The worker strict-parses the result again and replies with the offset, in the decoded text, of the opening quote of every key and string of at least 12 decoded characters, 4 bytes each. The reply is capped at 559,240 bytes (`MAX_LOCATED_BYTES`, 4 times 2 MiB divided by 15): such a string needs 12 characters, 2 quotes and a separator or closer, at least 15 bytes in UTF-8 and more in UTF-16 or UTF-32. The densest UTF-8 result fills the cap exactly; the densest UTF-16 result needs 279,616 bytes.
- The custodian decodes each listed string itself, so a listed string always matches the result's bytes. It refuses the result as `response_internal_error`, with a docket entry under the release, when the table ends inside an offset, an offset is out of bounds, before the end of the previous string or not on a quote, the text there is not a JSON string, or the listed strings hold a different number of echoes of any form than the first reply. Every entry is checked against these, not only those with an echo.
- Before it replaces a string, the custodian scans the text it keeps before that string, from the start of the result or the end of the previous replaced string, as whole JSON strings and text outside them (`OUTSIDE_STRINGS`), and refuses the table the same way unless the entry opens a string. An entry at a closing quote or an escaped quote passes the checks above, because the text from there to the next quote decodes as a string, and a form made only of characters that occur outside strings (digits, `-+.eE`, whitespace, `,:[]{}`, the letters of `true`, `false` and `null`) can be counted there in place of the string that holds it.
- The custodian replaces each string that holds an echo with its redacted form, ASCII-escaped, and keeps the upstream's bytes around it. The result is returned as UTF-8. When an echo is in a key it parses the spliced result once, to refuse keys made equal by the redaction as `response_unreadable`, as the earlier rewrite did.
- A seeded differential (seed 179, 2,000 generated results, each encoded in UTF-8, UTF-16-LE or UTF-32-BE, at least 100 each refused, passed and redacted) checks that the splice gives the same outcome, hits and parsed document as the earlier whole-document rewrite, which stays in `echo.redact` as the reference.

What a lying worker can do: given a truthful first reply, a lying table can only get the result refused or get the same splice an honest table gives. Every replaced entry opens a string by the custodian's own scan and ends at that string's closing quote, the echo count rules out skipping a string that holds an echo, and an entry that is not a string but holds no echo is decoded and counted but never replaced. The count holds only because no form contains NUL, the character both replies join strings with: a table that leaves out the string holding an echo makes the strings around it neighbours, so a form with a NUL could be counted across them and the echo returned unredacted. D22 therefore refuses a credential with a NUL in any form, `needles` drops a form with one (a credential stored with `--accept-unredactable` has that form not redacted, as a short form is), and `splice` raises on a needle with one. The spliced result is the upstream's text with whole strings replaced by JSON strings, so it is JSON whenever the upstream's result is. A seeded test (seed 226, 600 results with forms made of digits or of `true`, `false` and `null`, 20 tables each made of up to 3 entries at random quotes and a random subset of the honest entries) checks that every such table is refused or splices as the honest table does. A worker that lies in its first reply can hide an echo, which any design that lets a worker find echoes allows, or call a result readable that is not JSON; the custodian then returns it, or splices it, without checking that it is JSON, as it returns a result with no echo unchanged.

In the two-tenant bench with the credential echoed in every noisy result (macOS, 2026-12-09, 4 workers, through the relay, 6 runs per arm, 3 of them interleaved), the victim's release p99 was 123 to 746 ms after against 723 to 1,540 ms before, and lower after in each interleaved pair; the noisy tenant completed 83 to 419 results per run after against 30 to 159 before. The noisy scan p50 did not move consistently (176 to 1,219 ms after, 384 to 1,300 ms before). The host load average was 13 to 123, so these runs are not comparable with the tables above, and no arm met the bar.

At 10 times the echo rate the four workers, each doing two parses per echoed result, saturate first, and the 16 admission slots then shed results after the upstream acted, the echoing tenant's first once it is past its share (D32). Raising `response_workers` moves the limit to the custodian's GIL, where the splice of a 2 MiB result with one echo took 14 to 102 ms with the echo in a value and up to 119 ms with the echo in a key, against 117 to 405 ms for the earlier rewrite (best of 3 per shape on the shapes in D27, macOS, 2026-12-09, host load average 9 to 10). Before the scan for the opening quote, the same shapes took 0.3 to 71 ms and up to 104 ms; the scan of the text before an echo costs up to about 32 ms of that on 2 MiB. An upstream that echoes the credential in every result is a leak to act on, not only a load. Since D31 an echoing credential costs one burst: the results already in flight plus one scan of its tenant's stored credentials per stored generation (about 100 to 140 ms per 10,000 rows, measured on macOS 2026-12-16 and on Linux 2026-12-19, both under load), after which its releases are refused before the upstream acts.

The splice does work for each string it replaces, so a result where every string holds an echo costs more than one echo among many strings. On a 2 MiB array of 74,898 strings (macOS, 2026-12-09, host load average 12 to 13, best of 7, 3 runs each), the splice took 194 to 196 ms with an echo in every string against 93 ms for the earlier rewrite, and 36 ms with one echo against 67 to 68 ms. Profiling showed most of the first spent searching each echoed string again for every form after the count had found it. The splice now searches the joined strings once and marks each string from those matches, which brought it to 150 to 151 ms with an echo in every string, still slower than the earlier rewrite's 94 ms, and 57 ms with one echo, against 71 ms, after the scan for the opening quote. Its heap peak with an echo in every string rose from 36 to 40 MiB. No bound or cutoff is set for the number of echoed strings; that is the owner's decision. These figures are from macOS only; Docker was not answering on the host, so there is no Linux measurement.

### Not goals

- Fairness between tenants beyond the shares in D32.
- Load from results without an echo, and sizing `response_workers` for it (#272). D31 bounds only the work an echoing credential causes.

### Rejected

More scan slots on threads (the scan holds the GIL, so 2 slots gave no gain on 2026-11-27); an in-process early return that parses once and searches the strings (2.3 to 2.7 s before the handler on emulated Linux, a third to half of victim calls lost); a shorter switch interval (9 of 14 victim calls lost on emulated Linux, 2026-12-04); sending the credential forms to the worker (puts released credentials in a second process); `fork` of the custodian (inherits keys, the store handle and threads); a locate table that also carries each string's bytes (the custodian must decode every entry to check it, so the bytes add nothing and a larger reply cap); re-serializing the whole echoed result compactly, as the earlier rewrite did (needs the full parse the locate request avoids); locating every string on every result (the worker would do the second parse with no echo to redact).

### Revisit when

Each result pays for a worker start (D36). On Linux with the filter on, workers are now forked from a zygote (D36, amendment: zygote), which was built when the quickstart load run shed calls at 32 clients with started workers. Start more than one zygote, each forking for a share of the workers, when the fork-lock wait p99 in the custodian's `scan worker stats` line passes 50 ms, or the sustained result rate passes half of the measured rate of one zygote (D36, amendment: zygote). The zygote must never hold a key, a credential or a result: every worker inherits its memory.

## D30. Speak only MCP 2026-07-28 at the gateway

### Decision

The client speaks MCP 2026-07-28 only: no `initialize`, no session, `_meta` and the `mcp-protocol-version`, `mcp-method` and `mcp-name` headers on every request (contract v2, [CLIENT.md](CLIENT.md#protocol)). check-config requires an agentgateway `authorization` rule that answers with 403, before decide or the upstream sees it, any request without exactly one `mcp-protocol-version: 2026-07-28` header, any client notification and any message without a method ([AGENTGATEWAY.md](AGENTGATEWAY.md#mcp-protocol-version)). Decide passes only `tools/list` untouched and refuses `initialize` and `ping`.

A route may carry a `headers` map from schema arguments to header names. On a released `tools/call` the custodian sets `mcp-param-<header>` from the call body and no agent-sent `mcp-param-*` reaches the upstream on a request. `agent-bailiff routes generate` drafts the map from `x-mcp-header` annotations, and `agent-bailiff routes probe` checks an upstream before deploy; the quickstart runs the same check as `upstream-check` before the gateway starts.

Upstream requirement: an upstream behind the gateway must serve 2026-07-28 without a session and answer `tools/list` without the agent's credential, directly or through a sidecar such as the quickstart's `github-mcp-tls`. The probe fails an upstream that answers with HTTP other than 200, a JSON-RPC error, an `Mcp-Session-Id`, a listing without `resultType: complete`, or annotations that differ from the routes. Re-run the probe on every upstream pin change.

### Why

For a stateless `tools/call` at `2025-06-18` or `2025-11-25` without a session, agentgateway v1.8.1 sends its own `initialize` and `notifications/initialized` upstream first; neither passes decide, and a call cost three upstream round trips. Under 2026-07-28 a call is one round trip and every request the client causes passes decide. Measured against the pinned v1.8.1 binary (`tests/test_agentgateway_e2e.py`): legacy requests, missing, duplicated, comma-joined or future version headers, and GET or DELETE without the header get 403 and reach neither decide nor the upstream; a 2026-07-28 `tools/call` reaches the upstream once, as the only request. Client notifications and client JSON-RPC responses run no processor in v1.8.1; without the notification and method terms they reached the upstream with the agent's `mcp-param-*` and `x-bailiff-*` headers. With them, each gets 403 and reaches neither decide nor the upstream. The client sends neither.

The predecide bench gained a 2026-07-28 arm and keeps the legacy arm, whose gateway config fails check-config. The two arms were not compared: on 2026-12-23 three runs of the 2026-07-28 arm on a host shared with other agents failed the contention thresholds in two runs, so no numbers are recorded here.

### Not goals

- N1 residual: the rule is config and check-config runs at startup only. agentgateway v1.8.1 reloads its watched config file, and a write that drops the rule takes effect without a restart (measured once while planning, not pinned by a test). Validating the rule on every rollout and reload is tracked in #360.
- N2: answers to server-initiated requests (`elicitation/create`, `sampling/createMessage`) cannot reach an upstream through the gateway, since the rule refuses every message without a method. Supporting them needs a processor hook for client responses, which v1.8.1 lacks.
- N3 residual: a lenient upstream that also answers legacy requests passes the probe (no `server/discover` check); an upstream upgraded after deploy is caught only when the probe runs again; the quickstart check gates `up`, not `docker compose restart`.
- N4: HTTP 400 and 403 on `tools/call` stay `OutcomeUnknown`, since gateway-origin and upstream-origin codes look the same.
- N5: the stdio proxy and the live-run shim keep the host side of their MCP sessions as before; only the gateway side moved to 2026-07-28.
- N6: the probe sends no credential. An upstream that requires a credential on every request, such as github-mcp-server v2.3.0 reached directly (401), cannot be checked without a sidecar. A credentialed probe is rejected, since passing a token through is forbidden by the MCP security best practices.
- N7: the probe's `--timeout` bounds the host name lookup. The lookup runs in a daemon thread that is left behind at the deadline, and the probe connects to the addresses it returned while keeping the URL's host for TLS SNI, the certificate check and `Host` (#358).

### Rejected

Keeping the legacy handshake and checking the gateway's own `initialize` (agentgateway v1.8.1 runs no processor on it); a `server/discover` call in the probe (the listing and annotation check already decide whether a call can be served).

## D31. Refuse releases of a credential an upstream reflected

### Decision

The first call result in which the redactor finds an echo of a released credential (D20) trips that credential's echo breaker. The breaker is keyed by the stored credential, `(tenant, credential_id, target)`, and each trip row also by the generation it tripped, so a trip of an older generation that commits late never replaces a newer one. The same echo also trips every other stored credential of the tenant that holds the same secret: one with a form (D20) equal to a form of the echoed value, under any scheme or Basic user. Credentials of other tenants are never tripped.

The echo also burns the secret for the tenant. The custodian writes an echoed-secret record, sealed like a trip but with no credential key, to the `echoed_secrets` table of its claims database. Every later credential release of the tenant whose stored secret shares a form with a record is refused as `echoed_secret_retired`, under any credential id or target, and `put-credential` refuses that secret for the tenant. A record is never cleared: no reset, release or command removes it. Rotating the secret at the provider and storing the new one is the remedy.

On an echo the custodian:

1. Holds the echoed value in memory for the tenant (see below), then seals a trip for the echoed credential and, unless a record of the tenant already covers every form of the value, an echoed-secret record (see Seal format below). If a record of the tenant cannot be verified, or the tenant already has 1,024 records, it writes neither and keeps the hold. It writes both to the claims database in one transaction, and drops the hold when that transaction commits.
2. Only after that commit, reads the tenant's other stored credentials in batches of 1,000 rows, ordered by credential id and target. It seals a trip for each one that holds the same secret and writes each batch's trips in one transaction.
3. Records the `alert/credential_echo` entry, then one `alert/echo_breaker_tripped` entry for the echo, however many credentials it tripped, whose `parent_entry` is that echo alert. A repeat echo whose credential's trip is already written or held writes its own pair too, so every `credential_echo` of a stored credential the echo trips has a trip alert. An echo of a credential that is no longer stored, or whose stored secret has changed, trips nothing and writes only its `credential_echo`.
4. Logs one ERROR for the echo, naming the tenant, the credential id and target of at most 10 tripped credentials, and the count of the rest.

The hold is keyed by the tenant and the echoed value, not by the stored row, and the custodian takes it before it seals anything. While it is held, every credential release of the tenant whose stored secret shares a form with the held value is refused as `echo_breaker_open`, whatever row holds it. A hold drops only when its trip and record commit. Storing a different secret under the row, and then the echoed one again, does not drop it.

If the claims database cannot be written, the trips and the record are held pending in memory, and the hold stays. Every credential release then first writes them, and while it cannot, the custodian refuses every credential release as `claims_unavailable`. The pending set holds at most 4,096 trips and records across tenants. A tenant whose trip or record does not fit is refused as `claims_unavailable` until the pending set is written, logged once.

If the trip or the record cannot be sealed or written for another reason, such as a failing key encryption key backend, the custodian logs `was not written` and keeps the hold. Each later credential release of the tenant tries to seal and write it again. A tenant holds at most 256 values. An echo past them that also fails to commit has no hold, so the custodian refuses every credential release of that tenant as `claims_unavailable` until it restarts, logged once.

At each credential release the custodian checks, after it decrypts the credential and before it checks suspension, reserves or claims:

| Stored credential | Result |
|---|---|
| Its secret shares a form with a held echo of the tenant | Refused as `echo_breaker_open`. |
| A trip of the stored row's generation | Refused as `echo_breaker_open`, recorded once per operation. |
| Stored again with the secret of any trip | That trip moves to the new row, the custodian logs `re-stored the echoed secret` once, and the release is refused as `echo_breaker_open`. |
| Its secret matches an echoed-secret record of the tenant | Refused as `echoed_secret_retired`, recorded once per operation, logged with `holds a secret an upstream echoed`. |
| Stored again with a secret no trip and no record matches | The release records one `reset/echo_breaker_reset` entry, then clears every trip of the credential in one transaction, and proceeds. If the docket does not acknowledge the entry, the trips stay and the release is refused as `docket_unavailable`. If the entry is acknowledged but the trips cannot be cleared, the release is refused as `claims_unavailable`, and later releases do not record the reset again until the set of trip generations changes. |
| Not tripped, and no record matches | Released as before. |
| Any trip or record seal cannot be verified | Refused as `echo_breaker_open`, logged as `cannot be verified`. |

The agent sees the generic `release_refused`, as for every refusal at release. A stored row's generation is its AES-GCM nonce, which changes on every `put-credential`, including one of the same secret; it is only the fast path, and the MAC compare decides every clear. Each process unwraps each record of a tenant once into a per-tenant index of opened records, so the first releases of C stored credentials against B records cost B unwraps, not C times B; a record that cannot be unwrapped stays out of the index and refuses the tenant's releases until it can. Each stored credential then matches the index once per generation, and then only the records added since.

`put-credential` reads the claims database and refuses a secret that matches a trip or an echoed-secret record of the same tenant, with `put-credential refused: the secret matches credential ... whose echo breaker tripped` or `put-credential refused: the secret was echoed by an upstream (entry ...) and is retired`. While a trip or record of the tenant cannot be verified it refuses every secret of that tenant, since it cannot tell whether the secret is the echoed one. After it stores the secret it checks again. If the secret now matches, or the check fails, it deletes the row it wrote, unless another `put-credential` has replaced it, logs that nothing is stored for the credential, and exits with the refusal. If that delete fails, it logs both errors and exits 1 with `put-credential refused: the secret was echoed while it was stored or could not be checked after (...), and removing it failed (...); it may still be stored`, naming the credential to rotate and delete by hand. A same-secret row stored by other means keeps its trip, as in the table, and its record refuses it.

A late echo, of a secret the store has since replaced with a different one, does not trip that credential; it logs a WARNING and still trips the tenant's other credentials that hold the echoed secret. Each process scans a tenant for the same secret at most once per stored credential and generation; the record of scans holds at most `inflight_max` entries.

`custodian check-credentials` (D22) lists every trip that still refuses, a trip that cannot be verified, and a trip of a deleted credential, and exits 1 if there is any. A trip whose stored secret has changed is not listed, since its next release clears it. The command is the source of truth for trips: a trip alert's parent can be missing when the echo alert was not written. It also checks each stored credential not listed already against the echoed-secret records of its tenant, opening each record once, and lists one whose secret a record retires, with its alert entry; while a record of the tenant cannot be verified it lists every stored credential of that tenant. Its summary counts both, as `(T echo-tripped, R echo-retired)`.

The breaker is always on, with no config key. Effector releases (D13) carry no credential and are not covered.

### Seal format

Seal version 1. Each trip has its own random 32-byte key.

- The MAC input for one form is `b"agent-bailiff/echo-trip-mac/v1\x00"`, then the length of the form's UTF-8 bytes as 4 bytes big-endian, then those bytes. The MAC is HMAC-SHA256 under the trip key.
- The forms are the non-empty values D20 matches: the header value, the token after the scheme, and a Basic credential's `user:pass` and password. A form's role is not in the input, so the token of `Bearer X` matches the password of `Basic user:X`. Equal forms are taken once.
- The unit a trip and a burn retire is the secret material, not the account: for Basic it is the password. Echoing `Basic alice:P` retires every credential of the tenant whose stored secret has `P` as a form, `Basic bob:P` included, though the two may authenticate different accounts. This is by design: the echoed password is exposed whoever it belongs to. A burn never crosses tenants.
- A Basic token is matched as stored. An unpadded or URL-safe base64 token of the same `user:pass` has no form in common with the padded one, so it is neither tripped nor retired by its echo. `put-credential` refuses such a token unless `--accept-unredactable` is passed (see D22); canonicalising Basic tokens at put time is tracked in [#344](https://github.com/agent-rails/agent-bailiff/issues/344).
- `macs` is the distinct MACs, sorted bytewise and concatenated: 1 to 4 blocks of 32 bytes.
- The trip key is wrapped by the key encryption key backend under the canonical JSON context `{purpose: "echo-trip", seal_version, macs_sha256, tenant, credential_id, target}`, where `macs_sha256` is the hex SHA-256 of `macs`. It cannot equal a credential's context, which has no `purpose`.
- A trip matches when any stored MAC equals any MAC of the current value's forms, compared in constant time.
- Forms are compared as their exact UTF-8 bytes, in the same-secret scan and in the MACs: no Unicode normalization, case folding or trimming. A stored header value is printable ASCII (D22), so only a Basic token's decoded user and password can hold other characters.
- A seal with another version, a malformed `macs`, or a changed `macs`, version or identifier fails the unwrap or the version check and cannot be verified, so the trip stays. A row whose columns have the wrong types is read as a claims database fault: the release is refused as `claims_unavailable`.

An `echo_trips` row holds the generation, seal version, wrapped key, `macs`, the trip time and the trip alert's entry id. It holds no plaintext and no unkeyed hash, so a copy of the claims database without the key encryption key gives no offline guessing oracle.

An echoed-secret record uses the same seal with its own random key, wrapped under the context `{purpose: "echoed-secret", seal_version, macs_sha256, tenant}`, which names no credential and cannot equal a trip's or a credential's context. An `echoed_secrets` row holds the tenant, seal version, wrapped key, `macs`, the echo time and the echo alert's entry id, and the same no-oracle property holds. A release or `put-credential` matches a record when any MAC of the value's forms equals a stored MAC. An echo adds no record when a record of the tenant already holds a MAC for every form of the value, so the records of a tenant are at most the distinct echoed secrets. While any record of the tenant cannot be verified, the echo adds no record: its commit fails, the hold stays and the secret stays refused. A tenant holds at most 1,024 records; an echo that would add one past them is not committed, logged with `echoed-secret records; a new echoed secret was not recorded`, and its hold stays.

### Why

An echo shows that this upstream has a reflection primitive for this credential. Redaction (D20) is best-effort, so the custodian stops supplying the secret rather than relying on catching every later reflection. The release is the one point before the upstream acts, so refusing there also saves the upstream call and the scan of its result.

The breaker latches on the first echo. A circuit breaker with a failure count and a half-open probe suits transient faults, where a probe is harmless; here the probe would send the credential to the upstream that reflected it.

The key is the stored credential, the asset that was reflected. Keying by binding would leave the credential releasable through another tool. Keying by target would let an agent that can make the upstream echo deny every tenant's credential for that target.

Only a different secret clears a trip. Storing the same secret again changes the generation but not the secret, so the clear compares MACs.

A trip alone would retire the row, not the secret: once a different secret reset the row, the echoed one could be stored again under it, or under a new credential id, and be released. The echoed-secret record carries no row key, so no reset reaches it. It has no retirement command because a retired secret is one the upstream has already seen; only rotation at the provider makes it safe, and rotation yields a new secret the record does not match.

The hold is keyed by value for the same reason, and taken before sealing so that a release racing a slow or failing seal meets it. A hold that dropped when the row changed would let the echoed secret, stored again after another one, be released before its record existed. The reset goes through the store because the trip lives in the custodian's trust domain: control runs as decide's uid and cannot write the claims database, and a reset file decide can write would let decide lift a custodian control (D2). A separate reset command cannot write a docket entry while the custodian runs (one writer per process, [DOCKET.md](DOCKET.md#one-client-per-writer)), so the running custodian records the reset at the release that clears it.

A per-trip key wrapped by the existing backend adds no long-lived key.

Matching is exact because a provider compares a secret byte for byte. Normalizing would treat secrets the provider tells apart as one: storing a new secret that normalizes to the echoed one would not clear the trip, and another credential holding a different secret would be tripped. A reflection in another normal form is a redaction miss (D20), not a breaker input.

### Limits

- Any task of a tenant that can make an upstream echo can force a provider rotation of that secret across the tenant. It cannot trip another tenant's credentials.
- An upstream that echoes its credential by design cannot be bound ([ADOPT.md](ADOPT.md#limits)). There is no opt-out.
- The MAC compare proves that the stored value changed, not that the provider revoked the old secret. Revoke it at the provider.
- The first reflection is not prevented: the credential has already reached the upstream, its logs and anything before the gateway. The breaker is automated containment that acts before anyone observes the echo and only stops repeats. NIST AI RMF 1.0's MANAGE function assumes a human response to an observed risk; this decision does not map the breaker there.
- Replacing the key encryption key does not wrap the trip keys again. Every trip then cannot be verified and keeps refusing, and storing a new secret does not clear it, since a trip that cannot be verified must not clear or a same-secret store would too. Every echoed-secret record of the tenant then cannot be verified either, and every credential release of that tenant is refused as `echo_breaker_open`. Recovery is deleting the rows by hand, which the docket does not record ([UPGRADE.md](UPGRADE.md#echo-breaker)).
- A burned secret stays refused for its tenant for the life of the claims database. A secret the provider never rotated, such as a fixed API key, cannot be bound again in that tenant.

### Not goals

- Reflections the redactor never sees: JSON-RPC error text and event-stream side messages, which the gateway withholds without a record (D35), and forms D20 does not match.
- Results already in flight when the breaker trips. They are redacted, not refused.
- A release that passed the trip check before the trip row was written proceeds.
- A hold, and a trip or record held pending, because the claims database could not be written (the ERROR log says `held pending`) or the trip or record could not be sealed (`was not written`), is lost by a restart before a release writes it, and the secret is released again until its next echo. This is an accepted risk; a durable marker is tracked in [#344](https://github.com/agent-rails/agent-bailiff/issues/344).
- `put-credential` runs in its own process and cannot see the custodian's holds. Only while the custodian's key encryption key backend or claims database write is failing, so that the record is not written, it can accept the held secret under any credential of the tenant. The running custodian still refuses its releases by the hold; a restart before the record commits loses the hold, and the stored secret is released ([#344](https://github.com/agent-rails/agent-bailiff/issues/344)).
- A tenant blocked past its 256 holds stays refused until the custodian restarts, even after the backend recovers, and the restart loses its holds as above.
- The sibling scan runs only after the echoed credential's trip and record commit. When that commit fails, the other credentials holding the secret are refused by the hold and then by the record, but get no trip: neither the trip alert nor `check-credentials` names them.
- A held echo that a later release writes gets no new alert; the echo's alerts were written at the echo.
- A crash before the echoed credential's trip commits records no trip and no echo alert. A crash after it and before the alerts leaves trips the docket does not show; the batches not yet written are tripped only by a later echo of the secret.
- A scan that fails part way keeps the trips of the batches written before it. The custodian logs that the rows were not checked, and a later echo of the secret scans them again.
- Each further echo of a tripped credential writes another trip alert, whether its trip is written or held.
- A credential stored again between the check before the commit and the commit keeps a trip at a stale generation; its next release clears it by MAC compare and records a reset.
- The same secret stored under another tenant.
- More than one custodian: trips are per claims database (D24).

### At 10 times the load

Every echo state is bounded, each row or entry at most 128 bytes of MACs and one wrapped key:

- Echoed-secret records: at most 1,024 per tenant, and at most the distinct secrets ever echoed in the tenant, since an echo whose forms a record already covers adds none. An echo past the cap, or while a record cannot be verified, adds none and is held.
- Trip rows: at most 4 generations per stored credential. Writing a fifth deletes the oldest by insertion order; the record keeps refusing the secret they held.
- Trips and records held pending for the claims database: at most 4,096 across tenants; past that the tenant is refused, not held.
- Holds: at most 256 values per tenant; past that the tenant is refused until a restart.
- The per-process records of checked secrets, breaker locks and pending resets: one entry per credential binding, since only a bound credential is released or checked; tenant locks and opened records, one entry per tenant of the bindings. None is evicted. The opened echoed-secret records: at most 1,024 per tenant, two 32-byte values each.

The trip check and reset lock one stored credential, and the echo's own commit locks one tenant, so no breaker lock is shared between tenants. The claims database is shared: `ClaimsStore` runs every read and write on one connection under one lock (`custodian/claims.py`), so each batch of trips an echo writes holds another tenant's denial check and claim until it commits. During the 100,000-credential echo below, another tenant's release took 150 ms at p99 and at most 296 ms, against 3.6 ms at p50 when idle.

The trip check runs before the in-flight reservation, so a release it refuses takes none of the tenant's in-flight entries or byte share (D32). The echo's trip work runs in the redactor's handler while the echoing result holds one of its tenant's admission places and scan slots (D32), so the echoing tenant spends its own share; calls already waiting for a slot wait for it.

A release adds one indexed lookup in the claims database: 6.7 µs p50 and 10.1 µs p99 on a 10,000-row table, against 357 and 744 µs for the claim insert (macOS, 2026-12-16). The trip MAC work runs only when the generation differs, once per store. Each process unwraps each echoed-secret record of a tenant once, then reads only the records added since; a stored credential matches the opened records once per generation.

The tenant scan costs about 100 to 140 ms per 10,000 stored credentials, holding the GIL: 99 to 120 ms on macOS (2026-12-16, load average 11 to 29), and a median of 127 to 139 ms, 121 to 160 ms over 21 runs, on Linux (2026-12-19, aarch64 OrbStack VM, Python 3.13.18, SQLite 3.46.1, VM load average 7, host load average 46 to 56). At 100,000 credentials in one tenant the batched scan takes 1.07 to 1.11 s over 101 batches, a 10.5 ms median and at most 25 ms per batch (macOS, Apple M1 Max, Python 3.13.15, 2026-12-19). Batches bound the store read lock and each claims transaction to one batch, not the total: the scan still runs on the response path that found the echo, holds the GIL for that time and stalls other tenants' scans. Moving it to a background worker after the own trip commits is tracked in [#344](https://github.com/agent-rails/agent-bailiff/issues/344). No tenant near 10,000 credentials is known.

When every credential of the tenant holds the echoed secret, the echo writes one trip per credential. From the echo to the alerts that took 509 ms for 10,000 credentials and 6.2 s for 100,000, writing 10,001 and 100,001 trips. Another tenant's credential release took 3.6 ms at p50 when idle. During the 10,000-credential echo it took 27 ms at p50 and 46 ms at p99. During the 100,000-credential echo it took 30 ms at p50, 150 ms at p99 and at most 296 ms. Before the per-credential locks and the batched generation lookup, the same runs took 634 ms and 15.2 s, with the other tenant at 33 ms and 103 ms p50. These runs used macOS on an Apple M1 Max, Python 3.13.15 and SQLite 3.53.1 at load average 12 to 23 (2026-12-21). The echoing call's result waits for the whole echo; extrapolating linearly, not measured, about 160,000 credentials holding one secret would reach the gateway's 10 s processor timeout.

Each new call for a tripped credential writes one refuse entry, as any refused release does; the client stops on `release_refused` and does not retry it.

### Rejected

A failure count and window, as code constants or config keys (more reflections per credential; every existing custodian config would need the new keys); a timed or half-open reset (the probe resends the credential); refusing results instead of releases (the upstream has already acted, and the credential keeps going to it); a reset through control or a new reset command (see Why); a distinct reason for the agent (confirms a reflection probe to a hijacked agent); a command that retires or restores an echoed secret (it would make a secret the upstream has seen releasable again; rotation is the remedy); clearing the echoed-secret record with the trip (the echoed secret could be stored again after a reset); a long-lived MAC key, a key derived from the key encryption key, or an unkeyed hash (a new long-lived secret, or an offline guessing oracle).

## D32. Per-tenant response admission and in-flight byte share

### Decision

Decided 2026-12-16 under owner delegation (#272).

Response admission keeps D27's order and its 16 places, and shares the places by the tenant of the in-flight entry the result claimed (`admission.TenantPlaces`). Each tenant has a share K = 16 // `response_workers` (4 at the default 4). A tenant holding fewer than K places is admitted while any place is free; a tenant at or above K is admitted only while that leaves a reserve of min(2K, 16) places free. A call the share refuses is shed with `RESOURCE_EXHAUSTED` and the detail `response check limit for the tenant reached`, and counted in its own warning, at most once every 10 seconds, naming up to five tenants with their counts. Between warnings the count keeps the names of at most the first 16 tenants shed; sheds of any later tenant are counted together as one number, so 10,000 tenant ids shed in one interval keep 16 names, and a tenant first shed after 16 others in the same interval is not named.

A freed scan slot goes to the waiting call whose tenant holds the fewest slots, ties broken by the tenant's most recent grant (a tenant with none goes first), then by arrival (`admission.FairSlots`). A call that has waited `AGED_WAIT_SECONDS` (1 s) goes before every call that has waited less; such calls are ordered the same way among themselves. A tenant's most recent grant is kept for `GRANT_MEMORY_SECONDS` (10 s, the gateway's timeout) after it stops holding and waiting for slots, for at most `GRANT_MEMORY_TENANTS` (1024) such tenants, oldest forgotten first. A call checks that its caller still waits before each wait and again at the grant; one whose caller has gone gives the slot back and is aborted `CANCELLED` without a scan. Waiters are woken on each release and poll every 0.1 s.

Each tenant also has a share of `inflight_max_bytes`: `inflight_max_bytes` x `inflight_per_tenant` // `inflight_max`, 1 MiB at the defaults. A release over it is refused as `inflight_full` before the upstream acts. `put-credential` refuses a credential longer than the share, `check-credentials` reports a stored one, and `CredentialStore.put` refuses a secret over 64 KiB. The custodian refuses to start when the share is 0 and warns at start when it is not below `inflight_max_bytes`.

The echo breaker (D31) checks a release before the reservation, so a release it refuses holds none of the tenant's in-flight entries or bytes, and no result of it can claim an admission place. A byte share refusal comes after that check and neither trips nor resets the breaker. An echo's trip writes, sibling scan and alerts run in the redactor's handler after the scan, while the echoing result holds a place and a scan slot of its tenant, so they count against that tenant's share.

No config key is added. gRPC's limit of 32 concurrent calls on the redactor stays (see Why). Upgrade and rollback are in [UPGRADE.md](UPGRADE.md#per-tenant-response-admission).

### Why

With one budget, a tenant whose results stall or crash the scan worker held every place and scan slot, and other tenants' results were shed after their upstreams acted. Measured 2026-12-23 through agentgateway (`tests/test_redactor_gateway_load_bench.py`, tenant arms), one run per arm on macOS arm64 with 10 cores while other work held the host's load average between 14 and 270, so these are observations, not bounds. The victim ran 2 clients with 64 KiB results; each noisy tenant ran 20 clients whose results stall a scan worker until its 5 s deadline, unless named otherwise. Victim calls: ok of all, shed, and p99.

| Arm | One budget | Places (K and reserve) | Places and least-held slots |
|---|---|---|---|
| one stalling tenant | 5 of 615, 607 shed, 9.8 s | 11 of 13, 0 shed, 10.1 s | 21 of 21, 0 shed, 5.1 s |
| two stalling tenants | 1 of 321, 318 shed | 14 of 14, 0 shed, 10.1 s | 16 of 16, 0 shed, 6.7 s |
| three stalling tenants | 1 of 144, 140 shed | 9 of 12, 0 shed, 10.1 s | 30 of 30, 0 shed, 5.6 s |
| eight stalling tenants | 1 of 78, 77 shed | 1 of 79, 78 shed | 3 of 81, 78 shed |
| one crashing tenant | 16 of 25, 8 shed, 8.3 s | 242 of 242, 0.84 s | 255 of 255, 0.93 s |
| 4 workers, borrower and one within its share | 4 of 622, 616 shed | 11 of 14, 0 shed, 10.2 s | 19 of 19, 0 shed, 5.2 s |
| 8 workers, borrower and one within its share | 12 of 409, 396 shed | 22 of 22, 0 shed | 38 of 38, 0 shed, 5.9 s |
| 8 workers, borrower and two within their share | 10 of 702, 692 shed | 21 of 82, 61 shed | 37 of 74, 37 shed |

The calls missing from "ok" with 0 shed were abandoned by the gateway at its 10 s timeout while they waited for a scan slot; least-held hand-off removed them. Normal load with 4 tenants of 4 clients and 8 of 2, and one tenant of 8 to 32 clients at 4 and 16 workers, shed nothing.

The share is fixed by `response_workers`, not by the number of active tenants: a share of 16 // (active + 1) shed 69% of attempts at normal load in a model with places idle. Borrowing keeps a lone tenant's throughput: without it a lone tenant lost 76% of its calls at 8 workers and 92% at 16 in a scaled-time harness. The reserve is two shares because one borrower plus one tenant within its share then still leave a victim its whole share; a reserve of one share lost 83 of 97 victim calls at 8 workers in the same harness.

The byte share follows the sizing in [ADOPT.md](ADOPT.md#sizing-the-in-flight-bounds): a config with `inflight_max_bytes` at least `inflight_max` x the largest header value never meets it before the entry count. Before, one tenant with 16 KiB header values filled the 8 MiB map with 512 entries and refused every tenant.

gRPC's 32-call limit refuses a call before the handler, tenant-blind and unlogged, and such a call keeps its in-flight entry until `inflight_ttl`. Raising it to 64 was planned only if 32 lost victim calls there, and only within half the quickstart custodian's limits (`pids_limit` 128, memory 768 MiB). With the handler at 16, in a fresh container per arm (`test_redactor_grpc_core_limit_apart_from_admission`, 2026-12-23, one run per arm, same loaded host), no victim call that ran upstream lacked a handler mark at 32, 64 or 128, beside 64 noisy clients with results just under 2 MiB or 20 stalling clients. At 32 the custodian container peaked at 61 pids and 296 MiB, so the limit stays at 32.

### Not goals

- Latency. A slot is not taken back from a running scan, so a call waits for the scans ahead of it. With every slot running a scan that stalls to the 5 s scan deadline and N calls ahead of it waiting, a call waits about (1 + ceil(N / `response_workers`)) x 5 s: in a probe of `admission.FairSlots` on 2026-12-24 at 4 workers it waited 4.96, 9.90 and 14.85 s behind 0, 4 and 8 waiting calls. So 2 x `response_workers` tenant identities that each send one stalling call (8 at the default) bring a victim call to about the gateway's 10 s timeout, and more pass it. A per-tenant cap on scan slots would not change this, since each identity holds one slot (#359). The 5 s scan deadline does not bound how long a slot is held: an echo that trips the breaker (D31) holds its slot after the scan for the trip work, measured from the echo to the alerts at 509 ms for 10,000 and 6.2 s for 100,000 stored credentials that hold the echoed secret (D31, 2026-12-21), so each such echo ahead of a call adds that to its wait. Moving the trip work off the response path is tracked in [#344](https://github.com/agent-rails/agent-bailiff/issues/344).
- Isolation at `response_workers` 1, where the share is all 16 places; the start warning says so.
- Order within the first second of a wait. A tenant first seen, or idle for 10 s, looks never granted and goes before a tenant with a grant at equal slots held. Until 2026-12-24 the grant was forgotten as soon as a tenant held and waited for nothing, so any tenant that sent one call at a time looked never granted. In a probe of `admission.FairSlots` on 2026-12-24, before calls waiting 1 s went first, 4 tenant identities (`response_workers` at the default) that each sent one call at a time kept such a call waiting 12 s, past the gateway's 10 s timeout, whether or not its tenant still held another slot. Now it is passed this way for at most 1 s: in the same probe it was granted after 1.00 to 1.01 s with 4 or 5 such tenants. A call whose tenant holds no slot is then passed only by calls that have waited 1 s of tenants that hold none and were granted no later than its tenant. A call whose tenant holds one or more can still be passed by calls that have waited 1 s of tenants that hold fewer, until its tenant's own held scans end, at most one scan deadline (5 s) after its tenant's other calls were granted, plus the trip work of any echo among them that trips the breaker (D31, #344).
- A promise beyond the arithmetic: a tenant within its share keeps it against two other tenants when one borrows, and against 16 // K - 1 others when none borrows. With a borrower and two tenants within their share at 8 workers the victim lost half its calls, and with `response_workers` or more noisy tenants (eight at 4 workers) it lost nearly all.
- Loss before the handler: in agentgateway, the relay and gRPC's queue (#287).
- A distinct signal for a shed. The agent sees the same `-32603` for every shed (#92); the warnings are the operator's signal.
- A per-tenant charge for scan worker restarts. A crashing tenant's restarts are bounded by its places and slots; a per-pool restart budget measured worse (#228).

### Rejected

Weighted fair queuing or deficit round robin in front of admission (a queue holds gRPC threads, and no measurement showed the counts insufficient); a semaphore per tenant (a registry with unbounded keys); a fixed share without borrowing, a reserve of one share, and an adaptive share (Why); a new config key for the share or the reserve (every existing config would fail to load); refusing at start a byte share from 1 byte to under 64 KiB (refuses configs that follow ADOPT.md and work; a share of 0 refuses every release and is refused at start); a distinct JSON-RPC code for a shed (an upstream can forge it, #92); ordering calls waiting over 1 s by arrival alone (the waiting calls of a tenant stalling every slot then go before a victim holding none: in a probe with 2 slots and 2 s stalls the victim waited 8.0 s against 2.0 s, and with 5 s stalls it had no slot after 12 s against 5.0 s); ordering calls waiting over 1 s by slots held and arrival without the grant (a tenant whose only slot freed held none, so its older calls went before a victim holding none: with 4 tenants each running one 5 s stalled scan and two queued calls, the victim waited 10.0 s against 5.0 s).

### Revisit when

The victim loses calls in the stall arms with places and least-held slots in place (weighted queuing); victim calls are abandoned at the gateway's 10 s timeout while they wait for a slot, which 2 x `response_workers` identities that each send one stalling call already cause (a deadline-aware wait or a shorter scan deadline, #359; a per-tenant cap on scan slots would not help); a victim call waits well past 1 s for a slot while no tenant stalls (shorten `AGED_WAIT_SECONDS` or lengthen `GRANT_MEMORY_SECONDS`); a crashing tenant harms the victim (a restart charge); gRPC's limit loses victim calls before the handler (raise it, within the custodian's `pids_limit` and memory limit).

## D33. Refuse a repeat restart in the release webhook

Decided 2026-12-16 (#292).

### Context

A restart that returns `effector_outcome_unknown` may have landed. The agent mints a fresh nonce for each call, so a retry is a new operation with a new op-id and a new release, and before this decision the webhook admitted it and the Deployment rolled a second time. Restart is the only catalog write that is not convergent: scale sets an absolute replica count, so repeating it changes nothing, but each restart that lands writes a new `restartedAt` and starts a new rollout. Two tasks of one tenant restarting one Deployment are the same repeat without any retry. Exactly-once stays a non-goal (D8).

### Decision

The release webhook refuses a Bailiff restart when the stored Deployment's pod template (`oldObject`) has a `kubectl.kubernetes.io/restartedAt`, from any writer, less than `restart_min_interval_seconds` (W) before the new release's `iat`. W is a required pins key, an integer from 12 (release lifetime 10 s plus 2 s skew) to 86400. Validating admission runs inside the API server's update against the stored object and runs again on a conflict, so the check and the write are atomic: of four concurrent restarts with distinct releases exactly one landed in each of 20 rounds on OrbStack v1.36.5. The state is the Deployment itself; nothing new is stored, and an effector or webhook restart loses nothing.

The restart change check runs first, so a change that is not a pure restart keeps `object_change_mismatch`. The same release applied again (stored op-id and `restartedAt` equal to this release's) is admitted. A stored op-id that matches this release's with any other `restartedAt`, or none, is `restart_annotation_invalid`: the stored object claims this operation, so admitting it would let a replay of the release roll the Deployment again after another writer changed the annotation. The match is not proof that this release landed. A second release for the same op-id, which Bailiff issues only if the state that claims each op-id once was lost or restored from an older backup, is refused the same way even after W; the recovery is a new operation, whose new op-id is checked against W as usual. A `restartedAt` that is not strict RFC 3339 or is more than 12 s after `iat` is `restart_annotation_invalid`, routed to security; one within W is `restart_too_recent`, with its own event and "no incident" action, routed to the operations log. The agent still gets `effector_kubernetes_403` with action `stop`. Restart's MCP `idempotentHint` is now false.

### Why

Only the API server sees, at commit time, whether the first restart landed, and the webhook already runs inside that update for every Bailiff write. The rule needs no store and covers retries, concurrent tasks and a stolen effector token with live releases alike.

The agent cannot confirm a landing from the 403. An expired release, RBAC drift, a human restart and an unreadable annotation all give the same 403, so docs and proxy guidance say a refused repeat "may mean" the first restart landed, never that it did.

### Not goals

- Proving that a restart landed or finished. W bounds the retries of one release, not rollout completion: a restart after W is admitted while the previous rollout still runs. Set W above the target's normal rollout time.
- Resolving the first operation's `outcome_unknown` in the ledger. The refusal is evidence, but decide has no trusted path to learn it.
- Limiting scale, or how often a tenant restarts in general (rate limits cover that).
- Holding the interval against other Deployment writers. It is stored in the Deployment's own `restartedAt`, so a principal with Deployment patch rights can backdate or remove it and the next Bailiff restart is admitted. That principal can already restart the Deployment directly; the interval bounds the agent, not other writers.

### Rejected

- An in-memory map in the effector of the last restart per Deployment: emptied by an effector restart, when a retry is most likely; cannot tell whether the first write landed, so it also refuses a retry of a write that never did; one effector instance only.
- Effector reconcile: GET the Deployment, compare `restartedAt`, then patch with a `resourceVersion` precondition. One more request and a get grant per restart, a race closed only by the precondition, and a second copy of the rule beside the webhook.
- Decide refusing an equivalent clearance: decide learns `outcome_unknown` only at clearance expiry and cannot see the target.
- An idempotency key on the nonce (draft-ietf-httpapi-idempotency-key-header): it relies on the client reusing the key, and a retrying model mints a new one.
- A CEL ValidatingAdmissionPolicy with the same rule: it can read `oldObject` and was used as a stand-in probe, but it would be a second verifier and a second event stream beside the webhook that already verifies the release and emits the denial events.
- A distinct status message read by the effector as `effector_restart_too_recent`: the transports discard non-2xx bodies, so it needs a new parse path on an API-server body.
- `spec.progressDeadlineSeconds` as W: a failure-detection deadline that workload owners set freely, not a repeat window.

### Revisit when

Agents or operators are measurably confused by the generic 403 after `outcome_unknown`; then add the distinct reason above.

## D34. Bind each gateway-bound service to one upstream origin

### Decision

Decided 2026-12-25 under owner delegation (#331).

check-config takes `--upstream SERVICE=HOST:PORT`, repeatable, in place of the pre-release `--upstream-host HOST`. Every gateway-bound service needs exactly one entry, and its target passes only when its canonical host and the port agentgateway dials equal the entry. PORT is always written. Two entries may not share a listener (`localhost`, `localhost.localdomain`, `localhost4`, `localhost4.localdomain4`, `localhost6`, `localhost6.localdomain6`, `ip6-localhost`, `ip6-loopback`, names under `.localhost`, loopback addresses and the unspecified addresses `0.0.0.0` and `::` count as one per port), an entry may not be on a catalog target's listener, an IPv4-mapped IPv6 address is refused, and an entry for an unknown or catalog service is refused. `--stack-host` keeps only its private-CA meaning.

The custodian releases a credential binding only on a call the gateway routed to the binding's `target` service (`binding_mismatch` otherwise). The custodian processor passes the routed service, `service_names[0]` of the call, which the gateway sets from its routing; the agent picks a service only by calling a tool the gateway routes there and cannot set it apart from that routing. An effector binding is exempt: its target is a cluster label, and its release is a token signed over the catalog digest and credential id that only the effector holding the key redeems, so no secret leaves the custodian.

In the quickstart, `gateway-check` and `gateway-init` read one compose value built from `BAILIFF_UPSTREAM_SERVICE` and `BAILIFF_UPSTREAM_ORIGIN`, and `gateway-init` refuses one that does not match the upstream config. That check is usability: the operator sets both.

### Why

The unit a bearer credential is meant for is an origin, and the grant is per credential, so a fleet-wide host list let service A's target name service B's host, or another port on a named host, and the custodian released A's credential there. check-config is the only place the service-to-destination map is checked: the custodian never sees the destination URL. A per-service map in check-config's arguments keeps the existing trust split (whoever sets the arguments chooses destinations; the config writer cannot).

The map alone did not tie a credential to a service. A binding resolves by tenant, tool and resource, so with one tool routed on two services and a binding `repo/*` covering both, a call routed to the second service released the first service's credential to the second upstream (reproduced on 089c232 before the change). A static check of tool-to-service sets could not close it; comparing the binding's target with the routed service at release does, in O(1) per call, and holds when the gateway config is reloaded.

The port rule mirrors agentgateway v1.8.1 as measured on 2026-12-25: a URL dials its port, else 443 for `https` and 80 for `http`; a bare host dials 80 and a bare `host:port` that port; a split target without a path is refused by the gateway. A default port in the flag was dropped, since loopback `http` on 80 and `https` on 443 would both pass a bare host.

### Not goals

- The scheme and path. An origin that routes by path can hand the header on, and an `http` and an `https` target to one loopback host and port pass the same entry; cleartext is already limited to loopback.
- Name resolution: a name that resolves elsewhere, or two DNS names for one server, is not caught. Only the loopback names listed above are folded; other hosts-file aliases are not. The fold is a deliberate restriction: separate sockets such as `127.0.0.1:8080` and `[::1]:8080` are refused as one listener.
- A config edited or reloaded after the check ([#360](https://github.com/agent-rails/agent-bailiff/issues/360)). The release-time service check still holds then; the origin check does not.
- A file form of the map. One flag per service suffices for the deployments in this repo.

### Rejected

Keeping `--upstream-host` beside `--upstream` (two ways to approve, and the old one reopens the gap); the map in the binding table or routes file (moves the choice to the custodian data writer and couples its schema to the gateway's shape); deriving the quickstart entry from the upstream config inside check-config (the config writer would choose the destination); a static tool-to-service check (does not close the wildcard case above); binding the path (the same server receives the header either way); an escape hatch for two services on one origin (none needed yet; would be per-path binding).

### Revisit when

A deployment needs two services on one origin (bind path); a deployment has enough services that one flag each is unwieldy (an owned file read by check-config); the gateway reloads config without check-config (#360).

## D35. Withhold upstream error text and side messages at the gateway

### Decision

Decided 2026-12-26 under owner delegation (#357).

check-config requires `mcp.policies.transformations` to be exactly `config_check.RESPONSE_TRANSFORMATIONS`, a CEL expression that agentgateway v1.8.1 runs on every response body after the response processors, and requires `frontendPolicies.http.maxBufferSize` to be written as 2,097,152. For each answer it:

- Keeps the call's own result event (the one whose `id` equals the request's `id` and that has a `result`) and drops every other event, so side notifications and server-initiated requests do not reach the client.
- Replaces any other answer, including a JSON-RPC error, with one JSON-RPC error for the request's `id` whose message is `error text withheld`. The code is kept when it is one of `-32001`, `-32022`, `-32600`, `-32601`, `-32602` or `-32603`, and is `-32603` otherwise; `data` is dropped.
- Passes a plain JSON answer that is a bailiff refusal tool error unchanged. Request-phase refusals reach the transformation as plain JSON, not as an event.
- Fails the expression on any upstream status other than 200, so the gateway answers HTTP 503 `internal error` and drops the upstream's reason phrase, headers and body.

### Why

D28 left one gap open: a client that reaches the gateway directly, the agent's own uid included, could read a credential an upstream echoed in JSON-RPC error text or in an event-stream side message. agentgateway v1.8.1 runs no response processor on either. agentgateway#4345, which would add that, was still open and unmerged on 2026-12-26. The transformation runs on every answer, so the redactor's scope (the call's own result) becomes the only part of the answer that reaches the client.

Measured against the pinned binary on 2026-12-26 (`tests/test_agentgateway_e2e.py`):

- An echo in error text, in a side notification or in a side request does not reach the client or the access log.
- The gateway turns every upstream answer, plain JSON included, into one `event: message` event. It drops result keys it does not know and adds `resultType`.
- It reads `7.0`, `7e0`, `-0` and an escaped `id` key as the request's id. The filter keeps those events and the redactor redacts them. A float id followed by a result, a `1e400` id, a duplicate `id` key, a second result, a result and an error in one message, a batch, a truncated event and an empty body never carry the credential to the client.
- Other upstream framings were tested with a numeric and a string request id: CRLF and CR line endings, a `data:` field split over two lines, an SSE comment, `id:` and `retry:` fields, an event name other than `message`, an event without an `event:` field, a byte-order mark or leading spaces before plain JSON, and a body whose framing differs from its content type. Each ends as the own result with the side message dropped, a withheld error, or 503, and the credential reaches neither the client nor the gateway log. Shapes outside these tests, such as compressed bodies, were not tested; the claims above cover the tested shapes.
- An echo in `structuredContent` or `_meta` is redacted and alerted as `credential_echo`.
- Escapes, quotes and an integer larger than 2^64 in the own result pass through unchanged. Concurrent calls with the same id each get their own answer.

### Not goals

- Detection. CEL cannot count or alert, so a withheld error or a dropped side message leaves no record. An upstream non-200 leaves one gateway log line ending `transformation body expression failed: ...; original request failed: mcp: upstream error: <status> <canonical reason phrase>`. The upstream's own reason phrase is not logged. Tracked in #370.
- Any answer other than this call's own response. An upstream that replays a credential released for an earlier call, in a later result or in a `tools/list` result, is not caught: the redactor matches only the credential released for the call it scans (#370).
- Live progress. The gateway buffers the whole body before the transformation runs, so progress messages arrive with the result or not at all.

### Limits

- A `tools/call` answered with 503 may have run upstream. The client reports `OutcomeUnknown("http_503")` and never resends it (`tests/test_client.py`). Nothing above the client may retry it without first reconciling the target.
- The gateway's own 400 and 500 answers become 503 `internal error`: params it cannot parse for `tasks/*` and similar methods, a body over `maxBufferSize`, and a stream cut by `responseIdleTimeout`, which now ends in 503 instead of a truncated body. Its 403 answers are unchanged. `logging/setLevel`, `resources/subscribe` and `completion/complete` get 503. Guardrail `method_refused` and every redactor refusal or shed reach the client as a JSON-RPC error with the kept code and withheld text, so the reason is no longer in the answer. It stays in the docket and the custodian log.
- A `-32022` answer no longer carries `data.supported`, so the client's `GatewayError` cannot name the versions the upstream speaks. The gateway answers a client at another protocol version with 403 before any upstream (D30), so only an upstream that does not speak 2026-07-28 can send `-32022`.
- The transformation buffers the processors' output, so a result the redactor grew past `maxBufferSize` gets 503 (`tests/test_agentgateway_e2e.py` returns 4 MiB from a processor).
- The event framing adds bytes. An upstream body of half the limit passes, and a 2,097,000-byte body passed in the bench below. A body of exactly 2,097,152 bytes reaches the redactor and then gets 503, and so does one byte more. A 2,097,151-byte body got 503 twice and then 200 after a smaller call. That edge is observed, not explained, and not pinned.
- Cost (`tests/test_response_filter_bench.py`, opt-in with `AGENT_BAILIFF_TEST_RESPONSE_FILTER_BENCH=1`, one run of 3 rounds per level, with the redactor, 2,097,000-byte results, gateway resident set sampled by pid), on 2026-12-26 on one arm64 Mac (macOS, `ps rss` every 10 ms) and in a `python:3.13.18-slim` container on the same machine's OrbStack Linux VM (`VmHWM`). Every call returned its result. One run on a shared host; latency differences between the arms are within run-to-run noise (the unfiltered arm was slower at 32 clients on macOS and at 64 on Linux).

  | Clients | macOS filtered p50 / p95 / peak | macOS unfiltered | Linux filtered | Linux unfiltered |
  | --- | --- | --- | --- | --- |
  | 16 | 131.5 / 254.7 ms / 77.4 MiB | 106.2 / 196.3 ms / 65.6 MiB | 193.0 / 300.0 ms / 75.5 MiB | 188.9 / 297.0 ms / 69.9 MiB |
  | 32 | 187.6 / 368.6 ms / 77.9 MiB | 217.7 / 434.8 ms / 71.3 MiB | 318.5 / 501.3 ms / 78.3 MiB | 310.4 / 488.0 ms / 68.1 MiB |
  | 64 | 300.4 / 855.1 ms / 81.7 MiB | 225.2 / 705.8 ms / 73.7 MiB | 367.9 / 927.7 ms / 76.7 MiB | 441.2 / 1012.2 ms / 73.7 MiB |

  The filter added 3 to 10 MiB to the gateway's peak. The quickstart's `mem_limit: 256m` was not changed; the peak under it in compose (`memory.peak`) was not measured.
- Upgrading agentgateway: the leak matrix, the plain-JSON cases and the non-200 case in `tests/test_agentgateway_e2e.py` must pass against the new binary before the pin moves. They and the framing cases pin the framing, the id normalisation, the 200-only rule, the transformation running after the processors, 503 on an expression error and on a buffer overflow. CI's test job fails if those tests skip for a missing binary; a skip for any other reason does not fail it ([UPGRADE.md](UPGRADE.md#response-transformation)).

### At 10 times the load

Not measured past 64 concurrent calls. The gateway buffers each answer, up to `maxBufferSize`, before the transformation runs, and the transformation builds new strings from it, so the gateway's memory grows with concurrent large answers. At 640 concurrent 2 MiB answers that would be about 1,280 MiB of buffers alone, past the quickstart's 256 MiB `mem_limit`, so the kernel would be expected to kill the gateway, and every call in flight would end as `OutcomeUnknown` after the upstream acted; this was not run. A stream that keeps sending is not cut: `responseIdleTimeout` bounds only silence, and no total deadline applies once headers arrive, so a slow upstream can hold a buffer up to `maxBufferSize` for as long as it keeps writing (a non-goal here; the upstream has to be trusted to finish). Fix: size the gateway's memory limit from a peak measured at the deployment's expected concurrency, and bound concurrency at the gateway or in front of it; the redactor's 16 admission places already shed checks past that, but not the gateway's buffering.

### Rejected

- Passing some upstream statuses through. The upstream sets the status, reason phrase, headers and body, so any rule that let a gateway error through could be forged, and a passed answer would carry the upstream's reason phrase.
- Keeping the error text when it holds no echo. CEL cannot run the redactor's match.
- Waiting for agentgateway#4345. It has no release date, and the gap is open now.
- Our own agentgateway patch. Same reasons as in D28.
- Relying on the client and proxy alone (D28). Nothing makes an agent use them.

### Revisit when

agentgateway ships response processing for errors and side messages, so the redactor can scan and alert on them (#370). Live progress is needed. The pinned agentgateway changes how it frames or normalises answers.

## D36. Short-lived scan workers, under a seccomp allowlist

### Decision

Each scan worker (D29) served one result and was then killed, whether the result was readable or not; it now serves up to 32 results of one tenant (D36, amendment: tenant reuse). A retired worker is killed (SIGKILL) before its result returns; its replacement thread reaps it and closes its pipes, then starts the replacement under the 2 s start deadline; after consecutive failed replacement starts it waits 0.125 s, doubling to at most 2 s, before the next. A replacement that fails leaves its slot empty, and the next result to take that slot starts a worker within its own deadline, as before.

On Linux each worker installs a seccomp filter (`agent_bailiff/scan_filter.py`) after its resource limits and before its ready frame, so before it reads any result. The filter allows 16 system calls, `read`, `write`, `close`, `mmap`, `munmap`, `brk`, `mremap`, `madvise`, `exit`, `exit_group`, `rt_sigreturn`, `rt_sigprocmask`, `rt_sigaction`, `futex`, `setitimer` and `clock_gettime`, with a table for aarch64 and one for x86_64. Any other call, a call through another architecture's ABI, and an x32 call on x86_64 kill the process (`SECCOMP_RET_KILL_PROCESS`). The worker sets `PR_SET_NO_NEW_PRIVS` and installs the filter with `prctl`, which needs no capability, so it installs under the quickstart's `cap_drop: ALL` and `no-new-privileges`.

Before it installs the filter the worker:
- refuses to install unless `/proc/self/status` shows `Threads: 1`, since the filter covers only the calling thread;
- encodes and decodes through the 8 codecs `json.detect_encoding` can pick, since a codec imported later would open a file and be killed;
- replaces `sys.excepthook` with an exit with status 70, since printing a traceback reads source files.

A worker that cannot install the filter exits before its ready frame, which fails its start.

After the ready frame the custodian reads the worker's `Seccomp_filters` from `/proc/<pid>/status` and refuses the worker unless it is one more than the custodian's own count, which it reads when it builds the pool. A count it cannot read, its own or the worker's, fails the start closed. The field exists from Linux 5.9 (proc_pid_status(5)), so a confined custodian needs Linux 5.9 or later. A worker killed by SIGSYS is reported as "hit the scan filter (unlisted syscall)", and its result is refused as `response_internal_error`.

The custodian config key `scan_workers_unconfined` is required, and `init` writes `false`. Set to `true`, workers start without the filter and the count is not checked, and the custodian logs a warning at every start. Off Linux the custodian refuses to start unless it is `true`.

The quickstart and live-run images compile every module under `/usr/local/lib/python3.13` and `/app` to bytecode at build time (`compileall`, `--invalidation-mode unchecked-hash`); see Start cost.

### Why

D29's workers ran as the custodian's uid and served result after result, for every tenant. A parser exploit in one could read the key file and the credential store, stay to see every later result of every tenant, and use its replies on one tenant's results as a channel to another. The filter removes file, network, process and signal access; one result per worker removed the foothold and the channel. Per-tenant reuse keeps the channel closed between tenants and bounds the foothold to one tenant's next results (D36, amendment: tenant reuse). A worker holds only its tenant's results it was given and its pipes to the custodian.

The first design for #260 was a sidecar container with its own uid, reached over a Unix socket. It was dropped: the quickstart's `cap_drop: ALL` and `no-new-privileges` leave a second container as the only way to a second uid, which covers compose only and needs a socket protocol with peer checks at both ends. The filter needs no privilege, no second container and no socket, and applies wherever the custodian runs on Linux 5.9 or later. A filter on worker threads in the custodian was not possible: a seccomp filter applies to a thread and its children, and the custodian's own threads must keep their system calls.

The custodian checks the filter count rather than trusting the ready frame, so a worker started from a package that lacks the filter is refused. Under Docker's default profile every process already has one filter, so a check for `Seccomp: 2` alone would pass an unfiltered worker; one more than the custodian's own count does not.

`SECCOMP_RET_KILL_PROCESS` was chosen over returning `EPERM`: a parser that sees an error from an unlisted call could carry on in a state nobody tested, and a Python or base image upgrade that adds a system call would fail quietly. A kill fails the start probe, and the scan-filter CI job runs the filtered tests in the built quickstart image on native amd64 and arm64 runners, so such an upgrade fails CI first.

### Start cost

A single-use worker costs a start per result. The first CI run with single-use workers, run 49793862496, failed the quickstart load run in both jobs, while the same diagnostic workflow on main passed (run 49793869570, 37.3 and 50.4 calls a second at 32 clients). The images set `PYTHONDONTWRITEBYTECODE=1` on a read-only root and shipped 267 compiled modules, so each worker compiled its imports again: the worker module's import took 76 to 106 ms and a start 88 to 132 ms of CPU p50 across both runs, and 126 to 189 ms p50 under load. The failing jobs had 395 and 408 calls end as `OutcomeUnknown` (393 and 408 shed at the 16 admission slots, 2 abandoned), the host 95.7 and 98.4% busy at 32 clients, and no worker failure.

Compiling at build time cut the worker module's import to 13.2 and 14.2 ms and a start's CPU p50 to 18.2 and 24.5 ms on the CI runners (run 49803275180). On an arm64 OrbStack host (kernel 7.2.12, 10 CPUs, host load average 8 to 10, 2026-12-17) the import, read-only root, five runs each, took 80 to 110 ms in main's quickstart image and 13.3 to 14.7 ms in this one. The cost is image size, measured on the same host:

| Image | Before | After | Compiled modules |
|---|---|---|---|
| quickstart | 308,547,912 B | 329,415,071 B (+6.8%) | 267 to 1,009 |
| live-run | 1,277,224,637 B | 1,298,041,335 B (+1.6%) | 1,877 to 2,513 |

The margin is thin, and the load run is not reliably green. With precompiled single-use workers it passed in 4 of 6 jobs: commits dcfb87f, 8bef35a and 4b4e262 (filter on, run 49862563903: 52.3 calls a second at 16 clients and 39.0 at 32, every call a result) and one job of run 49803275180 (filter not yet on: 63.3 at 16, 47.6 at 32). It failed in the other job of run 49803275180 (42.3 at 16, 32.1 at 32) and in run 49868790952 at commit 5f231f2 (27.2 at 32), each time with 1 of 640 calls at 32 clients ending as `OutcomeUnknown`; in the second the custodian logged it as shed at the 16-check limit. The load run was kept and the zygote built (D36, amendment: zygote).

The scan-filter job measures a confined pool of 4 single-use workers, 4 client threads scanning small results back to back, in the quickstart image on 4-CPU GitHub runners (run 49868790952, 2026-12-16; `tests/test_scan_worker_start_bench.py`):

| Runner | Results per second | CPU per result | Cores busy | Unconfined start, wall p50 and p99 |
|---|---|---|---|---|
| amd64 | 118.9 | 32.7 ms | 3.89 | 21.9 and 22.7 ms |
| arm64 | 147.1 | 26.8 ms | 3.94 | 24.6 and 25.3 ms |

CPU per result counts the bench process and every reaped worker, and includes the start, the probe, the scan and the exit. With all 4 cores busy, the rate is the cores divided by the CPU per result: start cost, not the scan, bounds single-use throughput. The same bench on the OrbStack host above, three runs, gave 175.9 to 186.5 results a second at 20.0 to 21.9 ms of CPU each. Workers forked from a zygote, and the zygote's own start of 30.8 to 36.3 ms of CPU, which runs outside the fork lock, are measured in D36, amendment: zygote.

### At 10 times the load

At 16 clients the load run reached 52.3 calls a second with the filter on, which at 26.8 to 32.7 ms of CPU per result is 1.4 to 1.7 cores of worker starts. At 10 times that rate the starts alone need 14 to 17 cores; the custodian host saturates first, and the 16 admission slots then shed results after the upstream acted. The fix is the zygote (D36, amendment: zygote), not more workers or slots, which add CPU demand on a host already saturated.

### Not goals

- Proof of the filter's rules. The count shows that the worker added one filter after the custodian's, not which calls it allows.
- Argument checks. Within the 16 calls a worker can map executable memory and write to the descriptors it holds, its pipes to the custodian.
- A worker that lies about its own result. A compromised worker can still hide an echo in the result it was given or call it readable when it is not JSON (D29).
- A loud signal for a worker that keeps failing to start. Replacement failures are logged at most once every 10 seconds and refuse results as `response_internal_error`; the quickstart healthcheck checks only the custodian's socket, so the service stays healthy. Custodian start fails closed, since every worker started at service start must pass.
- Linux before 5.9, macOS and amd64 emulation. They need `scan_workers_unconfined`, and their workers keep D29's trust domain, one tenant each. Under amd64 emulation on an arm64 OrbStack host (kernel 7.2.12, 2026-12-17) `PR_SET_SECCOMP` fails with `EINVAL`, so a confined custodian does not start there.
- GKE Container-Optimized OS and containerd's default seccomp profile. Not tested.

### Rejected

A sidecar with its own uid (see Why); returning `EPERM` for unlisted calls (see Why); synchronizing the filter to other threads with `SECCOMP_FILTER_FLAG_TSYNC` (the worker requires one thread instead); one tenant per worker (keeps the channel between one tenant's results; since taken, D36, amendment: tenant reuse); more workers or a higher admission limit for the start cost (the host was already saturated); relaxing the load test.

## D36, amendment: zygote

### Decision

On Linux with the filter on (D36), the custodian starts one zygote, a clean Python process that forks the scan workers, instead of starting each worker from a new interpreter. `scan_workers_unconfined` and every platform other than Linux keep the started workers of D36, with no zygote. There is no fallback from the zygote to started workers: a zygote that does not start stops the custodian's start, and while no zygote runs results are refused as `response_internal_error`.

- The zygote is started like a worker (`python -I`, empty environment, `cwd` `/`) with stdin, stdout and stderr on `/dev/null` and one end of a `SOCK_SEQPACKET` socket pair as its only other descriptor. It imports `scan_worker`, `scan_filter` and `core_dumps` and no custodian module, applies the worker limits (D29, D36) and the 8 codecs, checks `Threads: 1` and sends a ready frame with its limits, which the custodian compares as for a worker. It installs no filter.
- For each worker the custodian makes two pipes and sends the zygote the byte `F` with the worker's two ends (`SCM_RIGHTS`). Anything else, a truncated message, or ends that are not pipes, makes the zygote exit 70. The zygote never reads or writes the pipes and closes its copies before it replies. It checks `Threads: 1` again, forks an intermediate that closes the control socket and forks the worker, writes the worker's pid back, and exits; the zygote reaps the intermediate and replies with the pid, or 0 when a fork failed.
- The custodian sets `PR_SET_CHILD_SUBREAPER`, so the worker becomes its child. The worker moves the pipes to 0 and 1, closes every descriptor from 3 to the hard `RLIMIT_NOFILE`, installs the filter and sends its ready frame, which now carries its pid. The custodian refuses a pid that is not its own unreaped child (`waitid` with `WNOWAIT`), a pid it already tracks, and a ready frame with another pid; it then checks the limits, the filter count and the probe as in D36. It waits for, signals and reaps a forked worker only through a pidfd (Linux 5.3; `P_PIDFD` 5.4; D36 already needs 5.9). The result's bytes are written only after the ready frame, after the fork.
- One fork lock serializes requests to the zygote. The caller's deadline bounds both the wait for the lock and the wait for the reply, so every caller returns by its deadline. The zygote has a fixed 2 s (`START_DEADLINE`) to reply once `F` is sent. A caller whose deadline comes first gets a refusal and the zygote is kept; the next fork first takes the late reply within its own deadline and sweeps, which kills the late worker. The zygote is killed and replaced only on end of file, a readable zygote pidfd, a short or bad reply or the fixed timeout. A builder thread starts the next zygote after 0.125 s, doubling to at most 2 s while starts fail or zygotes die; the doubling resets only after 8 forks in a row succeed, so a zygote killed after every fork still backs off to 2 s.
- Rotation. 128 forks and 60 s are rotation triggers, not limits: whichever comes first, checked before each fork, asks for a new zygote, and the fork that finds it still uses the current one. The limits are 256 forks and 120 s: past either, the old zygote's forks are refused as overload until the new one is swapped in, counted as `forks_refused_past_limit`. A payload failure (a death, the filter, bad framing, a reply over its cap, a failed probe) asks for a rotation, at most one a second; later requests wait and are merged. A failure seen against the generation being swapped in asks again once that build ends, and a failure rotation is counted only when a build starts. One builder thread starts the new zygote outside the fork lock while forks continue on the old one, then swaps it in under the lock. Idle workers forked from an older zygote are killed at the swap, and a replacement forked before the swap is killed when it is borrowed. The old zygote gets end of file and is killed if it has not exited within 0.2 s.
- Overload. A deadline passed while waiting for the tenant's slot, an idle worker, the fork lock, the fork reply, a worker's ready frame or a worker's reply is overload, not a payload failure: the scan is refused as before, the refusal is counted in the stats line as `overloaded_scans`, and it charges no tenant and asks for no rotation.
- Tenant budget. A payload failure after the result was written to the worker counts against the release's tenant. Before a result reaches a worker, its tenant must hold one of 3 slots, under one lock: each failure in the last 60 s holds a slot until it is 60 s old, and each scan in flight holds one until it ends. A tenant whose 3 slots are all failures has its results refused as `response_internal_error`, and those refusals ask for no rotation; a tenant whose free slots are held by scans in flight waits for one until its deadline. So no tenant has more than 3 such failures in any 60 s, and one tenant runs at most 3 scans at once. A start or probe failure counts against no tenant. The table holds at most 3 failure times for each tenant that failed in the last 60 s, and tenant ids come from verified clearances.
- One reaper. Only the custodian reaps its children, and only by pid or pidfd. The launcher refuses to start unless `SIGCHLD` is at its default. A test over `agent_bailiff/` refuses `os.wait`, `os.wait3`, `os.wait4`, `waitpid` with a pid of 0 or less, `waitid` with `P_ALL` or `P_PGID` and any `SIGCHLD` handler, and allows process creation only in `custodian/scan_workers.py`, `custodian/zygote.py` and `scan_zygote.py`. The sweep below kills any other child of the custodian, so no other code may start one: the test also refuses `subprocess`, `multiprocessing` and `pty` reached through another module's attribute, a re-export or a dynamic import. It reads `agent_bailiff/` only, not the dependencies.
- Sweep. Under the fork lock the custodian lists its children by the parent pid in `/proc/<pid>/stat` and kills and reaps, through a pidfd, each one that is not a tracked worker or a current, starting or closing zygote. It sweeps after a zygote death, a reply of 0, an error after a pid reply and each rotation. That removes an intermediate or worker left by a zygote that died mid-fork, a worker whose reply came after its caller's deadline, and any orphan the subreaper adopted. A pass that reaped a stray is followed by another, at most 3 passes: killing a stray intermediate hands its worker to the custodian after the pass listed the children, and without the next pass that worker stayed until the following sweep. The sweep stays under the fork lock: a worker is the custodian's child before its pid is registered, and only the lock keeps a sweep from seeing it in that gap and killing it. A sweep that cannot read `/proc/<pid>/stat`, or open, signal or reap a stray, such as under `EMFILE`, raises `ScanWorkerFailed`, counts once in `sweeps_failed` and leaves the strays it did not reach for the next sweep; no retry is scheduled, so they stay until the next sweep a lifecycle event runs; it frees no descriptor, so while the custodian stays out of them every sweep fails and the strays stay. One stray that keeps failing fails every sweep and blocks the strays after it in the same pass, and strays are not bounded between lifecycle sweeps. A caller whose failure triggered the sweep is refused with that error; a background rotation has no caller. The burial of a dead zygote still counts the death and requests a replacement. A rotation swaps in the new zygote, wakes the waiters and sweeps; it logs a failed sweep, calls `on_rotated` and then closes the old zygote and forgets its pid, and it does the same when the sweep raises any other exception, which still ends the builder thread. A zygote start that cannot make its control socket or pidfd fails as `ScanWorkerFailed`, and the builder backs off and retries. At close a failed sweep raises out of `close`, after the zygote was closed.
- At close, and every 60 s while scans run (D36, amendment: tenant reuse), the custodian logs one `scan worker stats` line: on-demand starts, overloaded scans, zygote starts, failure rotations, forks, forks refused past the limit, the exact fork-lock wait p99 of the last 8192 forks with its sample count, sweeps, failed sweeps, strays reaped and the longest sweep.

### Inherited state

A worker forked from the zygote holds what the zygote holds, measured in the quickstart image on an arm64 OrbStack host (2026-12-16 and 2026-12-17):

- Memory: the zygote's heap, copy on write: the standard library, the scan modules, the codecs and the parse limits. No `agent_bailiff.custodian` module, no key, credential or result, and `random` not imported. Resident memory: zygote 12.6 MB, a forked worker 10.8 MB, a started worker 11.8 MB.
- Descriptors: only 0, 1 and 2, with 2 on `/dev/null`. The control socket never reaches a worker. The one shared mapping is `gconv-modules.cache`, read-only.
- Limits: `RLIMIT_AS`, `RLIMIT_CORE` 0, `oom_score_adj` 1000 and `PR_SET_DUMPABLE` 0 (the custodian gets `PermissionError` on the zygote's and a worker's `/proc/<pid>/maps`). The environment is `{'LC_CTYPE': 'C.UTF-8'}`, as for a started worker.
- Address layout, the `str` hash secret and the stack canary (`__stack_chk_guard`, aarch64) are the same in every worker of one zygote and differ between zygotes and between started workers. A test in the image checks that `hash("abc")` and the address of libc's `printf` match between siblings and change across a rotation.
- Random numbers come from `getrandom` per call; `random`, if imported, reseeds after fork. CPython's at-fork hooks reset the threading and logging locks, and the zygote has one thread.

### Why

D36's start cost bounded single-use throughput: with all 4 cores busy, the rate was the cores divided by the CPU per result. The quickstart load run then shed 1 of 640 calls at 32 clients in 2 of 7 branch jobs after precompiling, against 30 of 30 green on main, and relaxing the load run was rejected. A started worker's floor is the interpreter: `python -I -c pass` took 7.7 to 7.9 ms of CPU and `-I -S` 5.4 to 5.7 ms on the arm64 host, so trimming imports could not reach a fork.

The zygote keeps every D36 property: short-lived workers, the same filter installed by each worker before its ready frame, `Threads: 1`, the filter count of one more than the custodian's, and `scan_workers_unconfined` as before. The zygote is not filtered: it needs `fork`, `recvmsg`, `dup2` and `waitid`, so a third allowlist on two architectures, and its filter would make a worker's count two more than the custodian's. It never parses a result; its only input is the custodian's end of the socket pair, and a worker holds no descriptor to it and cannot call `socket`, `kill` or `ptrace`. Reaching the zygote needs the custodian's socket, so the custodian already taken.

Unconfined workers keep the started path because an unfiltered worker shares the zygote's uid and could signal it. That also covers amd64 emulation, where filters cannot be installed and pidfd calls were reported to fail with `ENOSYS`.

A caller's deadline ends its wait for the reply but never kills the zygote. An architecture review of an earlier draft, which killed the zygote when a caller's deadline passed, found that under CPU saturation, with a fork-lock wait p99 near 300 ms, it would kill healthy zygotes, and each kill could leave a zombie until `pids_limit`. A later draft let the lock holder wait the full 2 s for the reply whatever its deadline: with the zygote stopped, a caller with a 0.5 s deadline returned after 2.0 s. A test stops the zygote and checks that 4 callers with 0.5 s deadlines each return within 0.6 s. The sweep replaced a `waitid(P_ALL, WNOWAIT)` peek, which both reviews measured returning the same pid on every call; it missed live strays and never ran after a reply of 0, and in the review's probe no fork succeeded from the 35th killed intermediate under `--pids-limit 24`. A test in the image now kills 50 intermediates under that limit and then forks.

### Start cost

The scan-filter job's bench runs started and forked workers in interleaved rounds with the same flags (`tests/test_scan_worker_start_bench.py`); CPU counts the bench process and every reaped worker, intermediate and zygote, read after the pool closes and reaps the zygote. The job fails when the forked arm's CPU per result is above 0.3 of the started arm's.

On 4-CPU GitHub runners, run 50551438002 (2026-12-19), 4 workers, 4 client threads, three rounds of 400 small results per arm, medians:

| Runner | Arm | Results per second | CPU per result | Cores busy |
|---|---|---|---|---|
| amd64 | started | 145.0 | 27.62 ms | 4.01 |
| amd64 | forked | 817.0 | 3.08 ms | 2.51 |
| arm64 | started | 139.0 | 28.25 ms | 3.93 |
| arm64 | forked | 453.3 | 5.51 ms | 2.49 |

The forked arm's CPU per result was 0.112 of the started arm's on amd64 and 0.195 on arm64.

On the arm64 OrbStack host, 4 CPUs for the container, three rounds each (2026-12-19, load average 4): started workers 209.5 results a second at 18.75 ms of CPU each and 3.94 cores busy; forked workers 763.9 results a second at 3.18 ms and 2.47 cores, a ratio of 0.17. The forked arm leaves cores idle: one zygote forks one worker at a time.

In the quickstart load run of the same CI run, on amd64, every call returned a result: 51.2 calls a second at 16 clients and 37.1 at 32. The custodian container's cgroup v2 `cpu.stat` counted 16.8 and 17.0 ms of CPU per call at those levels, every process in the container included, from the direct baseline through the trace export. Its stats line at close: 1,093 forks, 9 zygote starts, no failure rotation, 2 on-demand starts, 9 sweeps, no stray, longest sweep 2.59 ms, and a fork-lock wait p99 of 64 ms. That figure is the upper bound of a power-of-two bucket, so the p99 lay between 32 and 64 ms, around the 50 ms trigger in D29's Revisit when; the buckets could not tell which side, so they were replaced by the exact p99 of the last 8192 waits with its sample count.

A zygote start took 30.8 to 36.3 ms of CPU on the arm64 host. It runs outside the fork lock. At 128 forks per zygote that adds 0.24 to 0.28 ms of CPU per result. Failure rotations at one a second cost at most 3.6% of one core under any mix of failures, against about 1.1 cores for a rotation on every failure at 30 results a second.

### At 10 times the load

At 10 times 37.3 calls a second (D36), 373 results a second, forked workers need 1.1 to 2.1 cores at the CI runners' 3.08 to 5.51 ms of CPU per result, where started workers needed 10 to 12.2. What breaks first is the single zygote, which forks one worker at a time: with 4 workers it reached 453.3 results a second on the arm64 runner and 817.0 on amd64, with cores left idle, so 373 is near the arm64 ceiling of about 453 a second. Past that ceiling callers wait on the fork lock until their deadlines; those refusals are counted as `overloaded_scans` and charge no tenant and ask for no rotation, so overload neither locks tenants out nor churns zygotes. The fix is sharding: more than one zygote, each with its own fork lock and control socket forking for a fixed share of the workers, its own rotation and backoff, and one sweep that knows every zygote's workers. It is not built, since one zygote meets the measured load; the trigger is in D29's Revisit when. Admission stays at 16 checks with the same shed path.

### Not goals

- A measured pids budget. Estimated from reviewed figures, not under load: 19 idle threads, up to 32 gRPC threads, one replacement thread per worker and the builder, 60 at 8 workers; processes: the workers, the zygote, a starting and a closing zygote, one intermediate and one unregistered worker, 13; about 73 of the quickstart's 128. Each stray goes at the next sweep.
- The sweep's cost on a host or the live-run. `/proc` lists every pid the custodian can see, so outside a container the sweep reads every host process under the fork lock, at each rotation. The stats line records the longest sweep.
- amd64 emulation. pidfd calls were reported to fail with `ENOSYS` there; it runs unconfined (D36), so it uses started workers.
- Native amd64 outside CI, GKE Container-Optimized OS and containerd's default seccomp profile. Not tested.
- The tenant budget (3 a minute) and the failure-rotation cap (one a second) were chosen, not measured. A tenant whose results really do break the parser is refused for up to 60 s. A result that keeps its worker busy past the deadline is overload, so it charges no tenant and asks for no rotation: a tenant can hold a worker for a full deadline on each scan, at most 3 at once, without being refused. One tenant runs at most 3 scans at once, so a deployment with one tenant uses 3 of the 4 workers; its other results wait for a slot within their deadline.

### Rejected

A pool of started workers kept ahead or more replacement threads (same CPU per result, and started workers already held 3.9 of 4 cores); trimming imports or `-S` (5.4 to 7.9 ms floor); `multiprocessing` forkserver (pickling across the boundary, a `__main__` preload, a filesystem listener socket and a resource tracker, and the forkserver reaps, so the custodian loses the exit status); a `clone` with `CLONE_PARENT` through ctypes (skips CPython's at-fork hooks); one fork, with the zygote reaping and reporting the status (another protocol, and orphans still reach the custodian at rotation); a filtered zygote (see Why); forking the custodian (D29); one worker reused per tenant (keeps the channel between one tenant's results, D36; since taken, D36, amendment: tenant reuse); a `waitid(P_ALL, WNOWAIT)` peek to find strays (see Why); fewer clients or a higher shed limit in the load run.

## D36, amendment: spare workers

### Decision

The custodian keeps two scan workers per response worker (`IDLE_SCAN_WORKERS_PER_RESPONSE_WORKER`, `agent_bailiff/service/run.py`); at most `response_workers` scans still run at once. A retired worker is killed before its result returns, and reaped on its replacement's thread; a worker kept for its tenant goes back idle (D36, amendment: tenant reuse).

### Why

With one worker per scan slot, a scan waited for a used worker to be reaped and its replacement forked. In the quickstart load run (32 clients, 4 vCPU shared by the stack) the branch went red 4 of 10 runs and main 0 of 10; every red run was a tenant's check shed past its 8 places after the upstream acted (`OutcomeUnknown`). The stats line showed `idle_wait_p99_ms` 10.7 to 29.9 and `retire_p99_ms` 7.0 to 14.8, both on the scan path, where D29's reused workers had neither.

### Cost

Four more idle processes at the default, about 11 MiB RSS each (arm64 container, RSS not PSS), and the start bound doubles to `2 x response_workers` x 2 s.

### Rejected

Spares inside `ScanWorkers`: its tests and its every-worker-busy deadline treat pool size as scan concurrency; the caller sizes the pool instead. A larger tenant share (D32): hides the wait instead of removing it.

## D36, amendment: tenant reuse

### Decision

A scan worker serves up to 32 results (`REUSE_RESULTS`) of one tenant, and is handed none 30 s or more after its first (`REUSE_AGE`, `agent_bailiff/custodian/scan_workers.py`), and is then killed; a result handed over just before can reach the worker, which controls when its input pipe drains, and finish up to its 5 s deadline later. The age is checked when the worker is taken, again just before the result is handed over, and when it comes back; there is no timer, so an idle bound worker past 30 s is killed at its next take, when the spares rule or an eviction picks it, or at a zygote swap. A fresh worker is bound to the tenant of its first result, taken from the release's verified clearance as for the tenant budget (D36, amendment: zygote). A worker is never unbound or lent to another tenant. The filter, the filter count check, the limits and the zygote are unchanged.

- Kill cases. A worker is killed, and a fresh replacement started as before, on: any worker failure, a passed deadline mid-exchange included; an unreadable result; a detected echo, so a worker that gets a locate request serves no later result; any other exception once the worker is borrowed; a worker of an older zygote or launcher generation; a worker that is no longer alive; its 32nd result; and its first use 30 s or more after its first result.
- Take order. A result takes an idle worker bound to its tenant, else a fresh worker, else waits within its deadline for a pending replacement, and only then takes the least recently used worker bound to another tenant, counted as `evicted_bound`: that worker is killed and replaced in the background, under the replacement backoff, and the result waits within its deadline for that or any other worker it may take. A bound worker found invalid or past its age is retired off the scan path and the take goes on. The 30 s count starts at the first result, so an idle fresh worker never ages out.
- Spares. When a worker goes back bound and the fresh idle workers plus pending replacements are fewer than half the pool, the least recently used worker bound to another tenant is retired off the scan path, counted as `retired_for_spares`, so a new tenant finds a fresh worker. The rule is off while the last replacement failed, and back on after the next worker start that succeeds, on demand or in the background.
- Rotation. A zygote rotation, by forks, age or failure, kills idle bound workers of the old zygote as it does fresh ones, and a worker of the old zygote out on a scan is killed when it comes back. The zygote's 60 s rotation trigger can retire a bound worker before its own 30 s.
- Stats. The `scan worker stats` line is logged at close and at the first scan 60 s or more after the previous line (`STATS_LOG_INTERVAL`). It adds `scans`, `reused_scans`, `reuse_hit_rate` (reused over scans, 0.0 before the first), `retired_at_cap` (32 results or 30 s), `retired_on_echo_or_unreadable`, `retired_for_spares`, `evicted_bound` and `start_failures` (failed worker starts, the ready frame and probe included).
- Rollback. `REUSE_RESULTS` 1 restores single use. It is a constant, not a config key, so a rollback is a release.

### Why

Single use cost the start, not the scan. In a container with 2 CPUs (2026-12-27 and 2026-12-28) a single-use result took 4.3 to 9.7 ms of CPU and about 1,640 page faults: 415 for the fork and exit, 420 for the intermediate fork, 390 for the filter install and 100 for the parse. A reused worker took 0.41 to 1.19 ms and 32 faults, near D29's reused workers at 0.57 to 0.61 ms. Under an open loop of 60 results a second on 4 scan slots, single use peaked at 19 to 25 scans in flight with 29 to 39 arrivals over the cap; reuse peaked at 4 with none. `gc.freeze` and `gc.disable` gave no measured gain, and the fork floor alone, 1.4 to 2.1 ms, is above a reused scan. The quickstart load run's 1 red in 13 against main's 0 in 10 is not significant (Fisher p 0.565), so the decision rests on the CPU and open-loop measurements.

The filter already removes file, network, process and signal access, so single use added one property: no persistence from one result to the next. Binding a worker to one tenant keeps the boundary D36 drew between tenants, and the caps bound the persistence within one.

The scan-filter job's bench (`test_time_filtered_tenant_reuse`, `tests/test_scan_worker_start_bench.py`) runs four arms of 16 client threads on 4 forked workers: single use and reuse, for one tenant and for 16. Each reuse arm is compared with single use at the same tenant count, since the tenant budget holds one tenant at 3 scans in flight and single use for one tenant then runs at less concurrency than for 16. In the container above, medians of three rounds:

| Tenants | Arm | Results per second | CPU per result | p99 |
|---|---|---|---|---|
| 1 | single use | 450.0 | 4.49 ms | 49.7 ms |
| 1 | reuse | 2,609.9 | 0.78 ms | 8.6 ms |
| 16 | single use | 318.8 | 6.31 ms | 305.6 ms |
| 16 | reuse | 1,979.1 | 1.02 ms | 180.6 ms |

The job fails when reuse for one tenant takes more than 0.3 of single use's CPU per result, or reuse for 16 tenants more than 1.0 of its CPU or 2.0 of its p99; measured 0.174, 0.162 and 0.591, with no failed scan. In the 16-tenant arm the slowest results are each client's first and those at the 32-result cap, which wait for a fresh worker.

### Cost

For up to 32 results or 30 s, an exploited worker can read its tenant's later results, across that tenant's tasks and upstreams, and lie about them: hide an echo, or call a result readable that is not JSON (D29). Worker strings never leave the custodian, so it has no channel for bytes, but it can signal a few bits per result: calling a result unreadable (the agent sees `response_unreadable` and no tenant is charged), which echoes it reports, and its exit status. A worker that reports an echo or an unreadable result is killed, which ends those signals; a worker that lies by replying clean stays until its cap. An idle bound worker past its age holds its tenant's past results until it is next taken or retired.

A worker that one result breaks fails on the next, so its failure, and its docket entry, name operation N+1; the tenant charged is the same. A worker killed from outside after its liveness check and before the write fails that scan and charges its tenant, as before.

### At 10 times the load

Many tenants at low rates drive the hit rate to 0: each result finds no worker bound to its tenant and takes a fresh one, the single-use cost. The spares rule keeps that fork off the scan path while replacements keep up, and retires no bound worker while replacements fail, so a fork outage does not kill tenants' live workers; past that, results take bound workers of other tenants on the scan path, counted as `evicted_bound`. Revisit when `reuse_hit_rate` stays below 0.5, or `evicted_bound` above 1% of `scans`, across stats lines under load: then size the pool by active tenants.

### Rejected

Single use (cost above); binding per tenant and upstream (costs reuse and buys little, since no worker string is forwarded); serving waiting results in strict arrival order (hit rate 0.003, p99 275 ms from a convoy, and an overload refusal in single use); capping reuse while results wait, from 1 to 8, and evicting only while pending replacements are no more than waiting results (p99 stayed near 170 ms; the tail is the tenant budget and the wait at the 32-result cap).

## Deferred

- Target-bound minting and an OpenBao or KMS key backend, with a release-only custodian key.
- Effector targets other than Kubernetes, and more than one effector instance.
- A `CheckResponse` hook for outcomes (reconciliation covers them). The response hook only redacts echoed credentials (D20).
- A standards check of the chain format against RFC 8693 and the OAuth Transaction Tokens draft before 1.0.
