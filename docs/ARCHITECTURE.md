# Architecture

agent-bailiff lets an agent use a credential for one approved tool call without holding it. It runs as separate processes behind a gateway. The first and only gateway adapter is agentgateway v1.8.1.

Contents:

- [Components](#components)
- [One tool call](#one-tool-call)
- [Data](#data)
- [Signed records](#signed-records)
- [Control](#control)
- [Failure behaviour](#failure-behaviour)
- [Credential tiers](#credential-tiers)

## Components

```mermaid
flowchart LR
    A["agent"] -->|"MCP tools/call + x-bailiff headers"| G["agentgateway"]
    G -->|"1 ExtMcp check"| D["decide"]
    G -->|"2 ExtMcp check + clearance"| C["custodian"]
    G -->|"request + credential header"| U["upstream MCP server"]
    G -->|"catalog tool + signed release"| E["effector"]
    E -->|"impersonated call"| KA["Kubernetes API"]
    D -->|"signed entries"| K["docket"]
    C -->|"signed entries"| K
    E -->|"signed entries"| K
    O["control CLI"] -->|"signed entries"| K
    D ---|"writes ledger, reads suspension"| L[("ledger + suspension")]
    C -.->|"reads"| L
    E -.->|"reads suspension"| L
    O ---|"writes"| L
```

Components keep separate private keys. Signed clearances and docket records are verified against public keys each verifier pins by key id in config it owns; Unix socket peers are checked by uid.

### Processes

| Component | Runs as | Listens on |
|---|---|---|
| decide | its own uid; owns the ledger | Unix socket for the gateway (ExtMcp) |
| custodian | its own uid; in the ledger group | Unix sockets for the gateway (ExtMcp request, and the redactor's response socket) |
| docket | its own uid | Unix socket for decide, custodian, control and the issuer |
| docket archive | `archiver_uid`; in the docket reader group | none |
| control | decide's uid, run on demand | none (CLI) |
| docket export (optional) | its own uid; in the docket reader group | none; sends OTLP/HTTP to a collector |
| agentgateway | its own uid | the agent's MCP connection (TLS in the quickstart) |
| effector | its own uid | 127.0.0.1 HTTP, the gateway's MCP upstream for catalog tools |

### What each component holds

| Component | Holds | Holds read-only |
|---|---|---|
| decide | its signing key, policy, cost table, routes, the ledger (writer), the suspension switch | |
| custodian | its signing key, key encryption key, credential store, binding table, claims database, routes, released credentials for calls in flight | the ledger and suspension state |
| docket | the active segment, sealed segments, their manifest and the heads snapshot, pinned writer keys | the receipt directory |
| docket archive | its checkpoint, the archive directory, the receipt directory, pinned writer keys | the manifest and sealed segments |
| control | its signing key; decide's config | |
| docket export (optional) | its checkpoint, pinned writer keys | |
| agentgateway | gateway config; its TLS key in the quickstart | |
| effector | its signing key, the operation catalog, the cluster token and audit token, pinned custodian and decide keys | |

## One tool call

```mermaid
sequenceDiagram
    participant A as agent
    participant G as agentgateway
    participant D as decide
    participant C as custodian
    participant K as docket
    participant U as upstream MCP server
    A->>G: tools/call with x-bailiff headers
    G->>D: ExtMcp check
    D->>K: signed entry
    K-->>D: acknowledgement
    D-->>G: clearance
    G->>C: ExtMcp check with clearance
    C->>K: signed entry
    K-->>C: acknowledgement
    C-->>G: credential header
    G->>U: request with credential header
    U-->>G: result
    G->>C: result and clearance, on the response socket
    C-->>G: result, credential echoes replaced
    G-->>A: result
```

The diagram shows an allowed gateway-bound call. For the effector tier, see [EFFECTOR.md](EFFECTOR.md). A refusal at decide or at the custodian ends the call there.

### 1. The agent sends the call

The agent sends `tools/call` with its task root, delegation links, a leaf proof for this exact call and a nonce in `x-bailiff-*` headers.

### 2. Decide

agentgateway calls decide's processor. Decide:

- maps the gateway service and tool name to a tool id and resource through its routes;
- verifies the delegation chain and leaf proof with agent-warrant;
- checks scope, cost (from decide's cost table, never the agent), policy and suspension;
- reserves the operation in the ledger and marks it issued;
- writes a signed docket entry and waits for the sink's acknowledgement;
- signs a clearance (`agent-bailiff/clearance/v1`) for this operation and returns it as gateway metadata.

A refusal at any step returns an error and no clearance.

### 3. Custodian

agentgateway calls the custodian's processor with the clearance. The custodian:

- verifies the clearance signature and audience;
- re-verifies the chain and leaf proof from the call itself, and checks the recomputed digests against the clearance;
- checks that the ledger reservation for the op_id is issued and not revoked;
- looks up the credential binding from its own table, and refuses `binding_mismatch` unless its target is the service the gateway routed the call to;
- applies canary checks, decrypts the credential, and checks suspension;
- claims the op_id once under a per-task rate limit;
- writes a signed docket entry and waits for the acknowledgement;
- sets the credential as a header on the upstream request.

It also removes every agent header except `accept`, `content-type`, `mcp-protocol-version`, `traceparent` and `tracestate`.

### 4. Upstream

The upstream MCP server receives the call with the credential header.

### 5. Redactor

agentgateway calls the custodian's redactor on its response socket with the `tools/call` result and the clearance. The redactor:

- takes the call's in-flight entry;
- refuses a result over 2 MiB;
- admits at most 16 results to the scan at once (D27);
- replaces any echo of the released credential with a marker and writes an alert entry linked to the release.

The refusal guard then checks the result.

A result with no in-flight entry is refused as `response_unmatched` before admission, and at most 4 such refusals are recorded at once.

### What the docket holds for a call

The entries for a verified call carry the clearance's trace id and op_id, so the decide and custodian entries for one call can be joined. Early refusals may have no op_id.

Decide and custodian refusals before verification are logged, not docketed. Decide records at most 16 agent-caused and 16 other refusals per task root per 60 s, each followed by one capped marker.

## Data

| Store | Format | Written by | Read by |
|---|---|---|---|
| Ledger | agent-warrant's `TaskLedger` (SQLite) | decide, and control running as decide's uid | decide and control; the custodian, read-only through the shared group |
| Suspension | `<ledger>.suspension`, a directory | control, running as decide's uid | decide, the custodian and the effector |
| Credential store | SQLite, mode 0600 | the custodian only | the custodian only |
| Claims | SQLite | the custodian only | the custodian only |
| Docket | segments of signed records | the docket, appending records its pinned writers signed | see [DOCKET.md](DOCKET.md) |

- Ledger: holds reservations, issued and outcome state, and revocations (binding, task, tenant).
- Suspension: the directory is owned by decide, group the ledger group, mode 0750. A `suspended` file in it means suspended. Decide and the custodian both treat anything they cannot verify as suspended.
- Credential store: each credential is encrypted with AES-GCM under its own data key; the data key is wrapped by the key encryption key. Both use the associated data `{tenant, credential_id, target}`.
- Claims: the op_id is the primary key, so a second release of the same operation fails. Task denies from canary hits are stored here.
- Docket: signed records with per-writer sequence and hash chains, appended to an active segment that is sealed once it reaches `segment_bytes`. A sealed segment is removed from the host only after the archiver has written a receipt for a verified copy. See [DOCKET.md](DOCKET.md).

## Signed records

All records are Ed25519 signatures over agent-warrant's canonical JSON, encoded as `b64url(payload).b64url(signature)`. The payload carries `typ`, `v` and `kid`. Decoding is strict: unknown fields and a wrong `typ` are refused.

### Clearance

Fields: `typ, v, kid, iss, aud, iat, exp, op_id, tenant, task, root_binding, leaf_binding, request_digest, tool, resource, args_digest, cost, credential_id, target, trace_id, entry_id`.

Decide caps its lifetime at decide's `max_proof_age`; the custodian refuses one longer than its own `max_clearance_lifetime`.

### Docket entry

Type `agent-bailiff/docket-entry/v1`. It records:

| Part | Fields |
|---|---|
| who | principal, tenant, task root, links, agent key |
| what | tool, resource, args digest, cost |
| policy | id, version, digest, rule, verdict |
| what was done | performed, outcome, credential tier |
| how | hop, component, decision, reason |
| revocable handles | |

### Docket grant

Type `agent-bailiff/docket-grant/v1`. Fields: `grant_id`, `at` and `root_token`, the issuer-signed task root as `task issue` wrote it.

Only a grant writer (the docket config's `grant_writers`) appends grants, and it appends nothing else. See [DOCKET.md](DOCKET.md), Record types.

## Control

`agent-bailiff control` runs as decide's uid against decide's config.

| Command | Effect |
|---|---|
| `revoke` | takes one signed docket line, verifies it against pinned writer keys, and revokes its handle at the chosen level (`link`, `task`, `tenant`, `root`) in the ledger |
| `suspend` | sets the suspension switch |
| `resume` | clears the suspension switch |

From a grant, `revoke` takes `task`, `root` or `tenant`, after verifying the root against an issuer key in control's `issuers` and that issuer's allowance.

Each action is applied first and then recorded as a control entry in the source record's trace. An unacknowledged entry is reported as unrecorded.

Automation that revokes from docket records, such as the quickstart's `rule.py`, uses the same `Control` API with its own control key, so it signs as a separate docket writer and never shares a sequence with the operator CLI. It has control's authority.

## Failure behaviour

Decide and the custodian fail closed:

- An error refuses the call.
- No clearance or credential is returned on an error path.
- A docket write that is not acknowledged refuses the call.

Control applies its action first and reports it as unrecorded if its entry is not acknowledged.

check-config refuses a gateway config with any of:

- `failOpen`;
- a missing decide header allowlist;
- a custodian header filter;
- stateful mode;
- the wrong processor order;
- a missing redactor;
- missing or unbounded upstream timeouts;
- a non-Unix processor target;
- a gateway-bound upstream over `http` to a host other than `127.0.0.1` or `[::1]`;
- a gateway-bound service whose target host and port differ from its `--upstream SERVICE=HOST:PORT` entry, or that has none;
- two `--upstream` entries on one listener, counting loopback names, loopback addresses and unspecified addresses as one per port;
- a `backendTLS` with any key but `root`;
- a `gateways` entry other than one `default` TLS listener, or `mcp.port` beside it.

## Credential tiers

The docket records a credential tier for each release.

| Tier | Status | Meaning |
|---|---|---|
| `gateway-bound` | implemented | the credential is long-lived and never reaches the agent, and the operation binding holds only at this layer |
| `effector` | implemented | no credential is released. The custodian signs a release, and the effector runs the operation itself under an identity the target limits; see [EFFECTOR.md](EFFECTOR.md) |
| `target-bound` | not built yet | credentials narrowed or minted per operation at the target |

Other key backends are not built yet.
