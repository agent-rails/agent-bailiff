# Threat model

Scope: agent-bailiff with the agentgateway v1.8.1 adapter, each component under its own OS user on one host, as described in [ARCHITECTURE.md](ARCHITECTURE.md). On managed clusters (GKE, EKS) the effector serves reads only; see [MANAGED_CLUSTERS.md](MANAGED_CLUSTERS.md).

This document lists what agent-bailiff protects, who it defends against, where the trust boundaries sit, how each threat is mitigated and which risks remain. Read Assets, Attackers and Trust boundaries first. Threats and mitigations and Residual risks are each grouped by subject.

Contents:

- [Assets](#assets)
- [Attackers](#attackers)
- [Trust boundaries](#trust-boundaries)
- [Threats and mitigations](#threats-and-mitigations)
  - [Task scope and replay](#task-scope-and-replay)
  - [Headers and gateway configuration](#headers-and-gateway-configuration)
  - [Credential release](#credential-release)
  - [Revocation and suspension](#revocation-and-suspension)
  - [Upstream behaviour and credentials](#upstream-behaviour-and-credentials)
  - [Docket records, grants and control](#docket-records-grants-and-control)
  - [Local access and key files](#local-access-and-key-files)
  - [Effector and Kubernetes](#effector-and-kubernetes)
- [Residual risks](#residual-risks)
  - [Trusted parties](#trusted-parties)
  - [Agents and task roots](#agents-and-task-roots)
  - [Scope and routes](#scope-and-routes)
  - [Echo redaction and responses](#echo-redaction-and-responses)
  - [Revocation and suspension risks](#revocation-and-suspension-risks)
  - [Docket](#docket)
  - [Grants and task issue](#grants-and-task-issue)
  - [Process state and clocks](#process-state-and-clocks)
  - [Gateway and processors](#gateway-and-processors)
  - [Channel authentication and the quickstart stack](#channel-authentication-and-the-quickstart-stack)
  - [Agent-facing content](#agent-facing-content)
  - [Provider credential check](#provider-credential-check)
  - [Release webhook and admission](#release-webhook-and-admission)
  - [Effector and cluster privilege](#effector-and-cluster-privilege)
  - [Pinned dependencies](#pinned-dependencies)

## Assets

- Credentials in the custodian's store, and the key encryption key.
- Each component's signing key.
- The ledger: reservations, revocations and issued state.
- The suspension switch.
- The docket: the record of decisions, releases, control actions and issued task roots (grants).
- The effector's cluster token and audit token, and the custodian's release key.
- The power to mint the effector's and audit account's tokens, held by the off-host minter and by every principal with `create` on their `serviceaccounts/token`.

## Attackers

1. **A hijacked agent**, for example through prompt injection. It holds a valid task root, links and agent key, and can send any MCP traffic the gateway accepts.
2. **A compromised decide.** It holds decide's key and the ledger writer, but no credentials.
3. **A compromised upstream MCP server.** It receives every request routed to it, including the credential header. For catalog tools the upstream is the effector, which agent-bailiff owns.
   - 3b. **A compromised effector.** It holds the effector's cluster token and audit token, but no credential store and no signing key the custodian or decide trusts.
4. **A local user** who is not root and is not one of the component users, including a member of the ledger group who is not decide.
5. **An operator error**, such as a misconfigured gateway, a permissive directory mode or a wrong config path.

Root on the host is trusted. It can read every key and every file.

## Trust boundaries

```mermaid
flowchart LR
    A["agent (untrusted)"] -->|"MCP, over TLS in the quickstart, verified with the install CA"| G["agentgateway"]
    G -->|"Unix sockets, 0750 directory, peer uid check"| D["decide"]
    G -->|"Unix sockets, 0750 directory, peer uid check"| C["custodian"]
    D -.->|"clearance, carried by the gateway as processor metadata"| C
    D -->|"signed entries, Unix socket"| K["docket"]
    C -->|"signed entries, Unix socket"| K
    E["effector"] -->|"signed entries, Unix socket"| K
    I["issuer"] -->|"grants only"| K
    D -->|"decide and control write, as decide's uid"| L[("ledger and suspension directory")]
    C -.->|"reads through the ledger group"| L
    G -->|"https, or http on loopback only"| U["upstream MCP server"]
    C -.->|"release, carried by the gateway over 127.0.0.1"| E
    E -->|"HTTPS with a pinned CA"| KA["Kubernetes API"]
```

Each boundary in the diagram is described below.

- Agent to gateway: the MCP connection, over TLS in the quickstart, verified with the install CA. The agent is untrusted.
- Gateway to processors: Unix sockets in a 0750 directory with the gateway's group. Each processor checks the peer uid on accept.
- Decide to custodian: the clearance, signed by decide and verified with the custodian's pinned decide keys.
  - It is necessary but not sufficient. The gateway carries it as processor metadata.
  - Against v1.8.1, agent headers named after it, `params.clearance` and a top-level `mcpGuardrails.clearance` neither override the clearance decide issued nor supply one when decide sets none; decide refuses a `params._meta.clearance` as `malformed_request` before the custodian runs.
- Components to docket: a Unix socket; the sink checks the peer uid and each writer's pinned key, sequence, previous hash and record type. The issuer writes grants only.
- Decide to custodian through the ledger and suspension directory: decide and control, both as decide's uid, write; the custodian reads through the ledger group.
- Gateway to upstream: `https`, verified with the install CA for an upstream in the quickstart stack (`ca_file: install`) or with the system roots for any other, or plain `http` on loopback only. In the quickstart, gitea-mcp is reached through a TLS sidecar whose network namespace it shares, and reaches Gitea over a Unix socket.
- Custodian to effector: the release, signed by the custodian and verified with the effector's pinned keys, carried by the gateway over 127.0.0.1.
- Effector to Kubernetes: HTTPS with a pinned CA; the cluster enforces the generated RBAC and admission policies. See [EFFECTOR.md](EFFECTOR.md).

## Threats and mitigations

Each entry names a threat and the mitigation for it. Short entries are in tables; longer ones are lists.

### Task scope and replay

| Threat | Mitigation |
|---|---|
| A hijacked agent calls a tool or resource outside its task | Decide verifies the chain and leaf proof, and refuses out-of-scope calls and unknown costs. The custodian re-verifies the same proof itself. |
| A hijacked agent replays a call | The leaf proof binds tool, resource, arguments and nonce. The op_id is reserved in decide's ledger, and claimed once in the custodian's claims database. |

- Threat: A task meant to read one resource and write another can also write the first, because its scope lists both tools and both resources
  - Mitigation: A scope is a list of permissions, and a call is allowed only when one permission covers both its tool and its resource, with its cost at most that permission's `max_cost_per_call` (D21).
  - Decide and the custodian run the same check on the leaf scope (`out_of_scope`, `cost_over_call_cap`).
  - A delegated link narrows per permission: a child permission that takes tools or resources from two parent permissions is refused at `delegate` and at verification.
- Threat: A grant ending mid-segment, such as `gitea/repos/acme-*` or `gitea.issues_*`, covers a resource or tool the issuer did not mean (`acme-evil`, `gitea.issues_delete`)
  - Mitigation: Decide and the custodian each refuse a call whose root or any link scope, not only the leaf, holds a resource pattern that is not exact or ending at `/*`, or a tool pattern that is not exact or ending at `.*` (`unbounded_scope`).
  - `task issue` refuses either at issue, and the custodian refuses to load a binding with such a resource or any tool pattern.
  - Templated routes fill each placeholder, which must be a whole segment, from an identifier argument (route documents) or a DNS-label argument (catalogs), so an argument cannot add a segment, `..` or text to another segment.

### Headers and gateway configuration

| Threat | Mitigation |
|---|---|
| A gateway config that fails open | check-config refuses `failOpen`, a missing decide header allowlist, a custodian header filter, stateful mode, a missing refusal guard, a missing or misplaced redactor, the wrong processor order, missing or unbounded upstream timeouts, a non-Unix processor target and an unsafe method surface. |

- Threat: A hijacked agent sends its own credential headers, identity headers such as `sudo` or `x-forwarded-user`, or tampers with `x-bailiff-*` headers
  - Mitigation: On every hooked method the custodian removes every agent header except `accept`, `content-type`, `mcp-protocol-version`, `traceparent` and `tracestate`, and every bound credential header, from the upstream request.
  - check-config requires a gateway header modifier that removes `authorization`, `proxy-authorization`, `cookie`, `bailiff-release` and every bound credential header, and refuses one that removes any `x-bailiff-` header or `traceparent`.
- Threat: A gateway config sends a gateway-bound service to an endpoint of the writer's choosing, such as `https://attacker.example/mcp`, another service's upstream, or another port on an upstream's host, and the custodian releases the service's credential there (CWE-918)
  - Mitigation: check-config requires one `--upstream SERVICE=HOST:PORT` entry for each gateway-bound service and refuses a target whose host and port differ from it, so the config file alone cannot send a credential to another origin. Two entries may not share a listener; `localhost`, `localhost.localdomain`, `localhost4`, `localhost4.localdomain4`, `localhost6`, `localhost6.localdomain6`, `ip6-localhost`, `ip6-loopback`, names under `.localhost`, loopback addresses and the unspecified addresses `0.0.0.0` and `::` count as one per port, and an IPv4-mapped IPv6 address is refused.
  - Trust assumption: whoever sets check-config's arguments chooses where credentials may go. In the quickstart that is the operator, through `compose.yaml` and `BAILIFF_UPSTREAM_SERVICE` and `BAILIFF_UPSTREAM_ORIGIN` in `.env`. Bootstrap refuses an upstream config whose service and url do not match those values; that is a usability check, not a control, since both come from the same operator.
  - Residual: the scheme and path are not compared, so an origin that routes by path can hand the header on, and an `http` and an `https` target to the same loopback host and port pass the same entry. The name is not resolved, so one that resolves elsewhere, or two DNS names for one server, is not caught.
  - Residual: check-config runs before the gateway starts. A config edited or reloaded after the check is not checked ([#360](https://github.com/agent-rails/agent-bailiff/issues/360)).
- Threat: One tool is routed on two services and a wildcard resource binding covers both, so a call routed to the second service releases the first service's credential, which the gateway sends to the second service's upstream
  - Mitigation: the custodian processor passes the service the gateway routed the call to, and the custodian refuses `binding_mismatch` unless the credential binding's `target` is that service. The agent picks a service only by calling a tool the gateway routes there; it cannot set the service apart from the gateway's routing.
  - An effector binding is exempt; its target is a cluster label and its release is a signed token only the effector redeems (D34).
- Threat: A network observer, or a container that answers for a name the gateway resolves, reads a released credential or an agent's proof headers in transit
  - Mitigation: check-config refuses a gateway-bound upstream over `http` unless the host is the literal address `127.0.0.1` or `[::1]`, and a `backendTLS` with any key but `root`. The client and the stdio proxy refuse an `http` gateway url on the same terms.
  - A service name is not trusted over `http`: an absent single-label name falls through to the host resolver, for example while its container restarts, so the name does not fix the peer, and `localhost` is resolved after the check.
  - The quickstart serves TLS on every hop that carries a released credential, proof headers or a Gitea password: the gateway's MCP listener (`gateways.default`), the stub upstream, and a sidecar in front of gitea-mcp, which shares the sidecar's network namespace and binds `127.0.0.1`.
  - Gitea serves only a Unix socket, which gitea-mcp and bootstrap use; neither Gitea nor bootstrap has a network.
  - Each leaf is signed by a per-install CA whose key is never written (D24).
  - The gateway trusts only that CA for an upstream in the stack (`ca_file: install`), and the client and the stdio proxy trust only the CA passed as `cafile` or `--gateway-ca`.

### Credential release

| Threat | Mitigation |
|---|---|
| A compromised decide asks the custodian for any credential | The custodian takes the binding from its own table, re-verifies the chain, leaf proof and request digest from the call, checks the reservation, claims each op_id once, and rate-limits per task. It releases only credentials covered by authority the caller can present. |
| A copied clearance is reused | It is bound to one op_id, audience, request digest and expiry, and the op_id can be claimed once. A clearance in the gateway access log releases nothing on its own. |
| Bulk decryption of the credential store | Data keys are wrapped per credential, with tenant, credential id and target as associated data. Decryption happens only in the custodian, after verification. |

### Revocation and suspension

| Threat | Mitigation |
|---|---|
| An operator revokes a task root, link, task or tenant, or suspends every call, and a call still goes through | Control revokes through the ledger, which decide and the custodian both read. Suspension is checked by decide before it issues a clearance, and by the custodian just before it claims a release. |
| Suspension state is swapped or faked | The suspension directory's parent must be owned by root or decide, be in the ledger group, and not be group or other writable. The directory is opened relative to that parent without following symlinks. Anything unverifiable counts as suspended. |
| Canary credential use | A canary release is refused, denies the task in the claims database and writes an alert entry. Control can then revoke the task. |
| An upstream that reflected a credential keeps receiving it on later calls | The first echo trips the credential's echo breaker, and every stored credential of the tenant holding the same secret, in the claims database. The custodian refuses their releases as `echo_breaker_open` before the upstream acts, until a different secret is stored. A durable echoed-secret record of the tenant then refuses that secret under any credential, as `echoed_secret_retired`, and no reset clears it. Decide cannot reset a trip or remove a record. See [DECISIONS.md](DECISIONS.md) D31. |

### Upstream behaviour and credentials

| Threat | Mitigation |
|---|---|
| An upstream acts, then answers with a bailiff refusal reason so the agent prepares the call again | check-config requires a response-phase refusal guard on `tools/call` that turns an upstream tool error whose only content is a refusal reason into a JSON-RPC error; the client classifies it as `OutcomeUnknown`. Gateway refusals never pass a response-phase processor. |

- Threat: An upstream returns the released credential in its `tools/call` result, raw or encoded, so it reaches the agent
  - Mitigation: The custodian keeps the released value for that call and its redactor, which check-config requires before the refusal guard, replaces each echo in the result's strings with a marker and writes a `credential_echo` alert linked to the release.
  - A result the redactor cannot match or read fails the call closed; the client reports `OutcomeUnknown`.
  - The first echo also trips the credential's echo breaker, so later releases of that secret in the tenant are refused before the upstream acts.
  - See [DECISIONS.md](DECISIONS.md) D20 and D31.
- Threat: An upstream puts the released credential where no response processor runs: JSON-RPC error text, an event-stream side message, or a non-200 status line, headers or body
  - Mitigation: check-config requires a response transformation on the gateway. It keeps only the call's own result event, replaces any other answer with a JSON-RPC error whose message is `error text withheld`, and fails a non-200 answer so the gateway returns HTTP 503 `internal error`. This holds for a client that reaches the gateway directly too, for the answer shapes tested in `tests/test_agentgateway_e2e.py` (D35).
  - A withheld error or a dropped side message is not recorded or alerted (#370).
  - See [DECISIONS.md](DECISIONS.md) D35.
- Threat: A stored upstream token can do more than the bindings need, so a compromised upstream that receives it can too
  - Mitigation: For a Gitea upstream, `credential-check` refuses a token with scopes beyond `required_permissions` or reach outside `binding_resource` into a private repository or a `limited` or `private` owner, before `put-credential --expect-fingerprint` stores it.
  - A token stored anyway with `--accept-broader` carries `broader` in its exception set, and each release entry dockets the set.
  - The token's user is the primary bound. See [DECISIONS.md](DECISIONS.md) D25.

### Docket records, grants and control

| Threat | Mitigation |
|---|---|
| A forged or altered docket record | Records are signed with pinned keys and chained per writer. The sink refuses a bad signature, unknown key id, wrong sequence or broken chain. |
| A forged or tampered record is used for control | Control verifies the signature and pinned key id, and refuses its own writer's records. It also refuses a record whose tenant handle does not match its tenant. |

- Threat: A pinned writer key signs records claiming another component's hop, to change a task's principal, counts or revoke record in `docket tasks`, or a root's use in `docket grants`
  - Mitigation: `docket grants` counts allows only from `--decide-pin` writers.
  - `docket tasks` counts a `decide`, `custodian` or `control` record only from a writer pinned for that hop (`--decide-pin`, `--custodian-pin`, `--control-pin`), reports the others on stderr and exits 3.
  - PRINCIPAL and `record` come only from decide records; a grant never sets the principal.
- Threat: A grant writer lists a task as `granted` in a tenant its issuer does not serve, or hands out a `record` for it
  - Mitigation: `docket tasks --issuers` checks every grant's root against the issuer allowance, as control does.
  - A root that fails sets neither `granted`, `expires_at`, `record` nor `roots`, so a revocation naming only its binding does not mark the task; its time is replaced by the first trusted record's.
  - The row is `invalid` only when no grant of the task passes, and the command exits 4.
  - Only `verified` rows are selected for revoke in the documented pipeline.
- Threat: A grant writer revokes a task of another tenant, or a writer appends a record type it does not own
  - Mitigation: Each writer appends one record type: writers in `grant_writers` (or pinned with `--grant-pin`) only grants, every other writer only entries; the sink refuses, and readers reject, the other type as `wrong_record_type`.
  - Control revokes from a grant only when the root in it verifies against an issuer key in control's `issuers` and that issuer's allowance covers the root's tenant, principal, budget and depth.

### Local access and key files

| Threat | Mitigation |
|---|---|
| A local user connects to a processor or the sink | Peer uid checks on every socket; processor sockets sit in a 0750 directory with the gateway's group. |
| Key or database file substitution | Key files and databases are opened with owner, mode, link and parent checks. The custodian re-checks its databases before each use. |
| A crash dump or a same-uid process reads a service's memory (signing key, KEK, TLS key, released credentials, call results) | On Linux `decide run`, `custodian run`, `effector run`, `agent-bailiff-webhook serve` and each scan worker set `PR_SET_DUMPABLE` 0 before they load a key or read a result. If that fails, `decide`, `custodian` and `effector` exit refused, `webhook serve` exits with the error, and a scan worker stops before it reports ready. A crash then writes no core, including to a helper that `core_pattern` pipes to, where `RLIMIT_CORE` does not apply; a same-uid process cannot `ptrace` the service or read its `/proc/<pid>/mem`, `environ` or `fd`. The inherited environment is readable by the same uid until the call, and the arguments stay readable through `/proc/<pid>/cmdline` for the life of the process, so secrets go in files, never in the environment or on the command line. Profilers that attach to memory, such as `py-spy`, and exporters that read `/proc/<pid>/fd`, `io` or `environ` must run as root or with `CAP_SYS_PTRACE`. Short-lived commands, such as `put-credential`, `control` and `agent-bailiff-webhook audit`, stay dumpable. |

### Effector and Kubernetes

| Threat | Mitigation |
|---|---|
| A third-party MCP server or the agent obtains a cluster credential | No cluster credential is released. The effector's token never leaves the effector. |

- Threat: A hijacked agent reaches the cluster with a catalog tool outside its approval
  - Mitigation: The effector rebuilds the request from the catalog and refuses unless the release, decide's clearance, the catalog digest, the arguments and the derived resource all agree.
  - The admission webhook requires a valid 10 s release for the exact write and checks oldObject against object.
  - The effector locally claims an op-id once and rejects releases predating its start; admission is stateless and cannot enforce either property.
- Threat: A compromised effector uses its token for other actions
  - Mitigation: Its service account can only impersonate the synthetic users and only for the catalog's calls in the tenant namespaces.
  - Each synthetic user's own RBAC is limited to its identity's calls in its tenant's namespaces.
  - Admission denies synthetic users every write outside the catalog's writes and their tenant's namespaces, replicas outside the range, a restart that changes anything but the two allowed pod template annotations bound to its op-id, and requests without one well-formed op-id.
- Threat: A retry after `outcome_unknown`, or a second task, repeats a restart that already landed
  - Mitigation: In Enforce, the release webhook refuses a Bailiff restart when the stored Deployment was restarted less than the pinned restart interval before the release was issued; admission runs inside the API server's update, so concurrent restarts land once. Another principal with Deployment patch rights can reset the interval; it can already restart the Deployment directly.
- Threat: An untrusted workload joins the release webhook Service
  - Mitigation: The webhook namespace is a trusted boundary: before Enforce, access review must establish that untrusted principals cannot create Pods or workload controllers, exec/attach/ephemeral containers, mount the TLS Secret, or mutate Services, Endpoints or EndpointSlices there.
  - The webhook audit reports any serving endpoint that is not a Pod running the generated template (nested fields compared exactly after known defaults; scheduler fields and any pull secret names accepted; annotations not checked), any unconverged rollout, and access to Pod status, port-forward, `nodes/proxy`, service account tokens and mutating admission.
  - In Enforce, two admission policies deny everyone but the deployer and the listed control-plane controllers writes to the namespace's workloads, Services, Secrets and RBAC and to the webhook registration, deny everyone exec, attach, port-forward, Pod and Service proxy and ephemeral containers, and let only control-plane controllers write Pods, ReplicaSets and endpoints and only a Pod's own node change its IPs.
  - The deployer, anyone who can mint a controller, scheduler or node credential (for example by creating tokens or Pods in `kube-system`, impersonating those identities or approving a kubelet client certificate; the audit access-reviews the effector and Bailiff identities for those rights, including legacy and constrained impersonation of the deployers, controllers, serving nodes, `system:masters` and any user, group or node, while grants scoped to other names and other principals stay a manual review), `nodes/proxy`, mutating admission and changes to the policies themselves (exempt from admission policies; reported by the audit) remain outside the guard.
- Threat: A grant widens the effector or a synthetic user, for example a legacy `impersonate` rule, a binding to `edit` or a grant to `system:authenticated`
  - Mitigation: Admission refuses bindings that name the effector, its audit account (also as a `system:serviceaccount:` user name) or a synthetic user, and RoleBindings to `system:authenticated` or the service account groups, unless the applier makes them.
  - The drift check, at startup and 60 s after each check ends, compares the effector's and audit account's effective rules in every namespace, every synthetic user's catalog calls in its own namespaces, catalog grants to `system:authenticated` from other bindings, and every generated object with the generated set; any difference stops the effector.
  - On GKE, where the rules review is incomplete, it accepts only the pinned evaluation error, and each account's own access review must deny a fixed list of dangerous actions.

## Residual risks

These are known and accepted for the current release:

### Trusted parties

- **The upstream MCP server is trusted.** It receives the credential in the request. For `gateway-bound` credentials, the operation binding holds only at this layer.
- **Root is trusted.** Root can read keys, the credential store and the docket.
- **A compromised decide controls the ledger.** As the ledger owner it can drop revocations or alter reservations. The custodian's reservation check catches bugs, not a hostile decide. Its independent checks are the chain, leaf proof, binding table, claims and rate limit.
- **Control trusts pinned signers for bindings.** It revokes the root and link bindings named in a record signed by a pinned decide or custodian key, so a compromised signer can name any binding.
- **An automated revoke rule has control's authority.** It runs as decide's uid and can read decide's signing key, like control. It acts only on the signed fields it matches; anything it does not match is not revoked.

### Agents and task roots

- **There is no agent-key revocation across chains.**
- **`--actor` is recorded as given.** It is not tied to the caller's OS identity.
- **A task root is bound to its agent's key only if the agent's uid cannot reach the issuer.** Decide checks `covers` on every call, spend per task and revocation at root, link, task and tenant level, and a task root is bound to the agent's public key.
  - An agent that can use the Docker daemon or read the issuer key or the custodian's key encryption key and credentials can mint its own root or read the service credential, and none of those checks apply. Run the agent as a uid with no Docker access and no read on the issuer key, and run `task issue` as the operator; the agent receives the task root and its own key as files. A single-user host where the agent owns the Docker socket does not meet this.
  - `agent-bailiff proxy run` detects at start that its user can reach a Docker daemon: a listener, or an existing socket the user can write to, at `DOCKER_HOST` (when `unix://`), `/var/run/docker.sock` or the usual per-user locations under `$HOME`, the passwd home, `$XDG_RUNTIME_DIR` and `/run/user/<uid>`, or a `DOCKER_HOST` that is not a `unix://` URL. A writable socket with no daemon counts, because a daemon that starts later grants Docker. `--allow-shared-user` skips the refusal for development and prints a warning.
  - The check is a start-time guard against misconfiguration, not a boundary. It does not see a socket path it does not probe, including rootless sockets elsewhere and a `DOCKER_HOST` that names a socket reachable by another path, a Docker context (`DOCKER_CONTEXT`, `currentContext`), a group membership or `sudo` granted after start, or a route to the issuer key that does not use Docker, and it does not check the issuer key itself, whose host path the proxy cannot know. An agent that is not started through `proxy run` is not checked.
  - The MCP host config that launches the proxy must not be writable by the agent user; otherwise the agent can add `--allow-shared-user` or change the environment the check reads.
- **A copied task root and agent key stay valid until the root expires.** Renewing a task issues a new root and does not revoke the old one; the old root is valid until its TTL (default 1 hour) or a manual revoke. Revoke by task through `docket tasks --json` and `control revoke --level task`. A task that never made a call is listed from its grant and revoked from it; a root signed without a grant is listed only once it is used.

### Scope and routes

- **Arguments outside a route's schema are not checked.** A route document's schema checks only the arguments that build the resource, such as `owner` and `repo`; the upstream MCP server gets the rest as the agent sent them and decides what they mean.
  - A server that reads another argument as a different repository acts outside the scope decide checked, and arguments such as `issue_read`'s `output_path` reach it unchecked.
  - The quickstart trusts gitea-mcp for this, as it trusts it with the released token.
- **A tool grant ending at `.*` covers tools routed later.** Tool grants are enforced exact or ending at `.*`, so `gitea.issues_*` is refused, but `gitea.issues.*` covers any tool routed later under `gitea.issues.`, across every separator: `x.*` covers `x.a_b`, `x.a/b`, `x.a-b` and `x.a:b` as well as `x.a.b`. Grant exact tools where the set must not grow.
- **`_meta` values in `tools/call` are not bound to the proof.**
- **v1 scopes are accepted until the cutoff.** A root with a v1 scope, which pairs every listed tool with every listed resource, is accepted when issued before `scope_v1_cutoff`.
  - The issuer sets `issued_at`, so an issuer key can still mint a v1 root with free pairing, backdated, until the cutoff; a root lasts at most 86,400 s, so none is accepted after the cutoff plus that.
  - `init` writes 0, which accepts none.
  - Decide logs each accepted v1 root as a `scope_v1_accepted` warning with its root binding; the docket does not record the scope version, so docket entries before the cutoff plus 86,400 s are the v1 candidates.
- **Decide and custodian cutoffs are not checked against each other.** If the custodian's `scope_v1_cutoff` is earlier than decide's, decide allows and reserves a v1 call that the custodian then refuses; it records that as `chain_refused`. Both services log their effective cutoff at startup. Set them equal; see [UPGRADE.md](UPGRADE.md).
- **A scope must fit a 4,096 B task file.** agent-warrant allows 16 permissions and 64 entries, but the task file holds at most 4,096 B. `task issue` refuses a larger scope before signing, so the limit shows at issue, not on a call. Two permissions over 20 repositories make a 1,670 B task file, and 16 single-pair permissions 2,738 B.
- **A GitHub read route binds the owner, the repository and the method only.** `issue_read` and `pull_request_read` put `method` in the resource, so a task names the methods it allows; a scope that ends in `/*` allows all of them.
  - With github-mcp-server v2.4.2, `issue_read` offers `get_sub_issues` and `get_parent`, which may return issues of another repository that the token can read; whether GitHub does so was not tested.
  - The issue or pull request number and every other argument reach github-mcp unchecked.

### Echo redaction and responses

- **Echo redaction covers only the call's own `tools/call` result.** agentgateway v1.8.1 runs no response processor on a JSON-RPC error or on an event-stream message other than the result (`notifications/message`, server-initiated requests), so the redactor never scans them.
  - The gateway's response transformation (D35) withholds them instead: error text becomes `error text withheld`, side messages are dropped, and an upstream non-200 becomes HTTP 503 `internal error`. Measured against the pinned v1.8.1 binary on 2026-12-26 (`tests/test_agentgateway_e2e.py`): a direct client gets no echo from error text, a side notification, a side request, a disguised id, a truncated or malformed stream, or a non-200 reason phrase or header, and the access log holds no echo.
  - Nothing is recorded for a withheld or dropped message: no `credential_echo` alert, no docket entry, and no echo breaker trip. An upstream non-200 leaves one gateway log line ending `transformation body expression failed`. Detection is tracked in #370.
  - The property holds for this call's answer only. An upstream that keeps a credential released for one call and returns it in a later call's result, or in a `tools/list` result, is not caught, since the redactor matches only the credential released for the call it scans (#370).
  - A `tools/call` answered with 503 may have run upstream. The client reports `OutcomeUnknown("http_503")` and never resends it; nothing above it may retry without reconciling the target.
  - Other gateway stdout output, at any log level, and default trace and metric attributes were not checked, so operators must still treat the gateway's stdout as able to hold a released credential: restrict who can read it and bound how long it is kept. check-config still requires `frontendPolicies.accessLog.remove` to include `mcp.error.message` and refuses other access-log, `config.logging`, `config.tracing` and `config.metrics` settings.
- **Echo redaction is best-effort, not a containment boundary.** It suppresses the literal forms listed in D20, matched case-sensitively.
  - A form shorter than 12 characters is not redacted, such as a short credential or a Basic password under 12 decoded characters, and neither is the password of a Basic token that does not decode to UTF-8, nor a Basic user and password pair or password that contains a NUL character. The locate table's echo count cannot cover a form with a NUL (D29), so a Basic password with a NUL is not supported. `put-credential` and the custodian refuse such a credential unless its owner stored it with `--accept-unredactable` (D22); the custodian then logs a warning at each release.
  - The exception is bound into the row's encryption context but not to a version, so restoring an earlier complete row for the same binding, with write access to the store file, brings back that row's credential and exception.
  - A short field inside a longer opaque token, such as one part of a multi-part API key, is neither found nor checked.
  - Only JSON keys and strings are scanned. A credential that appears as a JSON number, such as an all-digit key the upstream returns unquoted, is never found; this is a known non-goal.
  - A hex dump, re-wrapped base64, Unicode lookalikes, an echo split across JSON strings, or any other transformation (hashed, encrypted, reversed, re-encoded other than as listed in D20) is not found.
  - The control against an upstream that leaks its credential is a short-lived, target-bound credential. Only the credential released for the call is matched, not one released for another call.
  - A result that holds another target's credential, one not released on that call, is not redacted: redaction scans only the value released on that call. This is a non-goal.
- **The echo breaker stops repeats, not the first reflection.** The credential has already reached the upstream, its logs and anything before the gateway (D31).
  - An agent that can make an upstream echo can trip every credential of its own tenant holding that secret and so force a provider rotation. It cannot trip another tenant's credentials.
  - The unit retired is the secret material: for Basic, the password. Echoing one Basic account's password retires every credential in the tenant whose secret shares it, other accounts included, by design. A Basic token stored unpadded or URL-safe, accepted only with `--accept-unredactable`, does not share forms with the padded token and is not retired by its echo ([#344](https://github.com/agent-rails/agent-bailiff/issues/344)).
  - Storing a different secret clears the trip, and `put-credential` refuses the echoed secret. That proves the stored value changed, not that the provider revoked the old secret.
  - The echoed secret stays burned for the tenant after the reset: its record refuses it under any credential id or target, and there is no command to lift it. A secret the provider cannot rotate cannot be bound again in that tenant.
  - `put-credential` opens the claims database read-write, and creates its echo tables if they are missing, so it runs as the custodian's uid, which owns that file. It gets no new access, since it already writes the credential store as that uid.
  - Results already in flight when it trips are redacted, not refused, and a release that passed the trip check before the trip was written proceeds.
  - If the claims database cannot be written at the trip, every credential release is refused as `claims_unavailable` until it can. If the trip or record cannot be sealed, the custodian holds the echoed value in memory and refuses every release of that secret in the tenant as `echo_breaker_open` until it can. A restart before either write loses the trip, the record and the hold, and releases the secret again until its next echo; this is an accepted risk, tracked in [#344](https://github.com/agent-rails/agent-bailiff/issues/344).
  - `put-credential` cannot see the custodian's holds. While the record is not written it can store the held secret; the running custodian refuses its releases, but a restart before the record commits releases it. Same accepted risk, [#344](https://github.com/agent-rails/agent-bailiff/issues/344).
  - Holds are capped at 256 per tenant. A tenant past the cap is refused as `claims_unavailable` until the custodian restarts, so an agent that can make many distinct secrets echo while the backend fails can deny its own tenant, not another. Held-pending writes, at most 4,096, exist only while the claims database cannot be written, when every credential release is refused anyway.
  - Replacing the key encryption key, or a corrupted trip row, leaves a trip that cannot be verified and keeps refusing until an operator deletes the row by hand, which the docket does not record.
  - Downgrading to a release without the breaker turns it off; tripped credentials are released again.
- **Response admission isolates tenants only within a bound, and a shed result has no docket entry.** The redactor admits at most 16 results at once and scans `response_workers` of them at a time (default 4, at most 16). Each tenant has a share of 16 // `response_workers` places and may borrow more only outside a reserve of two shares; freed scan slots go to the tenant holding fewest (D32).
  - A result beyond its tenant's limit, or beyond 16, is shed after the upstream acted: its in-flight entry is freed, the client reports `OutcomeUnknown`, and the redactor logs a count at most once every 10 seconds but records no entry naming the operation, as it does for a call the gateway abandons while it waits.
  - A tenant within its share keeps it against two other tenants when one borrows. Three or more noisy tenants, one of them borrowing, can still shed its results: at 8 workers with one borrower and two tenants within their share the victim lost 37 of 74 calls in one run. At `response_workers` 1 one tenant can hold every place. A victim call waits for every stalled scan ahead of it: about (1 + ceil(N / `response_workers`)) x 5 s behind N waiting calls when every slot is stalled, so 2 x `response_workers` identities that each send one stalling call bring it to about the gateway's 10 s timeout (#359). The 5 s scan deadline does not bound a slot's hold: an echo that trips the breaker holds its slot after the scan for the trip work, measured at 6.2 s for 100,000 stored credentials that hold the echoed secret (D31), so each such echo ahead adds that to the wait (#344).
  - A tenant's grant is kept for 10 s after it holds and waits for nothing, for at most 1024 such tenants, so a tenant that sends one call at a time does not look never granted unless 1024 other tenants went idle after it. A tenant first seen, or idle for 10 s, goes first at equal slots held, and `response_workers` such identities (4 at the default) could keep passing a waiting call of a tenant granted before. A call that has waited 1 s goes ahead of all calls that have waited less, so this passing ends after 1 s; after that a call whose tenant holds no slot is passed only by calls that have waited 1 s of tenants that hold none and were granted no later, and a call whose tenant holds a slot can be passed by such calls of tenants that hold fewer until its tenant's own held scans end, up to 5 s plus the trip work of any echo among them that trips the breaker (D31, D32).
  - gRPC refuses a call past its 32 concurrent calls before the handler, without regard to tenant or a log line, and that call keeps its in-flight entry until `inflight_ttl`. Loss in agentgateway or the relay before the handler is not covered (#287).
  - A tenant's in-flight header bytes are capped at `inflight_max_bytes` x `inflight_per_tenant` // `inflight_max`, so one tenant with large credentials cannot fill the byte bound for others.
  - A docket sink that does not answer holds every refusal that records an entry, and with it the scan workers, until the docket client times out. Its timeout (5 seconds by default) applies to each blocking socket call and is not a deadline for an append, and appends wait for one client lock with no timeout, so a sink that keeps answering slowly holds them with no overall bound.
  - See [DECISIONS.md](DECISIONS.md#d27-response-admission-claim-then-size-then-slot) and [D32](DECISIONS.md#d32-per-tenant-response-admission-and-in-flight-byte-share).
- **Scan worker processes run as the custodian's uid; on Linux a seccomp allowlist, not the uid, keeps them from its files.** Each worker parses untrusted results of one tenant, at most 32, and is handed none 30 s or more after its first, and is then killed (D29, D36, D36 amendment: tenant reuse).
  - On Linux 5.9 or later each worker installs a filter of 16 system calls before it reads a result, with no file, network, process or signal call; any other call kills it. The custodian refuses a worker whose `Seccomp_filters` count is not one more than its own. A parser exploit is left with its tenant's results and its pipes to the custodian, and no other tenant's result reaches the same process.
  - For up to 32 results or 30 s, an exploited worker can read its tenant's later results, across that tenant's tasks and upstreams, and lie about them. It has no channel for bytes, but can signal a few bits per result: calling a result unreadable (the agent sees `response_unreadable`, no tenant is charged), which echoes it reports, and its exit status. A worker that reports a detected echo or an unreadable result is killed; one that lies by replying clean stays until its cap. The age is checked when a worker is taken, so an idle bound worker past 30 s holds its tenant's past results until it is next taken or retired. A worker that one result breaks fails on the next, so the failure and its docket entry name operation N+1, under the same tenant.
  - The filter does not check arguments: within the 16 calls a worker can map executable memory and write to its pipes. The count shows that a filter was added, not which calls it allows.
  - With `scan_workers_unconfined` set, required off Linux, before Linux 5.9 and under amd64 emulation, workers run without the filter: a parser exploit can open the custodian's key file and credential store. The custodian logs a warning at every start.
  - The child is exec'd with an empty environment, `cwd` `/`, no inherited descriptors and no needles; unconfined, the process boundary stops accidental inheritance only.
  - On Linux each worker is capped at 256 MiB of address space, is not dumpable (`PR_SET_DUMPABLE` 0, which also stops a core piped to `systemd-coredump`; `RLIMIT_CORE` 0 does not) and has an `oom_score_adj` of 1000, so the OOM killer prefers a worker to the custodian; that is a preference, not a guarantee. The memory limit must cover the workers' peak (about 111 MiB each for a 2 MiB result) beside the custodian, or a burst of large results can kill the custodian. A worker failure refuses its result as `response_internal_error`; a replacement is started for every killed worker. A worker killed from outside after its liveness check and before the write fails that scan and charges its tenant.
  - The released credential's forms never reach a worker. A worker learns one bit per result: whether the custodian asks it to locate the result's strings, which it does only when the first reply holds an echo. The custodian checks every entry of the locate table (bounds, order, a quote, a JSON string, and the same number of echoes as the first reply), scans the text it keeps before each string it replaces to check that the entry opens a string, and refuses a bad table as `response_internal_error` with a docket entry.
  - Given a truthful first reply, a lying table can only get the result refused or get the same splice an honest table gives: it cannot make the custodian replace anything but whole strings, skip a string that holds an echo, or change the bytes between replaced strings.
  - A worker that lies in its first reply can hide an echo, or call a result readable that is not JSON, which the custodian then returns, or splices, without checking that it is JSON. Unconfined, a compromised worker can also read the credential store directly while it shares the uid.
- **On Linux with the filter on, scan workers are forked from one zygote, so siblings share its memory layout and secrets until it is replaced.** The zygote is an unfiltered process of the custodian's uid that never reads a result (D36, amendment: zygote).
  - Every worker of one zygote has the same address layout, `str` hash secret and stack canary, measured in the quickstart image on arm64 (the canary as `__stack_chk_guard`). A leak from one worker that does not crash it, such as an address or the hash secret, holds for its siblings until the zygote is replaced: a new one is asked for after 128 forks or 60 s, and the old one forks no worker past 256 forks or 120 s. Workers from another zygote, and started workers, differ.
  - Crash probing: a payload failure (a death, the filter, bad framing, a reply over its cap) asks for a new zygote, at most one a second, and the old one keeps forking until the new one is swapped in (up to 1 s of cap plus a start, 25 ms idle and 285 ms on a saturated host as measured). A tenant's failures in the last 60 s and its scans in flight together hold at most 3 slots, so no tenant has more than 3 such failures in any 60 s, concurrent scans included, and the attempts against one layout are at most 3 times the tenants with budget left. A scan that passes its deadline is overload: it is refused but charges no tenant and asks for no rotation, so a result that hangs its worker costs that tenant only the worker's time, at most 3 workers at once.
  - The zygote has no filter. Its only input is the custodian's end of a socket pair: one byte and two pipe ends, anything else and it exits. A worker holds no descriptor to it and cannot call `socket`, `kill` or `ptrace`, so reaching the zygote needs the custodian's socket, that is, the custodian already taken. The zygote holds no custodian module, key, credential or result, and the result's bytes go to a worker only after it has forked and sent its ready frame.
  - Unconfined workers, and every platform other than Linux, are still started one interpreter at a time, with no zygote: an unfiltered worker could signal a zygote of the same uid.
  - Each forked worker becomes the custodian's child through `PR_SET_CHILD_SUBREAPER`. The custodian checks that the pid is its own unreaped child and matches the ready frame, and sweeps, kills and reaps any child it does not track, including orphans the subreaper adopts. On a host the sweep reads every process in `/proc`; its cost there is not measured.
- **The in-flight release map is per custodian process.** A custodian restart between release and result, or a result that arrives after `inflight_ttl` (180 s by default, at least the 120 s upstream timeout cap plus 30 s), fails the call as `response_unmatched` after the upstream acted, and the client reports `OutcomeUnknown`.
  - In the v1.7.0 tests, `requestTimeout`, `backendRequestTimeout` and `responseIdleTimeout` (1 s each) did not cut a 3.2 s event stream that sent a message every 0.4 s, so these timeouts do not keep a stream inside `inflight_ttl`; the v1.7.0 schema's other timeout fields do not bound one either: `mcp.targets[].policies.http.requestTimeout` sets the same backend request timeout as `backendRequestTimeout`, and both `maxConnectionDuration` fields let an in-flight request finish (read from the v1.7.0 schema and source, not run), so there is no whole-stream deadline to set (see [DECISIONS.md](DECISIONS.md#d28-echoes-outside-the-result-and-streams-past-the-in-flight-window)).
  - Because the response transformation buffers the whole body (D35), a stream that `responseIdleTimeout` cuts ends in HTTP 503 rather than a truncated body, and progress messages do not reach the client while the call runs.
  - The custodian records the refusal as a `response_unmatched` entry under decide's entry when the clearance's signature verifies, even past its expiry, so the operator can find a call that acted upstream without a checked result. The custodian writes at most 4 of these records at once; an unmatched result that arrives while 4 are being written is refused and counted in a log line but gets no entry, so after a restart with many calls in flight, or under a flood of replayed results, some of these calls leave no docket record.
  - A clean result writes no entry either, so the docket cannot tell such a call from one that completed; the client's `OutcomeUnknown` and the count line, which names no tenant or operation, are the only traces. The record is best-effort under overflow. More than one custodian behind one gateway does not correlate releases with results.

### Revocation and suspension risks

- **A credential that has already been released lives until the upstream stops using it, and a completed effect is not undone.** A release that has passed the custodian's suspension check completes.
- **An old record can be replayed to suspend again after a resume.** Control runs as decide's uid, and a replay only makes things more restrictive.
- **The revocation tables only grow.** There is no retention.

### Docket

- **The docket is tamper-evident, not tamper-proof.** The sink uid or root can truncate or delete it.
  - Signatures do not detect removed records; see [DOCKET.md](DOCKET.md) for writer-side rollback detection and its limits.
  - The sink starts from a heads snapshot and checks only the SHA-256 of the records before it, so the sink uid or root can rewrite those records and the snapshot together and the sink still starts; a scheduled `docket verify --snapshot` with an alert on exit 1 is required to detect it, within the interval between runs.
- **Docket report roles bind keys to hops, not to tenants.** One decide key serves every tenant, so a compromised decide key can write task rows, principals and counts for any tenant in `docket tasks`; a compromised custodian key can add rows, releases and refusals for any tenant; and a `--control-pin` key can mark any task revoked without a ledger change. `docket tasks --ledger` compares STATE with decide's ledger, flags each task where they differ and exits 5, so this false `revoked` shows only in a report run without `--ledger`. `--ledger` does not check the counts or the principal.
  - ROOT `verified` says only that an allowed issuer signed the task root: a compromised custodian key can still add releases and refusals to a verified task, and a compromised decide key can write allows, a principal and a `record` under it.
  - A grant writer can no longer list a task as `granted` or hand out its `record` without an issuer-signed root (ROOT `invalid`, exit 4), but its grants still open rows and count toward the budget. Any of them can fill the report's 1 GiB budget so that it refuses.
  - Control itself checks no role. Binding control and custodian writers to tenants waits for per-tenant keys (#109); a decide record whose principal differs from the root's is not checked, a non-goal while one decide key serves every tenant. Use `docket grants --issuers` for the issuer-verified principal of a root.
- **Unrecorded refusals.** Decide and custodian refusals before verification (`malformed_request`, `chain_invalid`, and an `internal_error` before the chain verifies) are logged, not docketed, so an unauthenticated caller cannot grow the docket.
  - One exception: when the custodian verifies decide's clearance, checks that the request is the one the clearance names and then refuses the chain, it records `chain_refused` with the handles from the clearance, and the caller sees `release_refused`. A forged clearance, or a request that does not match the clearance (`clearance_mismatch`), records nothing.
  - The redactor records `response_*` refusals only for a call whose release it holds or whose clearance verifies; a missing or unverified clearance, and an append the docket does not take, are logged only. It records `response_unmatched` once per operation in the same way as `chain_refused`.
  - The custodian records each operation's `chain_refused` once while it holds that operation among its last 65,536 recorded refusals, in memory, so a restart or eviction within the clearance lifetime can record it again. It also tries again after an append the docket did not acknowledge, which can record it twice; once the sink acknowledged the entry it does not try again, even if the client then fails to save its head.
  - The custodian records `already_issued` and `task_denied` once per operation in the same way. For all three, an identical refusal that arrives while the first one's append is still in flight is not appended. If the docket then refuses that append outright (for example `overloaded` at its connection cap or `docket_full` at its free-space floor), neither is recorded until a later identical refusal arrives. The first one logs a `was not written` warning naming the tenant, task, op and reason; the second logs only the gateway processor's `custodian processor refused a release` line with the caller-facing reason (`chain_invalid` for `chain_refused`) and, for `chain_refused`, the custodian's `custodian refused the chain` line with the library reason. Neither names the tenant, task or op. Nothing is released either way.
  - The agent holding the clearance can send its own request with a broken leaf proof, so a `chain_refused` entry does not show that the operation was never released. `chain_invalid` includes calls on a revoked or expired task, so a revoked agent's later attempts leave only log lines.
  - Decide keeps two refusal budgets per task root in a 60 s monotonic window: one for reasons the agent's request causes (`out_of_scope`, `unknown_cost`, `cost_over_call_cap`, `no_binding`, `policy_denied`, `needs_approval`) and one for every other verified reason (suspension, ledger, docket, internal errors, `already_*` replays). Each records 16 refusals, then one marker with the task's handles (`refusals_capped` or `operational_refusals_capped`), then only logs. Padding with refusals of either class cannot hide an agent-caused refusal: either it is recorded or `refusals_capped` is, and the quickstart rule revokes on `refusals_capped` only, so a suspension, an outage or a replayed request does not revoke a task.
  - `no_binding` and `unknown_cost` can also come from an operator's binding or cost table gap, so an agent that retries such a call 17 times in 60 s is revoked. A refusal counts unless the docket client reports that it was not written (the sink was unreachable or refused it); a lost or mismatched acknowledgement, or a failed sink write, counts.
  - Decide tracks at most 4096 windows per tenant and 65536 in total. A refusal it cannot track is recorded as `tenant_refusals_capped` once per tenant per window, with a warning log, for at most 65536 tenants at once, and otherwise only logged. That marker names the task that hit the limit, not a culprit, so the rule does not revoke on it.
  - Residuals: each root can hold two windows, so an attacker who holds 2048 issued task roots in one tenant (or 32768 in total) and keeps both windows refusing in every window can hide a new task's first refusal behind the tenant marker, which tells the operator that the records are incomplete. Each root can produce up to 34 records per minute, and the sink has no per-tenant share of its fsync throughput.
  - The quickstart rule revokes at task level, so if an issuer gives two roots the same task id, an out-of-scope call under one root revokes the other root's task too; `docket grants` flags granted roots that share a tenant and task id in `duplicate_roots`.
  - Windows are in memory and reset on restart, and the clock must be monotonic. The log line for an unverified refusal is written per request; bounding that rate belongs to the gateway. Control applies its action before recording it and reports an unacknowledged entry as unrecorded.
- **Spans are a view, not evidence.** A collector or trace backend can drop, alter or invent spans without a writer key, and holds what docket readers see.
  - Decide, the custodian and the effector all record the trace id from the agent's `traceparent`, which the leaf proof does not bind, so an agent can place its records in any trace, including another task's.
  - The effector also sends it to the Kubernetes API as the `bailiff.dev/trace-id` impersonation extra, so audit joins on that extra are agent-controlled too.
  - Use `docket verify` to establish what happened.
- **The docket sink writes and fsyncs on its event loop.** A slow disk delays every writer, and writers then refuse calls when their append times out.
- **A full docket file system stops calls.** Below `free_space_floor` the sink refuses appends with `docket_full`, so decide refuses every call and the custodian releases nothing until space returns.
  - Any process that can write to that file system, including an allowed writer appending at its full rate, can bring it there, and one tenant's writes stop every tenant.
  - Calls refused while the docket is full leave no signed record and do not count toward an agent's refusal budget, so probes made then are not seen by revocation rules.
  - Sealed segments are removed only after an archive receipt, so a stopped or slow archiver lets the docket grow to the floor; see [DOCKET.md](DOCKET.md), Disk full and Removal.
- **The archiver uid and the receipt directory are trusted for removal.** A receipt that matches a segment's manifest entry lets the sink delete it.
  - The archiver uid, or anyone who can write the receipt directory, can write such a receipt without an archived copy, and the sink then removes records that exist nowhere else. Receipts guard against an archiver bug or an archive that was lost or changed, not a hostile archiver uid.
  - The sink opens the directory from its config and checks only its owner, group and mode, and refuses an `archiver_uid` equal to its own uid. `agent-bailiff docket run` also refuses to start with euid 0, which could write the receipt directory itself. It checks only the euid: a sink with a real or saved uid of 0, or holding `CAP_DAC_OVERRIDE`, `CAP_FOWNER` or `CAP_CHOWN`, can still write it, so run the sink without those.
- **A receipt vouches for the archive only when it was written.** The archiver rechecks copies every `--refresh-interval`; a copy or sidecar lost or changed after its last recheck still lets the segment be removed until the receipt is `max_receipt_age` old. The archive's device is checked against the docket's, not its host.
  - Before each receipt the archiver checks that the archive directories at their paths are still the ones it opened, so a remount stops it rather than vouching for a detached copy. That check is not atomic with the write: anyone who can rename entries in the archive directory's parent can still swap a directory in between. Keep that parent writable only by root or the archiver uid.
- **Readers keep removed segments on disk.** A reader with a removed segment open keeps its blocks allocated until it closes it, so a slow `docket verify` or exporter holds space that removal freed in the manifest only.

### Grants and task issue

- **Grants are evidence, not enforcement.** Decide does not look for a grant before it allows a call, so a missing grant blocks nothing.
  - A holder of the issuer's task root signing key, the issuer host's root and uid included, can sign a root and record no grant, as can an issuer still on an earlier release.
  - Such a root is detected only after the fact, and only if it is used: `docket grants` lists it as `ungranted`.
  - A root that is never used, and a grant in a segment removed from the host, are not seen.
  - Checking for a grant at decide was rejected: it puts a docket read on every call and adds a refusal mode.
- **The issuer's docket-writer key does not shrink the issuer's blast radius.** It is separate from the task root signing key so that either can be rotated without the other. Both sit on the same host under the same uid, so whoever takes one can take the other.
- **Control trusts a grant writer for revocation after checking the root.** It revokes from a grant only when the grant's writer is a pinned grant writer, the root verifies against an issuer key in control's `issuers` and that issuer's allowance covers the root's tenant, principal, budget and depth.
  - It does not check the root's expiry.
  - Control's `issuers` is a copy of decide's that the operator keeps in step; an issuer left in it after decide drops it can still revoke from its grants.
  - A holder of the issuer's keys can sign a root that reuses another task's id, record its grant and revoke that task, or revoke a whole tenant, within the tenants the issuer may issue for. That is denial of service, not a widening of access; the same holder can already issue tasks there.
- **A grant can name a root no agent holds.** If the acknowledgement of the append is lost, or the process dies between the append and the rename of `task.json`, the grant can be recorded with no `task.json` written. The root stays in `task.json.pending` and is valid until it expires. `task issue` names the `grant_id` when the outcome is unknown; find the root with `docket grants`, where every pair shows unused, and revoke it from its grant.
- **`task issue` needs the docket.** It records the grant before it writes `task.json`, so with the sink down, refusing or full, no task is issued. The issuer must reach the sink's Unix socket from the sink host; issuing from another host is not supported.
- **`task issue --out-dir` checks only the final directory.** It opens it with `O_DIRECTORY` and `O_NOFOLLOW`, and requires the operator's euid as owner and no group or other write bit. `O_NOFOLLOW` covers only the last component, so a symlink or rename in an ancestor that another uid can write redirects the task file. Place the task directory under a path no other uid can rewrite, with every ancestor owned by the operator or root.

### Process state and clocks

- **One instance per writer and per custodian id.** A docket client locks its writer on its state directory, so a second instance on the same host and state fails to start.
  - Instances on separate state directories or hosts are not detected.
  - Two custodians with one id and separate claims databases can each claim, and release, the same clearance; custodians sharing one claims database claim each op_id once.
  - Run one custodian per id with one claims database, and one instance per docket writer name.
- **The per-task rate limit is in memory.** A custodian restart resets it. It tracks at most 65536 live tasks; while that many are live, a release for a new task is refused as `rate_limited`, and checking it scans the tracked tasks.
- **Directory checks read mode bits, owner and group.** They do not inspect ACLs, and they check only the immediate parent directory. The ledger's parent check, in agent-warrant, does not check the parent's owner.
- **Reconciliation depends on decide's clock.** It moves an operation to `outcome_unknown` once decide's clock passes the clearance expiry. If the custodian's clock is behind, it refuses that operation as no longer issued; this fails closed. Keep the hosts' clocks synchronised.
- **A reconcile entry for an operation this decide issued can be lost.** For those, the ledger changes before the entry is written, so a docket failure at that moment leaves no entry.
  - Operations found only in the ledger are written to the docket first, under a trace id derived from the op_id; a retry after an unacknowledged append can write that entry twice under the same trace id.
  - If such an operation is reported done while its entry is being written, the docket holds both an `outcome_unknown` entry and the outcome; the ledger state is authoritative.
- **Decide and custodian lifetimes are not checked against each other.** If decide's `max_proof_age` is above the custodian's `max_clearance_lifetime`, decide records an allow that the custodian then refuses as `clearance_invalid`. `init` writes equal values.
- **Python cannot reliably zero secrets in memory.**
- **One effector instance.** Its single-use set is in memory.
- **On macOS, `fsync` does not flush the drive cache.**

### Gateway and processors

- **check-config runs at startup only.** agentgateway reloads its config on change, so the config file must be writable only by a user that is neither the gateway's nor an agent's.
- **check-config does not see the gateway's environment.** agentgateway v1.8.1 reads settings from its environment ahead of the checked file (`crates/agentgateway/src/config.rs`): `ADMIN_ADDR`, `STATS_ADDR` and `READINESS_ADDR` replace the listener addresses, `LOCAL_XDS_PATH` replaces the config file, and `XDS_ADDRESS`, `WORKER_THREADS`, `OTLP_ENDPOINT` and `SESSION_KEY` set what the file may not. Whoever sets that environment can move a listener off loopback or bypass the checked file. A quickstart compose test asserts that every agentgateway service sets no environment; any other deployment must do the same.
- **Refused gateway policy keys are unchecked, not shown harmful.** check-config refuses `mcp.policies` keys such as `jwtAuth` and `cors` because it does not validate their contents. No bypass of decide, custodian or the redactor through them was shown.
- **agentgateway v1.8.1 runs no processor for client notifications or client JSON-RPC responses.** Unrefused, they would reach upstreams with every agent header `requestHeaderModifier` leaves, including `x-bailiff-*`, `mcp-param-*` and any identity header the agent adds. The required `authorization` rule refuses both with 403 before any upstream; like the protocol refusal, it is config (next item). See [AGENTGATEWAY.md](AGENTGATEWAY.md).
- **The legacy-protocol refusal is config that a later write can remove.** check-config requires the `authorization` rule that answers any request without one `mcp-protocol-version: 2026-07-28` header, any client notification and any message without a method with 403, so the `initialize` and `notifications/initialized` agentgateway v1.8.1 sends upstream ahead of a legacy stateless call no longer happen ([#270](https://github.com/agent-rails/agent-bailiff/issues/270)). check-config runs at startup only, and the gateway reloads its watched config file: a write that drops the rule re-opens those paths without a restart (measured once on v1.8.1, not pinned by a test). A deployment that skips check-config has no such refusal. See [AGENTGATEWAY.md](AGENTGATEWAY.md#mcp-protocol-version).
- **The quickstart's upstream check gates `up` only.** `upstream-check` runs `routes probe` logic before the gateway starts: an uncredentialed 2026-07-28 `tools/list` whose `x-mcp-header` annotations must match each route's `headers`. `docker compose restart gateway` does not re-run it, and an upstream upgraded after `up` is not re-checked. If its annotations then drift from the routes, each call passes decide and the custodian, spending budget and a release, before the upstream refuses it, and the client sees `OutcomeUnknown`. A lenient upstream that also answers legacy requests passes the check. Re-run `agent-bailiff routes probe` on every upstream pin change.
- **Processor relays have no idle timeout.** Idle connections can hold the 64-connection cap; see [AGENTGATEWAY.md](AGENTGATEWAY.md).
- **The gateway's published port is reachable by every local user.** The quickstart publishes it on `127.0.0.1` only, so no other host reaches it, but any process or user on the host can connect. The task root and the per-task key gate calls, not the port. The gateway also joins a non-internal `egress` network to reach https upstreams, so the gateway container has outbound network access.
- **Gateway egress has no destination filter.** The `egress` network lets the gateway reach any address its host can reach. The quickstart's `upstream-check` one-shot joins it too, to reach an `https://` upstream; it holds no credential, and it exits after its one `tools/list`.
  - Its config names one upstream, and it does not follow redirects.
  - Bootstrap refuses an upstream URL that names one of the stack's own components, `localhost`, or a loopback, link-local, unspecified or multicast IP address written in standard form. It does not refuse private ranges, other spellings of an IPv4 address such as `2130706433` or `0x7f000001`, which Python's `ipaddress` treats as hostnames, or a hostname that resolves to such an address, now or after a DNS change.
  - The upstream config is the operator's; an agent cannot change it.
- **The GitHub sidecar and github-mcp have the same unfiltered egress.** On the `github` profile, `github-mcp-tls` joins `egress` and github-mcp shares its network namespace, so both can reach any address the host can reach, and github-mcp holds each credential the custodian releases for a call.
  - The sidecar forwards every path to github-mcp, not only `/mcp`, and any container on `upstream` can connect to its port 8443; a call made that way carries no credential unless the caller supplies one.
  - The sidecar gives a `tools/list` request that has no `Authorization` header a fixed placeholder, which is not a credential, so that github-mcp answers it. Every other method, `tools/call` included, gets none.
- **The gateway runs without a session key.** agentgateway v1.7.0 logged `no session key configured; MCP session IDs are not encrypted` at start, because its config file is read-only and it cannot write the key it generates. agentgateway v1.8.1, started in the e2e tests from a writable config file, logs `generated a session key and wrote it to config.session.key` and writes the key into that file; the read-only case was not re-run on v1.8.1. check-config requires `statefulMode: stateless`. What an unencrypted session ID exposes in stateless mode has not been assessed.
- **The access line can carry an agent-supplied session ID.** From v1.8.1 the gateway adds `agentgateway.session` to the access line, taken from a header such as `x-claude-code-session-id` that the agent sets. Measured on v1.8.1 in the text and `json` formats (`tests/test_agentgateway_e2e.py`): a value made only of `[A-Za-z0-9_-]` characters is logged verbatim, and a value with a space, a double quote, `=` or a tab drops the field; other characters were not tested. The agent controls that value, so it is not an identity, and an agent could use it to write a string of its choosing into the log. The quickstart template and `examples/live-run` remove the field with `accessLog.remove`, and with that removal none of the tested values appears; check-config requires the removal and refuses a config that keeps the field. `agentgateway.user` and `agentgateway.group` did not appear with this config. v1.8.1 also exposes `upstreamCalls[].request.headers`, the headers sent to the backend after credential release, to CEL, so an access-log `add` could log the released credential; check-config refuses every access-log `add`, `config.standardAttributes` and `config.database`.

### Channel authentication and the quickstart stack

- **`ca_file` replaces the gateway's system roots for the upstream.** With `ca_file`, bootstrap sets agentgateway's `backendTLS.root`, so the gateway trusts only those certificates for the upstream.
  - Whoever holds that CA's key can issue a certificate for the upstream's name, and a server presenting it on a path the gateway reaches receives every released credential.
  - For `ca_file: install` no process keeps the key: `certs` discards it after signing.
- **Whoever can write the certificate trees chooses the CA the stack trusts.** Only `certs` mounts the certificate volumes writable; every other service mounts them read-only (`tests/test_quickstart_compose.py`). Host root and the docker group can write them too. Such a writer can replace the whole set, `ca.pem` included, with one under their own CA; `gateway-init` reads `ca.pem` on the next `up`, so the gateway then trusts that CA for the upstream.
  - `issue_certs.py check` detects accidents, not such a writer. It reports a partial or mixed set, a `ca.pem` holding other than one PEM block or that OpenSSL cannot load (OpenSSL clients trust every certificate it loads from the file, including `TRUSTED CERTIFICATE` blocks), a CA that is not self-signed or not a CA limited to path length 0, and a leaf that does not chain, names other hosts or expires within the margin. Under `--keys`, and when `issue` keeps a set, it also reports a key that does not match its leaf, and a set that a Python TLS client with default verification rejects in an in-memory handshake. A consistent set under another CA passes.
  - No CA fingerprint is pinned: whoever can write the trees can write a pin too.
  - The handshake uses Python's TLS stack (OpenSSL). Whether agentgateway accepts exactly the same sets has not been tested.
- **TLS adds no defence against prompt injection.** It authenticates the channel, not what is sent over it. Tool descriptions, results and pod logs reach the model as before, and the task scope stays the control.
- **Channel authentication covers one host.** Multi-host deployment, mutual TLS to upstreams, automatic rotation and short-lived certificates are out of scope. An upstream authenticates the gateway only by the released credential.
- **Public `https` upstreams keep the system roots.** Without `ca_file`, the gateway verifies an upstream with its system roots, so any public CA can issue a certificate the gateway accepts for that name. The install CA signs only names in the stack.
- **A leaf key is valid until it expires, and revoking one means a new CA.** The CA key is never written, so no leaf can be replaced alone: `certs issue --reissue`, with the stack stopped, makes a new CA and a new set, deletes every earlier generation's keys, and every client needs the new `ca.pem`.
  - A copy of an earlier key taken before the reissue stays usable against a client that still pins the earlier CA.
  - Each leaf key is mode 0440 in its service's group; a process in that group, or root, can serve as that service until the leaf expires (365 days by default).
  - Every leaf expires on the same day; `cert-watch` turns unhealthy 30 days before, and when a service serves another certificate.
- **A sidecar restart strands gitea-mcp.** gitea-mcp joins the sidecar's network namespace; when the sidecar restarts alone, gitea-mcp stays in the old one and calls through the sidecar fail until `docker compose restart gitea-mcp-tls`. This fails closed.
- **Every container that mounts the Gitea socket reaches Gitea.** `gitea`, `gitea-mcp`, `gitea-mcp-spike` and `bootstrap` mount `gitea-run`; a process in any of them can send requests to Gitea, where Gitea's own authentication applies.
- **The OTLP hop to Jaeger is plaintext.** `docket export` sends spans to `http://jaeger:4318` on the internal `trace` network. Spans carry docket metadata, never arguments or credentials; whoever can reach that network can read or alter them, and spans are a view, not evidence.

### Agent-facing content

- **Upstream tool titles and descriptions reach the model.** The proxy's `tools/list` passes `name`, `title`, `description` and `inputSchema` of routed tools, dropping a tool whose title or description is not a string of at most 4096 bytes or whose schema is over 16384 bytes or nested deeper than 32.
  - The text is not otherwise sanitised, so a hostile or compromised upstream can inject instructions.
  - The task root's scope is the control: it must tolerate every call the instructed agent can make.
- **Pod logs reach the agent unchanged.** They are untrusted input that can carry instructions, and a secret an application logs is exposed to the agent and anything it calls. Scope bounds what an instructed agent can do; nothing stops the secret leaving.

### Provider credential check

- **The provider privilege check is point-in-time and provider-reported.** `credential-check` sees the token's scopes and reach as the provider reports them when it runs.
  - Rights the token's user gains later, a repository renamed into the binding's name and an organization made `limited` afterwards are not seen until the check runs again, and nothing reruns it.
  - Nothing proves a stored credential passed the check: the operator links the two, and `--accept-broader` stores a refused token on the operator's word.
  - Only Gitea is checked.
- **The provider check sends the token to the provider.** `credential-check` sends the header value to `provider_api_url`, on the same transport rules as the gateway's upstream hop, or with `--unix-socket` as plain http over a Unix socket, which the quickstart's offline bootstrap uses for Gitea's socket. It runs outside the custodian, so the host it runs on sees the plaintext token.

### Release webhook and admission

- **A captured live effector release can be replayed at admission until the webhook's clock reaches its expiry, at most 10 s after issue.** The skew bound (0 to 2 s) only admits a release issued that far ahead of the webhook's clock, so the window is never longer than 12 s; a webhook clock behind the custodian's moves it later by the lag without lengthening it, so a captured release stays replayable until that long after its expiry.
  - It can undo an intervening write, and suspension does not invalidate an already issued release at admission. This requires access to a live release and an effector-capable token (host compromise is one route).
  - A stolen effector token alone cannot construct a valid release.
  - Reduce the exposure through the short lifetime and synchronised clocks; do not represent this as cluster-side single-use.
- **In Audit mode, or when the release webhook is absent, a stolen effector token can restart and scale any Deployment in tenant namespaces, repeatedly.** The effector itself refuses writes until its drift check sees the webhook registered fail-closed with a Service that selects only Enforce-mode pods (whether such pods serve, and with which CA, is the webhook audit's check), but the token works without the effector.
  - In Enforce mode, each write also needs a valid release for its exact change.
  - A captured release remains replayable until the webhook's clock reaches its 10-second expiry, and can undo an intervening write.
- **The restart interval bounds repeated Bailiff restarts in Enforce to one per Deployment per W while no other writer resets it; it does not prove that a restart landed or finished** (D33). This holds against the agent: a retry after `outcome_unknown`, two tasks restarting one Deployment, and a stolen effector token with live releases.
  - The interval is stored in the Deployment's own `restartedAt`. Any principal other than Bailiff with Deployment patch rights can backdate or remove it, and the next Bailiff restart is admitted at once. This is accepted: that principal can already restart the Deployment directly. Protecting the interval from other Deployment writers would need state they cannot write.
  - A restart after W is admitted again, even while the previous rollout is still running (a rollover).
  - Anyone who can write the Deployment can set an unreadable or future `restartedAt` and block Bailiff restarts of it until corrected. The webhook logs `bailiff_restart_annotation_invalid` on the security route; correcting the annotation starts a rollout. The same writer can already delete the Deployment.
  - A `restartedAt` written by kubectl carries the client's clock: a client behind shortens the window by its lag, one more than 12 s ahead makes the annotation invalid.
  - The release `iat` is anchored to the webhook's clock only within 12 s, so the window can be up to 12 s off.
  - Audit mode, or an absent webhook, gives no bound (below).
  - While the webhook rolls to or from a release with the rule, old and new pods serve together and an old pod admits a restart without the check. UPGRADE.md suspends Bailiff writes for the rollout; a rollout run without that suspension has this gap until it completes.
  - Hostile retries are linear and stateless: each costs one webhook review and stores nothing.
- **A network peer that can reach the release webhook can exhaust its connection slots.** Each connection is cut after 5 s, but repeated connections still deny bailiff writes in Enforce and hide them from `would_deny` in Audit. Ingress must be restricted to the API server on the target cluster; this is not generated.
- **Other admission webhooks and API audit-log readers see the release extra** and can replay a released write within its lifetime.
- **The release webhook namespace is a trusted boundary.** A principal who can create a Pod there may mount the serving TLS Secret and spoof the Service selector.
  - The webhook audit reports a serving Pod that differs from the generated template, but only when it runs, and it does not enumerate all principals or prove who created a Pod.
  - Enforce requires a dedicated restricted namespace (the generators refuse `default` and `kube-*`), an effective access review across principals/groups, and a scheduled audit.
  - The namespace guard denies such Pods at admission in Enforce, but it trusts the deployer and every holder of a controller, scheduler or node credential (a cluster admin can mint one), does not cover `nodes/proxy` or mutating admission, and cannot protect its own policy objects, which Kubernetes exempts from admission policies.
- **The effector's op-id in Kubernetes audit events is unverified.** It is sent as an impersonation extra.
- **ClusterRoleBindings to `system:authenticated` or the service account groups, and grants through other groups, are detected, not prevented.** A grant by a non-RBAC authorizer to every authenticated user is not detected.
  - A direct RBAC or admission change is in effect until the next drift check finds it, up to 60 s plus the duration of a check, unless the binding policy refuses it.
  - The admission objects themselves are protected only by the drift check.
- **Admission does not see reads.** Effector reads are bounded by the impersonate-on grants and the catalog.

### Effector and cluster privilege

- **On managed clusters, read-only is a property of the catalog and the generated RBAC, not proof.** Privilege granted outside RBAC is audited residual risk.
  - On GKE a cloud IAM grant to the effector or audit account outside the dangerous-action list is not seen by the drift check, only by the runbook's cloud IAM check, run on a schedule.
  - On GKE 1.36.4 a project `roles/container.developer` grant to a service account's Workload Identity principal did not authorize that account's own Kubernetes requests within 11 minutes; other roles and bindings were not tested.
  - On EKS, nothing has been probed.
- **The GKE pin identifies the authorizer type, not its identity.** The accepted evaluation error is upstream Kubernetes' generic webhook authorizer text.
- **Anyone who can mint the effector's tokens holds the effector's cluster power.** That includes the minter, RBAC holders of `create` on `serviceaccounts/token` in the effector namespace, GKE principals with `container.serviceAccounts.createToken` (in `roles/owner`, `roles/container.admin` and `roles/container.developer`, project-wide) and EKS principals with a cluster-admin access policy or `system:masters`.
  - The drift check reviews only the effector's and audit account's own grants, so it does not list these principals.
  - A minter on the effector host would let whoever takes the host mint more; mint off the host.
- **The drift check's rules reviews grow with the cluster's namespace count.** Past 120 s per check, every call is refused. The dangerous-action reviews are bounded by the configured namespaces. Durations on GKE have not been measured.
- **A cluster credential for a `bailiff:` user name acts with that synthetic user's grants.** Issuing one needs control of the cluster CA or identity provider.
- **The restart policy compares a fixed list of fields.** When the cluster's Deployment schema differs from that list, the drift check withdraws restart from the effector. After an upgrade that adds a Deployment or ObjectMeta field, a stolen effector token can change that field through the restart identity in Audit mode or when the release webhook is absent, until the policy is regenerated.
- **A restart follows the Deployment's strategy.** Under `Recreate`, or `maxUnavailable` at least the replica count, it is an outage. Rollouts do not consult PodDisruptionBudgets.
- **A stolen audit token reveals the cluster's RBAC and admission layout.** It lists them cluster-wide.

### Pinned dependencies

The `pins` check and the upstream signer policy are described in [DECISIONS.md D12](DECISIONS.md#d12-pinned-dependencies).

- **Nothing outside the pull request protects the check's own workflow.** `pins.yml` runs from the pull request, so a pull request can delete the signer step and `upstream-tags` stays green. The required `test` check compares `pins.yml` with a copy in `tests/test_pins.py`, so the same pull request must also change that file or `ci.yml`, which it can. The `main` ruleset requires a pull request and passing checks, but no approval, no code-owner review and no approval of the last push. `.github/CODEOWNERS` names an owner for `.github/workflows/` and the pin scripts, and that owner's review is not required. Whoever can push a branch and merge a pull request can therefore weaken the check. The only check on the diff that the pull request cannot change is review before merge, which GitHub does not enforce.
- **Unsigned upstreams have no signer check.** The agentgateway release binary, six Docker images and the claude-code npm packages are trusted by digest and tag match only.
- **A compromised upstream release pipeline signs legitimately.** A malicious tag push, or a maintainer token with workflow access, produces an artifact the check accepts. Upstream build dependencies and build parameters are not checked.
- **Sigstore roots are trusted as cosign ships them.** The check relies on cosign 3.1.6's own verification of the Fulcio chain and Rekor entry; `verify_provenance.py` adds no check of its own.
- **Signer identities were recorded as first observed on 2026-12-16 and 2026-12-17.** A wrong identity stays wrong until reviewed.
- **Signed pins are checked when they change, not after.** A revert to a digest whose `.sig` upstream deleted fails and needs an admin to change the ruleset (break-glass, [DECISIONS.md](DECISIONS.md#d12-pinned-dependencies)).
- **A pull request is checked against the policy at its first parent.** The `main` ruleset does not require branches to be up to date, so a pull request checked before a policy change that replaces a signer can merge after it without a new check, and no later run re-verifies its unchanged pin.
- **cosign exit 10 does not prove an image unsigned.** A transient registry error also exits 10, so the weekly probe can miss an image that starts signing for one more week. Signed pins fail closed on it.
- **Some pins are outside the check.** Checksum-pinned downloads written in Python or Markdown are not found; in workflows the check proves a declared `X_VERSION`/`X_SHA256` pair and its checksum line exist. Hash-locked PyPI wheels and GitHub Actions are covered by the hash lock and tag match only; PEP 740 attestations are not checked. This repository's own images and releases are out of its scope.
