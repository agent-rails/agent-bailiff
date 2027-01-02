# Upgrading

- [Result size caps](#result-size-caps)
- [Gateway body limit](#gateway-body-limit)
- [Store lock wait](#store-lock-wait)
- [Channel authentication](#channel-authentication)
- [Access log](#access-log)
- [Credential checks](#credential-checks)
- [Permission scopes](#permission-scopes)
- [Docket grants](#docket-grants)
- [GitHub sidecar certificate](#github-sidecar-certificate)
- [Strict JSON byte decoding](#strict-json-byte-decoding)
- [Scan worker protocol](#scan-worker-protocol)
- [MCP 2026-07-28](#mcp-2026-07-28)
- [Echo breaker](#echo-breaker)
- [Restart interval](#restart-interval)
- [Upstream origins](#upstream-origins)
- [In-flight byte share](#in-flight-byte-share)
- [Per-tenant response admission](#per-tenant-response-admission)
- [Response transformation](#response-transformation)
- [Scan filter](#scan-filter)
- [Client timeout](#client-timeout)
- [check-config input files](#check-config-input-files)

## Result size caps

The redactor now refuses a `tools/call` result over 2 MiB (2,097,152 bytes) as `response_oversize`. The earlier release scanned results up to 4 MiB and refused a larger one as `response_unreadable`. The redacted result may still be up to 4 MiB, because redaction can grow the result.

| Result | Earlier release | This release |
| --- | --- | --- |
| Up to 2 MiB | scanned | scanned |
| Over 2 MiB, up to 4 MiB | scanned | refused, `response_oversize` |
| Over 4 MiB | refused, `response_unreadable` | refused, `response_oversize` |
| Redacted result over 4 MiB | refused, `response_oversize` | refused, `response_oversize` |

- Through agentgateway v1.7.0 and v1.8.1 with the body limit check-config accepts (2 MiB, also the value when the key is absent), nothing changes for the agent: the gateway already refused a body over 2 MiB with HTTP 500 before the redactor ran. The new refusal is reached only by a gateway running with a larger `maxBufferSize`, which check-config refuses.
- The refusal is made after the redactor takes the in-flight entry and before the result is scanned or queued. The custodian records a `refuse` entry with reason `response_oversize` under the release, and logs `call result for op <op_id> is over the input size cap`.
- A query or alert that counts `response_unreadable` to find oversize results no longer counts them; count `response_oversize`. The reason reaches the agent as JSON-RPC `-32001` with the reason as the message, and the client reports `OutcomeUnknown` for both.
- The redactor's gRPC server refuses an `McpResponse` over grpcio's 4 MiB receive limit before the redactor runs, in both releases, so the last-but-one row of the table is reached only by a caller of the custodian's Python API.
- The reason for a redacted result over 4 MiB is unchanged, so `response_oversize` now covers both cases. The custodian's log line tells them apart: `redacted call result for op <op_id> is over the size cap` for the output.

### Rollback

Nothing on disk changes. An earlier release scans results up to 4 MiB again and records an input over 4 MiB as `response_unreadable`. Entries with `response_oversize` stay in the docket; the earlier release already wrote that reason.

## Gateway body limit

check-config now accepts a body limit in the gateway config, beside the access-log block:

```json
"frontendPolicies": {
  "accessLog": {"remove": ["mcp.error.message", "agentgateway.session"]},
  "http": {"maxBufferSize": 2097152}
}
```

`maxBufferSize` is the largest request or response body agentgateway buffers, in bytes. On agentgateway v1.8.1 (the response side is unchanged from v1.7.0) an upstream `tools/call` response body of exactly that size reaches the redactor; a body one byte larger is refused by the gateway before the redactor runs, and the agent receives HTTP 500 with the JSON-RPC error `-32603 failed to send message`. The upstream has already acted by then. With the [response transformation](#response-transformation) both answers become HTTP 503.

- The only accepted value is 2097152 (2 MiB). It is the value agentgateway v1.8.1 uses when the key is absent, so adding the key changes no behaviour.
- From the [response transformation](#response-transformation) release the key is required; before it, a config without `http` passed.
- Any other value, a non-integer value, or any other key under `http` fails check-config with `frontendPolicies.http must be exactly {"maxBufferSize": 2097152}` (`must be absent or exactly` before that release).
- The agentgateway v1.8.1 schema describes the key as the "maximum request or response body size buffered by the frontend". A request body of 2,097,152 bytes reaches decide; one byte more is refused before any processor runs, with HTTP 403 `authorization failed` under the `authorization` rule of [MCP 2026-07-28](#mcp-2026-07-28) (HTTP 413 `request body too large` without it).

### Order

1. Upgrade agent-bailiff.
2. Add the `http` block to your `gateway.json` and restart the gateway.

An earlier release refuses the `http` key, so a config changed first fails its check-config. The quickstart template and `examples/live-run` already carry the key.

### Rollback

Remove the `http` block, then install the earlier release. The gateway's limit stays 2 MiB either way.

## Store lock wait

A read of the credential store now waits at most 1 second for the store's in-process lock and then at most 1 second for a lock another process holds on `credentials.db`; it waited up to 30 for the file lock and without limit for the in-process lock (D26 in [DECISIONS.md](DECISIONS.md)). The bound is fixed, with no config key. It applies to the read behind a release and to the read `check-credentials` makes. Opening a store, `put-credential` and every use of `claims.db` still wait up to 30 seconds.

- A release that finds the credential store locked for longer than the bound is refused, and the custodian's docket entry carries the new reason `store_busy`. The earlier release recorded `credential_unavailable`, after up to 30 seconds. The agent sees `release_refused` in both, and the custodian logs `custodian processor refused a release: store_busy`. The refusal comes before the operation is claimed, so the same call can still be released on a later attempt. A query or alert that counts `credential_unavailable` no longer counts these; add `store_busy` to it.
- Each refused release writes one docket entry. A client that retries against a store that stays locked writes one entry per attempt, each after 1 to 2 seconds where it took about 30.
- A `check-credentials` whose read finds the store locked exits 1 with `agent-bailiff check-credentials refused: credential store is busy; retry`.
- The quickstart `bootstrap.py` stops with `credential store is busy; retry; whether a credential is stored is unknown` when its read of the store is refused as busy. It read that as "no credential stored" before, and could go on to mint a new token.

- A `check-credentials` or bootstrap run that finds the store already locked as it opens it waits up to 30 seconds, as before, and fails with `cannot open the credential store at <path>: it is busy (SQLITE_BUSY)`.

### Rollback

Nothing on disk changes, so an earlier release opens the same `credentials.db` and `claims.db`. It waits up to 30 seconds on reads again and records a busy store as `credential_unavailable`. Entries with the reason `store_busy` stay in the docket; the reason is a free string, which an earlier reader reads.

## Channel authentication

The channel authentication release allows plain http only to loopback and moves the quickstart to TLS (D24 in [DECISIONS.md](DECISIONS.md)).

- check-config refuses a gateway-bound target over `http` to a service name, such as `http://gitea-mcp:8080/mcp`, with `gateway-bound service '<name>' must target https, or http only on 127.0.0.1 or [::1]`. It refuses `http://localhost` the same way; write `http://127.0.0.1` or `http://[::1]`. Serve the upstream over TLS and name it with `https://`, with `backendTLS.root` for a private CA.
- The client and `proxy run` refuse an `http` gateway url to a service name, such as `http://gateway:8080/mcp`, with `an http gateway url must name 127.0.0.1 or [::1]; use https for any other host`, and `http://localhost` the same way. Use `https://` and, for a private CA, `cafile` or `--gateway-ca`.
- check-config now accepts a top-level `gateways` holding only `default`, with only `port` and `tls` (`cert` and `key`), and no `mcp.port` beside it.
- check-config now requires `--stack-host HOST` for each upstream host a private CA serves, or `--no-stack-hosts` when there is none, and exits 2 with `one of the arguments --stack-host --no-stack-hosts is required` given neither. Add one to every check-config call; the quickstart's `gateway-check` and `examples/live-run` already pass it.

### Quickstart

`docker compose up --build` adds `certs` and `cert-watch`, and the gateway on `127.0.0.1:18090` answers only TLS. Copy the CA out for host clients:

```console
$ docker compose cp cert-watch:/var/lib/bailiff/certs/public/current/ca.pem ./ca.pem
```

Change `--gateway-url http://127.0.0.1:18090/mcp` to `https://127.0.0.1:18090/mcp` and add `--gateway-ca ./ca.pem` to `proxy tools`, `proxy run` and the agent host config. Without `--gateway-ca` the handshake fails against the system roots.

An upstream config must name an `https://` url; bootstrap refuses `http://` with `url must be https://<host>[:<port>]; plain http is allowed only on loopback`. The bundled `stub.json` and `gitea.json` now name `https://stub-upstream:8443/mcp` and `https://gitea-mcp-tls:8443/mcp` with `"ca_file": "install"`, and a copy of either needs the same change. A server you added to the stack must serve TLS itself, with its CA as `ca_file`.

### Rollback

An earlier release refuses a top-level `gateways` key, so its check-config fails the TLS gateway config, and its proxy refuses `--gateway-ca` and its check-config `--stack-host` and `--no-stack-hosts` as unrecognized arguments. Restore the earlier `gateway.json` and upstream configs and drop `--gateway-ca`, `--stack-host` and `--no-stack-hosts`. The certificate volumes are unused by it; `down --volumes` removes them.

## Access log

check-config now requires the gateway config to carry, at the top level:

```json
"frontendPolicies": {"accessLog": {"remove": ["mcp.error.message", "agentgateway.session"]}}
```

agentgateway logs the text of an upstream JSON-RPC error as `mcp.error.message`, and that text can echo a released credential. A config without it, with any other `frontendPolicies` or access-log setting, with `config.logging` keys other than `level` and `format`, or with a `config.tracing` or `config.metrics` block, fails check-config. Where startup runs check-config first, as the quickstart's `gateway-check` and `examples/live-run` do, the gateway then does not start; agentgateway itself starts without the block, so a deployment that skips check-config keeps logging the error text. Add the block to your `gateway.json` before upgrading; the quickstart template and `examples/live-run` already have it. From agentgateway v1.8.1 the access line can also carry `agentgateway.session`, a value the agent sets; the quickstart template and `examples/live-run` remove it too (`"remove": ["mcp.error.message", "agentgateway.session"]`), and check-config refuses a config that does not. To roll back, an earlier release refuses the unknown `frontendPolicies` key, so remove the block.

## Credential checks

The credential checks release checks each credential when it is stored and when it is released (D22 in [DECISIONS.md](DECISIONS.md)). `put-credential` refuses a value that is not printable ASCII without leading or trailing space or tab, with no override. It also refuses a valid header value that echo redaction cannot cover: a Basic token that is not base64 of a UTF-8 `user:password`, a Basic user or password that contains a NUL character, or a value with a form under 12 characters that echo redaction would match (D20). `--accept-unredactable` stores only such a valid header value, with an `unredactable` exception, and logs a warning.

### Stored credentials

The custodian, `put-credential` and `check-credentials` add a nullable `exception` column the first time they open an existing store; stored rows keep decrypting. A stored credential that fails the check has no exception, so the custodian now refuses it as `credential_unredactable`, the agent sees `release_refused`, and the custodian logs `stored credential '<id>' for target '<target>' cannot be redacted from results and has no accepted exception: <problem>`. The earlier release released it, with the warning `released credential, or its decoded basic password, is shorter than 12 characters and cannot be redacted from results` for a short form and no warning for a Basic token that does not decode. That warning does not name the credential. A stored value that is not a valid header value is refused as `credential_unavailable`, as the earlier release did, and `--accept-unredactable` does not cover it. Before restarting the custodian, run `check-credentials` as the custodian's uid. It reads every stored credential and the binding table, and prints one JSON line, with `tenant`, `credential_id`, `target` and `problem`, for each stored credential the custodian would refuse to release and each non-canary binding with no stored credential. It never prints the stored secret value; it does print the identifiers as provisioned. It exits 1 if there is any line:

```console
$ agent-bailiff custodian check-credentials --config /var/lib/bailiff/custodian/config.json
{"credential_id": "notes-token", "problem": "credential cannot be redacted from results and has no accepted exception: ...", "target": "notes", "tenant": "quickstart"}
agent-bailiff check-credentials: 1 would be refused at release (0 echo-tripped, 0 echo-retired); 3 stored
```

Store each listed credential again with the new `put-credential`; the ones it refuses need a longer credential or `--accept-unredactable`. Run the check again until it exits 0. Exit 0 covers the stored credentials and the binding table only; the other release checks still run at release.

A Basic credential stored by 0.1.0 whose user or password contains a NUL character now fails `check-credentials` and is refused at release. Replace it with one without a NUL, or store it again with `--accept-unredactable`; its forms that contain the NUL are then not redacted.

### Provider privilege check

`credential-check` (D25 in [DECISIONS.md](DECISIONS.md)) checks a Gitea token's scopes and reach before it is stored, and `put-credential --accept-broader` stores a token it refused, with a `broader` exception. The `exception` column now holds a sorted, comma-joined set, so a row may carry both `broader` and `unredactable`. A row with one exception is byte-identical to one the earlier release wrote, and stored rows keep decrypting with no migration. Release entries now carry `credential_exceptions` when the set is not empty; an earlier docket reader refuses such an entry, so upgrade every docket reader, exporter and archiver before the custodian. The quickstart's gitea upstream config gains `provider`, `provider_api_url` (`http://gitea/api/v1`, which bootstrap reaches over Gitea's Unix socket) and `required_permissions`, and its token is stored by the new `credential-put` service; `docker compose up --build` checks a kept token on the first start and replaces it if the check refuses it.

### Rollback

An earlier release ignores the `exception` column, and the release before the provider privilege check reads it as one value. Neither can decrypt a credential stored with a `broader` exception, or with more than one, because the exception is part of its encryption context, and refuses it as `credential_unavailable`; store it again with the earlier `put-credential`. That leaves the column set, so after upgrading again the custodian refuses the credential as `credential_unavailable` until it is stored again with the new `put-credential`.

## Permission scopes

The permission scopes release moves task scopes to agent-warrant 0.4.0's permission list (D21 in [DECISIONS.md](DECISIONS.md)): a call is allowed only when one permission covers both its tool and its resource. A v1 scope, with `tools`, `resources` and `max_cost_per_call` at the top level, is read as one permission and accepted only on a root issued before `scope_v1_cutoff`.

### Choose the cutoff

`scope_v1_cutoff` is a Unix time in seconds, in both decide's and the custodian's `config.json`. A v1 root issued at or after it is refused as `chain_invalid`, with the log reason `task root: scope_v1_expired`. `init` writes 0, which accepts no v1 root.

- To keep tasks issued before the upgrade working, set the cutoff to the time you upgrade the issuers. Those tasks run to their expiry, at most 86,400 s later.
- To end every v1 task at once, leave it at 0. Every v1 task is then refused from the moment decide restarts, and its agent needs a new task.

Add the key to both files before restarting on the new release. Without it the service refuses to start with `decide: missing scope_v1_cutoff` or `custodian: missing scope_v1_cutoff`; the default in `init` applies only to new configs. Set the same value in both files. Each service logs its effective cutoff at startup:

```
decide <decider_id> effective scope_v1_cutoff=<n>
custodian <custodian_id> effective scope_v1_cutoff=<n>
```

The two are not checked against each other. If the custodian's cutoff is earlier than decide's, decide allows and reserves a v1 call that the custodian then refuses: the agent sees `release_refused`, the custodian logs `custodian refused the chain of a verified clearance: task root: scope_v1_expired` and records `chain_refused`. If decide's is earlier, decide refuses the call first. Compare the two startup lines after every restart.

### Rollout order

1. Docket sink, archiver, exporter and `docket verify` hosts. The docket entry format is unchanged, so these read records from either version and their order is not load-bearing; upgrading them first puts every reader on the new release before the writers.
2. Decide and the custodian together, with the same `scope_v1_cutoff`. Both now verify v1 and v2 chains.
3. Clients that delegate. `delegate` takes a v2 scope, and a 0.3.0 client cannot read a v2 root, so a delegating client must be upgraded before its holder receives a v2 task.
4. Issuers. From here `task issue` writes v2 scopes only, so nothing on the path may still run 0.3.0.

### Canary

After step 2, before step 4, run one v1 chain and one v2 chain through the gateway to both services. Issue the v1 task with an issuer still on the previous release, and the v2 task with `task issue` from the new release on one canary host, under an issuer key decide already trusts:

- A v1 task issued before the cutoff makes one allowed call. The docket shows decide's `allow` and the custodian's `release`, and decide logs `scope_v1_accepted` with the task's root binding.
- A v2 task with two permissions makes one call each permission covers and one that pairs the tool of one with the resource of the other. The first two are released; the third is refused as `out_of_scope`.

A `chain_refused` entry from the custodian on the v1 call means the custodian refused a chain decide accepted. Read the custodian's log for the reason: `task root: scope_v1_expired` means the cutoffs differ; revocation, expiry or a stale proof give other reasons.

### Draining v1

Decide logs each v1 root it accepts as a `scope_v1_accepted` warning with tenant, task, root binding, `issued_at` and cutoff. The docket does not record the scope version; entries before the cutoff plus 86,400 s are the only v1 candidates. After that time no v1 root is valid. Until then, an issuer key can still mint a v1 root, backdated before the cutoff, with free pairing; set the cutoff back to 0 once the drain ends to close that.

### Task file size

The task file holds at most 4,096 bytes. agent-warrant allows a scope of up to 16 permissions and 64 entries, which does not fit; `task issue` refuses a scope whose task file would be larger, before signing. Measured task files:

| Scope | Task file |
| --- | --- |
| One permission, one tool, one resource | 714 B |
| Two permissions, two tools each, 10 repositories each (20 in all) | 1,670 B |
| 16 permissions, one tool and one resource each | 2,738 B |

### Rollback

Once any v2 task is issued, going back to the previous release, on agent-warrant 0.3.0, is an outage for v2 tasks: 0.3.0 refuses to decode a v2 root, so the previous decide and custodian refuse every v2 call, the previous proxy cannot load a v2 `task.json`, its `task issue` refuses to write over one until it is removed, and its client cannot delegate from one. To roll back, revert every component in the reverse of the rollout order, remove `scope_v1_cutoff` from decide's and the custodian's `config.json` (the previous release refuses it as `unknown scope_v1_cutoff`), remove each v2 `task.json`, and reissue the tasks with v1 scopes. Tasks issued with v1 scopes before the upgrade keep working on 0.3.0.

## Docket report roles

`docket tasks` binds each hop it reads to role pins. It takes `--decide-pin`, `--custodian-pin` and `--control-pin`, all required; `--pin` is optional and pins writers that are verified but feed no row. Replace `--pin decide.pub.json --pin custodian.pub.json` with `--decide-pin decide.pub.json --custodian-pin custodian.pub.json`. An earlier command line fails with `the following arguments are required: --decide-pin, --custodian-pin`.

`docket grants` takes `--decide-pin`, required; replace `--pin decide.pub.json` with `--decide-pin decide.pub.json`, and `--pin` for other writers is optional. It counts allows only from a `--decide-pin` writer, a root seen only in custodian records is no longer listed as `ungranted`, and it exits 3 with rows printed when a record claims a hop its writer is not pinned for, ahead of 1 for an invalid grant.

`docket tasks` rows change: a grant no longer sets PRINCIPAL, so a task listed only from grants shows `-` until decide records a call; `record` is the latest decide record that names a principal; effector refusals are not counted; `--json` rows add `principal_conflict`. A record whose writer is not pinned for its hop is not counted, and the command exits 3 with rows printed. Scripts that treat any non-zero exit as no output must accept 3.

`docket tasks` also requires `--issuers FILE`, the 0600 `issuers` section of decide's config, as `docket grants` takes it; an earlier command line fails with `the following arguments are required: --issuers`. The table gains a ROOT column after TASK, and `--json` rows add `root_status`, `root_reason` and `invalid_grants`. A grant whose root fails the issuers no longer sets `granted`, `expires_at` or `record`. The command exits 4 with rows printed when a grant is invalid or does not decode (before, an undecodable grant exited 0); 3 still takes precedence. A revoke pipeline should select `root_status == "verified"` and run under `set -o pipefail`. In the quickstart, `docker compose up` adds `reader-init`, which writes the reader's copy to `/var/lib/bailiff/reader/issuers.json` in a new `reader-data` volume.

### Rollback

The docket format does not change, so an earlier release reads the same docket; the quickstart's `reader-data` volume is unused by it. Its `docket tasks` and `docket grants` count a record from any pinned writer under the hop the record claims, so a pinned custodian or effector key can again change a task's principal, counts and `record`, and a root's allows and `authorized_cost`. Its `docket tasks` refuses `--issuers` as an unrecognized argument, lists a task as `granted` with a root no allowed issuer signed, and has no ROOT column, so drop `--issuers` and the `root_status` filter from revoke pipelines before rolling back.

## Docket grants

The docket grants release adds the grant record, `agent-bailiff/docket-grant/v1` (see [DOCKET.md](DOCKET.md), Record types). `task issue` appends one for each root it signs, with a docket-writer key of its own. A reader on an earlier release refuses a grant, so every reader is upgraded before the issuer writes one.

### Precondition

`task issue` reaches the sink over its Unix socket. The issuer runs on the sink host, as a uid in the sink's `allowed_uids`, with the docket socket. On Kubernetes that means the issuer runs beside the sink with the socket volume mounted and its uid admitted; this repository ships no Kubernetes manifest for the sink, and that setup is untested. There is no remote transport to the sink: an issuer on another host cannot record grants, so it cannot issue from the docket grants release on.

### Config keys

The release adds required config keys. Without them a config fails to load:

- Docket config: `grant_writers`, a list of writer names, each also in `writers`. Add `"grant_writers": []` to an existing config; without it the sink refuses to start with `docket: missing grant_writers`.
- Control config: `grant_writers` in the same format, and `issuers`, in the format of decide's `issuers`. Add `"grant_writers": []` and `"issuers": {}` to an existing config; without them control refuses with `control: missing grant_writers, issuers`. With `"issuers": {}` every revoke from a grant is refused as `root_unknown_issuer`.

`init docket` and `init control` write both keys for a new config, taking grant writers from `--grant-pin`; `init control` writes `"issuers": {}`.

### Rollout order

1. Readers: the docket sink, the archiver, the exporter, the quickstart rule, control, and every host that runs `docket verify`, `docket tasks` or `docket grants`. As you upgrade each, add the issuer's docket-writer public key as a grant writer, never as an entry writer: to the sink's `writers` and `grant_writers`, as `--grant-pin` on every reader command, and to control's `writers` and `grant_writers`. Add the issuer's public key and allowance to control's `issuers`, copied from decide's.
2. Issuer: give it a docket-writer key, separate from its task root signing key, and a state directory owned by its uid with mode 0700, and add its uid to the sink's `allowed_uids`. Then upgrade `task issue` and pass `--docket-socket`, `--docket-uid`, `--docket-writer`, `--docket-key` and `--docket-state-dir`.

A reader that lacks the issuer's grant pin stops at the first grant with `unknown_kid`; one that pins it as an entry writer stops with `wrong_record_type`. `docket verify` and `docket tasks` exit 1, `docket grants` exits 2, and the archiver and the exporter exit 1. With the archiver stopped, receipts expire and removal stops. A sink restarted without the pin over a docket that holds a grant refuses to start.

If the issuer is upgraded before the sink, or the sink does not pin it as a grant writer, the sink refuses the grant and `task issue` exits with `docket refused the grant: <reason>; no grant recorded, no task file written`; no task is issued. Fix the sink and issue again. Tasks issued by an earlier issuer during the rollout have no grant and show as `ungranted` in `docket grants` once used.

### Canary

After step 2, issue one task on one issuer host and make no call with it. `docket grants --issuers FILE` shows its root as `granted` with every pair unused, and `docket tasks --json` lists the task with `granted` true. Revoke it from its grant with `control revoke --level task`; `docket tasks` then shows it `revoked`.

### Rollback

The issuer can go back: an earlier `task issue` writes no grant, readers keep reading the grants already written, and tasks it issues show as `ungranted` once used. Readers cannot go back below the docket grants release once the first grant is written. An earlier release refuses a grant, so its `docket verify`, `docket tasks`, archiver, exporter and rule stop at the first grant, and its sink refuses to start when a grant is among the records it verifies at start. Grants stay in sealed segments and the archive, so this holds for as long as the docket keeps them, not only while a grant is in the active segment.

Rolling the sink or control back also needs its config rolled back: an earlier release refuses `grant_writers` in the docket config (`docket: unknown grant_writers`) and `grant_writers` and `issuers` in control's (`control: unknown grant_writers, issuers`). Remove those keys when you revert the release.

## GitHub sidecar certificate

The quickstart's install CA now signs a fourth leaf, for `github-mcp-tls`, the TLS sidecar of the new `github` profile. The leaf is part of the set on every profile, so a quickstart installed by an earlier release holds a partial set. `certs` refuses it with `the certificate set is partial or mixed`, and `docker compose up` stops there.

Reissue the set once, with the stack stopped:

```console
$ docker compose stop
$ docker compose run --rm certs issue --reissue
$ docker compose up -d
```

A reissue makes a new CA. Every client that holds a copy of `ca.pem` needs the new one before it connects again:

```console
$ docker compose cp cert-watch:/var/lib/bailiff/certs/public/current/ca.pem ./ca.pem
```

A fresh install needs no step.

### Rollback

An earlier release reads only the three leaves it knows and keeps the reissued set; the `certs-github-mcp-tls` volume is left unused.

## Strict JSON byte decoding

Every JSON document bailiff parses from bytes must now be valid in the encoding JSON detects (UTF-8, or UTF-16 or UTF-32). A surrogate code point encoded as UTF-8 (bytes `ED A0 80` to `ED BF BF`) was accepted before and is now refused. A JSON-escaped surrogate such as `\ud83d` is still accepted, and an escaped pair still decodes to one character.

- The redactor refuses such a `tools/call` result as `response_unreadable`. Before, an upstream could echo a credential that holds a character outside the Basic Multilingual Plane (for example in a Basic password) within one string, with that character written as a raw high surrogate and an escaped low surrogate, and neither scan matched it (#215).
- Task files, bindings, settings and docket files with such bytes are refused as not valid JSON. bailiff never writes them.

### Rollback

An earlier release accepts such results again, and scans them without matching such an echo.

## Scan worker protocol

The custodian and its scan workers now exchange frames with a kind byte, and a worker answers a second locate request for an echoed result (D29). A worker and a custodian from different releases do not understand each other's frames.

The custodian starts each worker from the installed package. If the package is replaced while the custodian runs, the next worker it starts speaks the new protocol, and every result sent to that worker is refused as `response_internal_error`. Restart the custodian after replacing the package. A container image replaced as a whole is not affected.

## MCP 2026-07-28

The client and the stdio proxy's gateway side now speak MCP 2026-07-28 only, with no `initialize` and no session (contract v2, [CLIENT.md](CLIENT.md#protocol)). check-config now requires this policy beside `mcpAuthorization`, and refuses a config without it:

```json
"authorization": {"rules": ["\"mcp-protocol-version\" in request.headers && request.headers[\"mcp-protocol-version\"] == \"2026-07-28\" && has(mcp.methodName) && !mcp.methodName.startsWith(\"notifications/\")"]}
```

agentgateway then answers with 403 every request without exactly one `mcp-protocol-version: 2026-07-28` header, every client notification and every message without a method, so a client from an earlier release can no longer reach the upstream. Decide now refuses `initialize` and `ping` with `method_refused`.

### Order

1. Check each upstream with `agent-bailiff routes probe` ([ADOPT.md](ADOPT.md#check-the-upstream)). An upstream that fails cannot serve calls after step 3.
2. Upgrade every agent host's client and proxy. Against the pinned agentgateway v1.8.1, a 2026-07-28 `tools/call` reached the upstream once through a config without the rule (measured on 2026-12-23 by running `tests/test_agentgateway_e2e.py` with the rule removed; not pinned by a test).
3. Upgrade agent-bailiff on the gateway host, add the `authorization` policy to `gateway.json` and restart the gateway.

An earlier release refuses the `authorization` key, so the new config needs the new check-config. The quickstart template and `examples/live-run` already carry the policy, and the quickstart runs the probe as `upstream-check` on `up`.

### Rollback

Remove the `authorization` policy, then install the earlier release. Clients from the earlier release run the legacy handshake again, and agentgateway again sends its own `initialize` upstream ahead of their calls.

## Echo breaker

The custodian now refuses releases of a credential after one of its results echoed it (D31 in [DECISIONS.md](DECISIONS.md)). It is always on, with no config key. The agent sees `release_refused`; the docket entry carries the new reason `echo_breaker_open`.

- The first start after upgrading writes the `echo_trips` and `echoed_secrets` tables, and the `echoed_secrets_by_tenant` index, into the claims database; each open adds any of them that is missing. A claims database the custodian cannot write stops it at start with an error that names the file; make it writable first.
- An echo also burns the secret for its tenant: the `echoed_secrets` record refuses that secret under any credential of the tenant, as the new reason `echoed_secret_retired`, and no reset or command removes it. Rotation at the provider is the only remedy, so a secret the provider cannot rotate cannot be bound again in that tenant.
- Before upgrading, search the docket for `credential_echo` alerts. Each credential named there trips on its next echo. Move an upstream that echoes its credential by design off bailiff credentials first ([ADOPT.md](ADOPT.md#requirements)).
- A trip also trips every other credential of the tenant that holds the same secret.
- After a trip, rotate the credential at the provider, then store the new secret with `custodian put-credential`. The next release clears the trip and records `reset/echo_breaker_reset`. `put-credential` refuses the echoed secret while its trip is live. It now opens the custodian's claims database read-write, so run it as the custodian's uid, which must own that file and its directory; run against a claims database the upgraded custodian has not opened yet, it creates the new tables in it. A row stored again with the same secret by other means keeps the trip and logs `re-stored the echoed secret`. Storing a different secret does not prove the old one was revoked at the provider; revoke it there. [AGENTGATEWAY.md](AGENTGATEWAY.md#echo-breaker) has the runbook.
- `custodian check-credentials` lists the tripped credentials, and the stored credentials whose secret an echoed-secret record retires, and exits 1. It is the source of truth: a trip alert's parent entry can be missing if the echo alert was not written.
- If the claims database cannot be written when a credential trips, every credential release is refused as `claims_unavailable` until it can. If the trip or record cannot be sealed, such as when the key encryption key backend fails, every release of that secret in the tenant is refused as `echo_breaker_open` until it can, and the ERROR log says `was not written`. A restart before either write succeeds loses the trip and the record; the ERROR log names the operation. `put-credential` cannot see that in-memory hold, so do not store secrets for that tenant until the write succeeds. A durable record of a failed write is tracked in [#344](https://github.com/agent-rails/agent-bailiff/issues/344).
- Replacing the key encryption key does not wrap the trip or record keys again. Every trip then reads `echo trip cannot be verified` and keeps refusing, every credential release of a tenant with an echoed-secret record is refused as `echo_breaker_open`, and `put-credential` refuses every secret of those tenants. After rotating at the provider, stop the custodian, delete the rows from `echo_trips` and `echoed_secrets` as the custodian's uid, and start it again. The docket does not record the delete; note it in your change record.

### Rollback

The earlier release ignores the `echo_trips` and `echoed_secrets` tables, so installing it turns enforcement off: a tripped credential is released again and its upstream can reflect it again. Stop the bindings `check-credentials` lists before downgrading, or accept that gap. No data migration is needed. After upgrading again, a trip whose stored secret changed meanwhile clears at the next release; a trip of the same secret stays, and every echoed-secret record still refuses its secret.
## Restart interval

The release webhook's pins now require `restart_min_interval_seconds`, an integer from 12 to 86400, and the webhook refuses a Bailiff restart of a Deployment restarted within that many seconds ([RELEASE_WEBHOOK.md](RELEASE_WEBHOOK.md#restart-interval), D33). There is no default. Pins without the key are refused: `agent-bailiff-webhook manifests` exits 2 with a usage error, and `serve` exits at start, so a webhook pod given the old pins crash-loops. Choose a value above the normal rollout time of the Deployments Bailiff restarts; `examples/live-run` uses 300.

The generated pod template now carries `bailiff.dev/pins-digest`, the SHA-256 of the ConfigMap's `webhook.json`, so a pins change rolls the webhook pods. `agent-bailiff-webhook audit` now also compares the Deployment's `bailiff.dev/*` pod-template annotations with the generated ones, so a Deployment left on older pins is reported.

During the rollout the webhook Service sends reviews to old and new pods together, and an old pod admits a restart without the interval check. The overlap lasts until the rollout completes; neither the interval nor any other Bailiff setting bounds it. In one run on OrbStack v1.36.5 with the generated 2 replicas, old and new pods both served reviews for about 12 s on the upgrade and about 12 s on the rollback below; that is one observation, not a bound, and a larger or slower cluster can take longer. So hold Bailiff writes for the change. Do not switch an Enforce webhook to Audit instead: Audit admits every Bailiff write without the webhook's checks, and returning to Enforce takes the two-phase switch again.

Upgrade as a deployer, in stages:

1. In Enforce, suspend and drain as in [Suspend and drain](#suspend-and-drain). In Audit the webhook refuses nothing, so the suspension is optional there.
2. Add the key to the pins file and render the new release's manifests with the new image. In Audit mode render the full bundle; in Enforce render `--enforce --phase prepare` and `--enforce --phase target`.
3. Apply the ConfigMap and the Deployment together, from that one bundle. A ConfigMap applied alone makes any old pod that restarts exit on the extra key, and a Deployment applied alone makes the new pods exit on the missing key; either way the old pods keep serving and the rollout does not complete.
4. Wait for `kubectl rollout status deployment/bailiff-release-webhook`.
5. Run `agent-bailiff-webhook audit` against the full bundle (Audit) or the target (Enforce) until it is clean. The rule protects only once every serving pod runs the new image with the new pins. The audit checks the ConfigMap, the pod-template digest, that the rollout converged and that every serving endpoint is a pod running the generated template; it infers, and cannot observe, which value the running pods loaded.
6. Resume and read the resume back as in [Suspend and drain](#suspend-and-drain).

### Rollback

Suspend and drain as in [Suspend and drain](#suspend-and-drain), render the earlier release's manifests with its image and its pins, without the key, apply the ConfigMap and the Deployment together, wait for the rollout and a clean audit, and resume. Do not roll back the image alone: the earlier code refuses the extra key, so its pods exit at start and crash-loop. `maxUnavailable: 0` keeps the current pods serving and the rollout never completes, which the audit reports; if those pods are lost meanwhile, no webhook pod is ready and, in Enforce, every Bailiff write is refused until the pins match the image. After a rollback the rule is gone: a fresh release can again repeat a restart that landed after `effector_outcome_unknown`.

### Suspend and drain

A suspension stops new releases but does not cancel one already issued. The webhook admits a release until 10 s after its `iat` (`RELEASE_LIFETIME`), read on its own clock, which may differ from the custodian's by up to 2 s (`MAX_SKEW_SECONDS`), and an API server can still be waiting on a review for the webhook's 3 s timeout. So after suspending, read the suspension back and wait 15 s, 10 + 2 + 3, from that read-back. From then on every release issued before the suspension fails webhook verification at any pod, old or new. The 15 s does not mean that Kubernetes writes already admitted have finished: the API server can still be completing one after its review, and the effector bounds each socket operation of a call at 10 s, not the call as a whole. So before applying anything, confirm that no Bailiff write is still in flight: the Kubernetes API audit log shows a `ResponseComplete` stage for every request from a Bailiff synthetic user, and each Deployment those requests touched shows the state they wrote (`kubectl rollout status`).

The suspension pauses Bailiff's own path: decide, the custodian and the effector refuse new calls. It does not stop a holder of a live release and an effector-capable Kubernetes token from sending that release to the API server directly; the drain only waits until every release issued before the suspension has expired, at old and new webhook pods alike.

`control suspend` takes one signed docket line of an entry from a writer in control's pins, such as decide's; a grant is refused as `record_not_suspendable`. Any such entry will do: the suspension joins that entry's trace and stops every call. Select it as a docket reader, pinning every writer in the docket, since a line from an unpinned writer fails verification. Entry writers, such as decide, the custodian and control, take `--pin`; grant writers, such as an issuer's docket writer, take `--grant-pin`, one per grant writer. A grant writer passed as `--pin` fails with `wrong_record_type`, and one left out with `unknown_kid`. Then suspend and read back as decide's uid, which control runs as. `LEDGER` is decide's `ledger.path`:

```
(
  set -eo pipefail
  agent-bailiff docket verify --docket DOCKET --pin DECIDE_PIN --pin CUSTODIAN_PIN --pin CONTROL_PIN \
    --grant-pin ISSUER_PIN --json \
    | jq -r 'select(.writer == "DECIDE_NAME") | .token' | tail -n 1 > record
  test -s record
  agent-bailiff control suspend --config CONTROL --actor NAME --record record
  cat LEDGER.suspension/suspended
  sleep 15
)
```

The suspension is in force when `control suspend` exits 0 with `"reason": "suspended"`, or `"already_suspended"` if one was in force already, and `cat` prints the suspension's `actor`, `at` and `trace_id`. The block's `sleep 15` times the 15 s from that `cat`, not from when the command was typed. When the block exits 0, confirm no Bailiff write is in flight, then apply.

If the block exits nonzero, do not roll. The block runs in a subshell, so `set -e` stops it at the first failed command and exits with that command's status without closing an interactive shell. `test -s record` fails when the selection found no entry from decide, before `control suspend` runs.

- Exit 1, `agent-bailiff control refused: ...`: this command changed nothing; read the state back, since a suspension from an earlier run may still be in force. Fix the cause, such as a malformed record (`record_malformed`) or one from a writer control does not pin, and run again.
- Exit 3, `suspend was applied but its docket entry was not acknowledged`: state change applied, acknowledgement uncertain; read back and rerun for a recorded outcome. Bailiff is suspended, and the docket may or may not hold an entry for it. Leave the suspension in place, restore the docket sink, and run the same commands again: `control suspend` exits 0 with `already_suspended` and records that outcome. The rerun's `sleep 15` starts from that read-back.

Resume as decide's uid once the audit is clean:

```
agent-bailiff control resume --config CONTROL --actor NAME
test ! -e LEDGER.suspension/suspended
```

Bailiff is resumed when `control resume` exits 0 with `"reason": "resumed"`, or `"not_suspended"` if nothing was suspended, and `test` exits 0. Exit 1: this command changed nothing; read the state back, then fix the cause and run again. Exit 3: state change applied, acknowledgement uncertain; read back and rerun for a recorded outcome. The suspension was lifted, and the docket may or may not hold an entry for it: restore the docket sink and run `control resume` again, which records `not_suspended`.

## Upstream origins

check-config now binds each gateway-bound service to one origin. Pass `--upstream SERVICE=HOST:PORT` once for every gateway-bound service; check-config exits 1 when a service has no entry or its target's host and port differ from it:

```text
gateway-bound service 'notes' has no --upstream entry; name the one origin the custodian may release the service's credential to
gateway-bound service 'notes' targets 'notes.example.com:443', but its --upstream entry is 'notes.example.com:8443'; the custodian would release the service's credential to that origin
```

Before, any `https` host passed, and the custodian would release the service's credential there.

- Write PORT always, such as `notes=notes.example.com:443`; it is the port the gateway dials, 443 for an `https` URL without one. Bracket an IPv6 address: `ops=[::1]:8080`. A URL or a path is refused.
- check-config also refuses a service named twice, an entry for a service no target names or for a catalog service, two entries on one listener (`localhost`, `localhost.localdomain`, `localhost4`, `localhost4.localdomain4`, `localhost6`, `localhost6.localdomain6`, `ip6-localhost`, `ip6-loopback`, names under `.localhost`, loopback addresses and the unspecified addresses `0.0.0.0` and `::` count as one listener per port), and an entry on a catalog target's listener. A catalog service takes no entry. The fold is a deliberate restriction: separate sockets such as `127.0.0.1:8080` and `[::1]:8080` are refused as one listener.
- `--stack-host` and target hosts refuse an IPv4-mapped IPv6 address such as `::ffff:10.0.0.5`; write the IPv4 address instead.
- `--stack-host` keeps its meaning, a host a private CA serves, but no longer approves a destination: a stack upstream needs an `--upstream` entry too.
- A split target (`host`, `port`, `path`) must give all three, and its host must not carry a port. A target port with a leading zero, or a host that a URL parser reads as an integer IPv4 address such as `0x7f000001`, is refused.
- A pre-release build had `--upstream-host HOST`; it is removed, and passing it exits 2. Replace each one with an `--upstream` entry per service.

The custodian now releases a credential only on a call the gateway routed to the binding's `target`, and refuses any other with `binding_mismatch`. Set each credential binding's `target` to its gateway service name before upgrading; a binding whose target is any other label is refused on every call. Effector bindings are exempt. Quickstart bootstrap refuses an upstream config whose `target` differs from its `service`, and `examples/live-run` now binds target `ops`.

In the quickstart, `gateway-check` passes `--upstream ${BAILIFF_UPSTREAM_SERVICE:-${UPSTREAM:-stub}}=${BAILIFF_UPSTREAM_ORIGIN:-stub-upstream:8443}`. With the bundled stub nothing changes. For any other upstream, set `BAILIFF_UPSTREAM_ORIGIN` in `.env` to the host and port in the upstream config's `url`, such as `BAILIFF_UPSTREAM_ORIGIN=notes.example.com:443`, and `BAILIFF_UPSTREAM_SERVICE` when the config's `service` differs from `UPSTREAM`. The bundled profiles need `BAILIFF_UPSTREAM_ORIGIN=gitea-mcp-tls:8443` or `github-mcp-tls:8443`. `gateway-init` refuses a pair that does not match the upstream config, naming the values to set. `BAILIFF_UPSTREAM_HOST` is no longer read.

### Rollback

Roll back the binary and the check-config arguments together.

- To v0.1.0: it refuses `--upstream` as an unrecognized argument and exits 2. Drop every `--upstream` entry. The earlier quickstart `compose.yaml` does not pass it, and `BAILIFF_UPSTREAM_SERVICE` and `BAILIFF_UPSTREAM_ORIGIN` in `.env` are then unused. Binding targets that equal the service name work there unchanged.
- To a pre-release build with `--upstream-host`: argparse reads `--upstream` as an abbreviation of `--upstream-host`, so check-config exits 1 with a misleading host error instead of 2. Replace each entry with `--upstream-host HOST`.

## In-flight byte share

Each tenant now gets a share of `inflight_max_bytes`, the bound on the credential header bytes the custodian holds for releases whose result has not returned:

```text
share = inflight_max_bytes x inflight_per_tenant // inflight_max
```

At the defaults (8 MiB, 512, 4096) the share is 1 MiB (1,048,576 bytes). A release that would take its tenant's held header bytes over the share is refused as `inflight_full` before the upstream acts, as a full entry count already was. Before, only the global `inflight_max_bytes` applied, so one tenant with large credentials could fill it and refuse every other tenant's releases. No config key is added or renamed.

- A config sized as [ADOPT.md](ADOPT.md#sizing-the-in-flight-bounds) asks, with `inflight_max_bytes` at least `inflight_max` x the largest header value, sees no change: the share holds `inflight_per_tenant` of the largest values, so the entry count binds first.
- A smaller `inflight_max_bytes` now refuses a tenant at its share. At the defaults, a tenant whose header values are 16 KiB holds 64 releases at once, not 512.
- An effector binding's release holds the signed release token, up to 16,384 bytes, against the share. A share under 16 KiB refuses the largest tokens.
- If the share is 0 (`inflight_max_bytes` x `inflight_per_tenant` < `inflight_max`), every release would be refused, so the custodian refuses to start with `the per-tenant in-flight byte share (...) is 0`. Such a config started on an earlier release, which had no share; raise `inflight_max_bytes` or `inflight_per_tenant` before upgrading. A share of 1 byte or more starts as before, including one under 64 KiB: credentials longer than the share are caught by `put-credential` and `check-credentials`, not at start. The custodian warns at start when the share is not below `inflight_max_bytes` (`inflight_per_tenant` >= `inflight_max`), which leaves no byte isolation between tenants.

- `put-credential` refuses a credential longer than the share, naming `inflight_max_bytes`, `inflight_per_tenant` and `inflight_max`, and stores nothing. `check-credentials` reports a stored credential longer than the share as `secret exceeds per-tenant in-flight share (N bytes)`.

The custodian does not check stored credentials against the share at start: a credential over it starts without a warning, and every release of it is refused `inflight_full`. Before upgrading, run `agent-bailiff custodian check-credentials --config PATH` with the new release against your custodian config, and raise `inflight_max_bytes` or `inflight_per_tenant` if it reports a credential over the share. Before any later change that lowers the share (a lower `inflight_max_bytes` or `inflight_per_tenant`, or a higher `inflight_max`), run `check-credentials --config` against the changed config and fix what it reports before you restart the custodian with it.

### Rollback

An earlier release has no per-tenant byte share and applies only the global `inflight_max_bytes`. The config needs no change either way.

## Per-tenant response admission

The redactor's 16 admission places are now shared by tenant. Each tenant has a share of 16 // `response_workers` places and may hold more only while a reserve of two shares stays free ([AGENTGATEWAY.md](AGENTGATEWAY.md#processor-sockets)). No config key is added or renamed.

| `response_workers` | share | reserve | most places one tenant holds |
| --- | --- | --- | --- |
| 1 | 16 | 16 | 16 |
| 2 | 8 | 16 | 8 |
| 4 (default) | 4 | 8 | 8 |
| 5 | 3 | 6 | 10 |
| 8 | 2 | 4 | 12 |
| 16 | 1 | 2 | 14 |

- Before, one tenant could hold all 16 places. Now a tenant past its limit is refused with `RESOURCE_EXHAUSTED` and the detail `response check limit for the tenant reached` while other places are free, after the upstream acted. The agent sees the same JSON-RPC `-32603` as for any other shed, and the client reports `OutcomeUnknown`.
- A deployment with one tenant that runs more than the last column's checks at once now sheds them. At the default 4 workers a lone tenant's 9th concurrent check is shed while 8 of the 16 places are free. The shed happens after the upstream acted, so the agent sees `-32603` for a call whose effect may have happened. Raising `response_workers` to 5, 8 or 16 raises the ceiling to 10, 12 or 14, within the memory budget in [Scan worker processes](AGENTGATEWAY.md#scan-worker-processes); 2 workers keep it at 8. Spreading the load across tenants also changes it, since each tenant has its own share.
- The custodian logs these sheds in a new warning, at most once every 10 seconds, that starts `shed N response checks of tenants over their share` and names up to five tenants with their counts, from the first 16 tenants shed since the last warning; later tenants' sheds are counted together. The warning for a full limit is unchanged.
- At `response_workers` 1 nothing changes, and the start warning now says tenants are not isolated.

### Rollback

An earlier release shares the 16 places among all tenants. Nothing on disk or in the config changes.

## Response transformation

check-config now requires a response transformation in the gateway config, and requires the body limit to be written:

```text
mcp.policies.transformations must be exactly config_check.RESPONSE_TRANSFORMATIONS; without it an upstream's JSON-RPC error text, event-stream side messages and non-2xx status, headers and body reach a direct client unscanned
frontendPolicies.http must be exactly {"maxBufferSize": 2097152}; the redactor and the response transformation are sized for a body of at most that many bytes
```

Set `mcp.policies.transformations` to the value of `agent_bailiff.adapters.agentgateway.config_check.RESPONSE_TRANSFORMATIONS` from the release you install, and `frontendPolicies.http` to `{"maxBufferSize": 2097152}`. The quickstart template and `examples/live-run` carry both. Print the value with:

```sh
python -c 'import json; from agent_bailiff.adapters.agentgateway.config_check import RESPONSE_TRANSFORMATIONS as t; print(json.dumps(t))'
```

What changes for a client (D35):

- An upstream JSON-RPC error reaches the client with its code when the code is `-32001`, `-32022`, `-32600`, `-32601`, `-32602` or `-32603` and as `-32603` otherwise, always with the message `error text withheld` and without `data`. This includes redactor refusals and sheds, so the `response_*` reason and `guardrail check failed` are no longer in the answer. They stay in the docket and the custodian log.
- Event-stream messages other than the call's own result are dropped, and progress messages no longer arrive while the call runs.
- An upstream non-200 answer, the gateway's own 400 and 500 answers, a body over `maxBufferSize` and a stream cut by `responseIdleTimeout` reach the client as HTTP 503 `internal error`. A `tools/call` answered that way may have run upstream; the client reports `OutcomeUnknown("http_503")` and never resends it. Do not retry it above the client without reconciling the target. 403 answers are unchanged.
- An upstream body close to 2 MiB can now get 503, since the gateway adds event framing before the transformation buffers it: 2,097,000 bytes passed and 2,097,151 bytes sometimes failed on v1.8.1.
- The bailiff client and the stdio proxy already hid error text and side messages, so an agent using them sees the same outcomes, apart from the status codes above.

### Order

1. Upgrade agent-bailiff.
2. Add the transformation and the `http` block to your `gateway.json` and restart the gateway.

An earlier release refuses the `transformations` key, so a config changed first fails its check-config.

### Upgrading agentgateway

The transformation depends on how the pinned agentgateway frames and normalises answers. Before moving the agentgateway pin, run `tests/test_agentgateway_e2e.py` against the new binary and check that the leak matrix, framing, plain-JSON, truncation and non-200 cases pass. CI's test job fails when those tests skip for a missing binary; it does not fail on a skip for another reason.

### Rollback

Remove `transformations` from `mcp.policies`, then install the earlier release. Error text and side messages then reach a client that reaches the gateway directly again ([D28](DECISIONS.md#d28-echoes-outside-the-result-and-streams-past-the-in-flight-window)).

## Scan filter

Each scan worker now serves up to 32 results of one tenant, and is handed none 30 s or more after its first, and is then killed, sooner on a failure, an unreadable result or a detected echo, and on Linux it installs a seccomp allowlist before it reads a result (D36). The custodian config needs a new key, `scan_workers_unconfined`. A config without it fails at start with `missing scan_workers_unconfined`.

- On Linux 5.9 or later, add `"scan_workers_unconfined": false`. `agent-bailiff init` writes `false`.
- Off Linux, on Linux before 5.9 and under amd64 emulation the filter cannot be installed or checked, and the custodian does not start unless the key is `true`. Workers then run without the filter, with the custodian's file access, and the custodian logs a warning at every start.
- A worker start now comes with each tenant's first result, every 32 results of a tenant and every killed worker (D36, amendment: tenant reuse). With many tenants at low rates most results take a fresh worker, and a custodian that ran close to its CPU limit may shed results at the 16 admission slots; watch `reuse_hit_rate` and `evicted_bound` in the `scan worker stats` line, now logged every 60 s while scans run as well as at close.
- Run the shipped images, or compile the installed package to bytecode at build time, as they do. Without that a start took 88 to 132 ms of CPU on the CI runners.
- On Linux with the filter on, workers are forked from one zygote instead of started (D36, amendment: zygote). A tenant whose results failed 3 scans in the last 60 s has its results refused as `response_internal_error` until the oldest failure is 60 s old, and one tenant runs at most 3 scans at once, so a deployment with one tenant uses 3 of the 4 workers.
- The custodian keeps two scan workers per response worker, 8 at the default 4 (D36, amendment: spare workers). Starting them takes up to `2 x response_workers` x 2 s, 16 s at the default; raise a startup probe or restart timeout to match. Allow about 4 more processes and 44 MiB more memory for the custodian at the default.

### Rollback

An earlier release refuses the key with `unknown scan_workers_unconfined`. Remove it from the custodian config before running an earlier release.

## Client timeout

`BailiffClient`'s `timeout` (default 30 seconds) is now one deadline for each request, from before it is sent until its response headers and JSON body or event stream are read. The earlier release started the deadline after the headers and applied it only to event streams.

- The host name lookup, the connect, the TLS handshake, sending the request, the wait for the headers and the body all count. A `tools/list` retry gets a new deadline.
- Set `timeout` above the longest whole request you expect: lookup and connect time, plus the upstream's slowest tool call, plus the time to transfer its response. A value chosen as a per-read socket timeout is likely too short.
- A request that passes the deadline is `OutcomeUnknown` for `tools/call`, with `transport: TimeoutError`, also when nothing was sent. An event stream reported `transport: _ResponseError` here before; update a query or alert that matches it.
- Do not retry a write that ended as `OutcomeUnknown` blindly: the credential may have been released and the target may have acted. Reconcile against the target first. A new call is a new operation and spends budget again (see [CLIENT.md](CLIENT.md)).
- The lookup is not bounded, and each address tried and the TLS handshake get their own `timeout`, so a call can still take longer than `timeout` before it fails.

### Rollback

Nothing on disk changes. An earlier release applies no deadline to the headers or a JSON body.

## check-config input files

`check-config` now refuses a `--gateway-config` or `--routes` that is not a regular file. The earlier release read a pipe, such as a shell process substitution or `/dev/stdin` fed by another command.

- Write the generated config or route table to a file and pass its path.
- A symlink to a regular file, as in a mounted Kubernetes ConfigMap, needs no change.

### Rollback

Nothing on disk changes. An earlier release reads a pipe again.
