# Governed tool access quickstart

A Docker Compose stack in which a scripted agent calls Gitea through agentgateway and gitea-mcp. The agent holds a task chain and its own signing key, never the Gitea token.

- Decide checks each `tools/call` against the task's scope, budget and replay ledger.
- The custodian injects the Gitea token only for an allowed call.
- Allows, releases, revokes and most refusals go to a signed docket that an operator verifies.

One allowed call:

```mermaid
sequenceDiagram
    participant A as agent
    participant G as gateway
    participant D as decide
    participant C as custodian
    participant U as upstream MCP server
    A->>G: tools/call with the task chain
    G->>D: check scope, budget and replay ledger
    D-->>G: allow
    G->>C: allowed call
    C-->>G: Gitea token injected for this call
    G->>U: call with the token
    U-->>G: result
    G->>C: result, on the custodian response socket
    C-->>G: result with the token redacted
    G-->>A: result
```

## Requirements

- Docker Engine 28.3.3 or later with Compose v2.20 or later. Older engines let other hosts on the network reach ports published on `127.0.0.1` (moby/moby#49325, CVE-2025-54388).
- `jq`.

Run every command from this directory.

## Choose the upstream

`UPSTREAM` chooses the upstream. It names a config in `upstreams/`, or in the directory `BAILIFF_UPSTREAMS` names (see [`upstreams/schema.md`](upstreams/schema.md)).

`gateway-check` binds the upstream's service to one origin with `--upstream SERVICE=HOST:PORT`, and the custodian's credential goes only there. `BAILIFF_UPSTREAM_SERVICE` (default: `UPSTREAM`, else `stub`) and `BAILIFF_UPSTREAM_ORIGIN` (default `stub-upstream:8443`) set it. Set `BAILIFF_UPSTREAM_ORIGIN` to the host and port in the config's `url` for every upstream but `stub`: `gitea-mcp-tls:8443` for `gitea`, `github-mcp-tls:8443` for `github`. `gateway-init` refuses a pair that does not match the config and names the values to set.

Plain `docker compose up` runs `stub`: `stub-upstream`, an in-repo Streamable HTTP MCP server with in-memory notes, and no Gitea. The stub stack stores no credential, so every call fails until the operator stores one; the stub accepts any value:

```console
$ head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' \
    | docker compose run --rm --no-deps -T custodian -m agent_bailiff.cli custodian put-credential \
      --config /var/lib/bailiff/custodian/config.json --tenant quickstart --credential-id stub-token --target stub
```

The `github` profile runs GitHub's MCP server for an agent on the host; see [Run the github profile](#run-the-github-profile).

The walkthrough below uses Gitea, which runs only under the `gitea` profile, so first:

```console
$ export UPSTREAM=gitea BAILIFF_UPSTREAM_ORIGIN=gitea-mcp-tls:8443 COMPOSE_PROFILES=gitea
```

## What runs

| Service | uid | Role |
| --- | --- | --- |
| `certs` | 10012 | One-shot, offline: issues the install CA and one leaf each for `gateway`, `stub-upstream`, `gitea-mcp-tls` and `github-mcp-tls`, or keeps a complete set; see [Certificates](#certificates) |
| `cert-watch` | 10015 | Mounts the public certificates only; its healthcheck fails when the set is incomplete, a certificate expires within 30 days, or a TLS service (the gateway, the stub, and the configured upstream when it is `gitea-mcp-tls`) serves a certificate other than the current one |
| `stub-upstream` | 10011 | Default upstream: Streamable HTTP MCP server over TLS on port 8443 with its install leaf, refuses a `tools/call` without an `Authorization` header; its `echo_auth` tool returns the credential it received, raw and in base64, so the custodian's redaction can be seen |
| `gitea` | image default | `gitea` profile: upstream Git service, with no network and HTTP only on a Unix socket |
| `gitea-mcp-tls` | 10013 | `gitea` profile: TLS sidecar for gitea-mcp, the pinned agentgateway image with `gitea-mcp-tls.json`; serves its install leaf on `upstream` port 8443 and proxies plain HTTPS to `127.0.0.1:8080` with the Host set to that address (gitea-mcp refuses any other Host on a loopback bind), with its admin, stats and readiness ports on loopback |
| `gitea-mcp` | 10014 | `gitea` profile: Gitea's MCP server (`gitea-mcp-server:1.13.0`), in the sidecar's network namespace, listening on `127.0.0.1:8080` only |
| `github-mcp-tls` | 10016 | `github` profile: TLS sidecar for github-mcp, the pinned agentgateway image with `github-mcp-tls.json`; serves its install leaf on `upstream` port 8443 and proxies to `127.0.0.1:8082`; adds a placeholder `Authorization` header to a `tools/list` request that has none ([Run the github profile](#run-the-github-profile)); also joins `egress`, since github-mcp shares its network namespace and calls the GitHub API |
| `github-mcp` | 10017 | `github` profile: GitHub's MCP server (`github-mcp-server:v2.4.2`), in the sidecar's network namespace, listening on `127.0.0.1:8082` only, started with `--read-only` and four tools |
| `gateway` | 10004 | agentgateway v1.8.1 with the decide, custodian and redactor processors and the refusal guard, `failClosed`; serves MCP over TLS with its install leaf |
| `decide` | 10002 | Verifies the chain, checks scope and budget, writes the ledger |
| `custodian` | 10003 | Holds the encrypted Gitea token, releases it per allowed call, and redacts it from that call's result on its own response socket |
| `docket` | 10001 | Signed append-only record sink |
| `reader` | 10005 | `agent-bailiff docket verify`, read-only, docket reader group |
| `control` | 10002 | Operator revoke, run on demand |
| `rule` | 10002 | `rule` profile: revokes a task on an out-of-scope refusal or a capped refusal budget |
| `exporter` | 10008 | `trace` profile: verified docket records to OTLP spans |
| `jaeger` | 10010 | `trace` profile: trace UI on `127.0.0.1:16686` |
| `archiver` | 10009 | `archive` profile: `agent-bailiff docket archive`, sealed segments to tmpfs and receipts |
| `agent` | 10006 | Scripted agent on the internal `edge` network only; trusts the install CA for `https://gateway:8080` |
| `gitea-mcp-spike` | image default | `spike` profile: a second gitea-mcp with a host port and no `upstream` network, for the spike test only |
| `baseline` | 10003 | `load` profile: calls the upstream directly over https with the credential's header value, read on stdin, for the load test's baseline; it mounts no store |
| `upstream-check` | 10018 | One-shot before the gateway: sends the configured upstream an uncredentialed MCP 2026-07-28 `tools/list` and checks each route's `headers` against the tools' `x-mcp-header` annotations, as `agent-bailiff routes probe` does; the gateway does not start when it fails; joins the gateway's `upstream` and `egress` networks so it reaches the same upstream |
| `*-init`, `gateway-init` | per component | One-shot setup; `gateway-init` writes the gateway config with the upstream config's target |
| `gitea-secret`, `gitea-admin`, `bootstrap`, `credential-put`, `agent-key`, `gitea-task` | per component | `gitea` profile: seed Gitea, check and store its token, issue the walkthrough task |
| `task-issuer` | 10007 | `operator` profile: `agent-bailiff task issue` into the bind-mounted `BAILIFF_TASK_DIR` (default `./tasks`), which must exist, owned by uid 10007 and not group or other writable |

### Hardening

Every bailiff container and gitea-mcp is read-only, drops all capabilities and sets `no-new-privileges`.

### Networks and sockets

Processes talk over Unix sockets on named volumes; each server checks the peer uid.

```mermaid
flowchart LR
    agent["agent"] --- net_edge(("edge, internal"))
    net_edge --- gateway["gateway"]
    gateway --- net_upstream(("upstream, internal"))
    gateway --- net_egress(("egress, routable"))
    net_upstream --- stub["stub-upstream"]
    net_upstream --- tls["gitea-mcp-tls"]
    net_upstream --- certwatch["cert-watch"]
    net_upstream --- baseline["baseline"]
    tls -.-|"shared network namespace"| mcp["gitea-mcp"]
    net_upstream --- ghtls["github-mcp-tls"]
    ghtls --- net_egress
    ghtls -.-|"shared network namespace"| ghmcp["github-mcp"]
    mcp -.-|"gitea-run socket"| gitea["gitea, no network"]
    spike["gitea-mcp-spike"] -.-|"gitea-run socket"| gitea
    spike --- net_spike(("spike, routable"))
    bootstrap["bootstrap, offline"] -.-|"gitea-run socket"| gitea
    bootstrap -.-|"credential-handoff volume"| credput["credential-put, offline"]
    gateway -.-|"decide-run socket"| decide["decide"]
    gateway -.-|"custodian-run socket"| custodian["custodian"]
    decide -.-|"docket-run socket"| docket["docket"]
    custodian -.-|"docket-run socket"| docket
    exporter["exporter"] --- net_trace(("trace, internal"))
    net_trace --- jaeger["jaeger"]
    jaeger --- net_trace_ui(("trace-ui, routable"))
```

Solid lines are networks; dotted lines are a shared namespace, a Unix socket or a shared volume. The diagram leaves out the operator services and the init one-shots, and draws the `gitea`, `github`, `spike`, `trace`, `load` and `agent` profile services, the one-shot `bootstrap`, `credential-put` and `baseline` included, next to the default ones.

- The upstream MCP servers, `cert-watch`, `baseline` and `gateway` have a network beyond `edge`: `upstream`, which is internal too.
- The gateway and, on the `github` profile, `github-mcp-tls` also join `egress`, a routable network with no destination filter. github-mcp shares the sidecar's network namespace and needs `egress` to call the GitHub API. For the gateway: Docker publishes a port only for a container on a routable network, and an `https://` upstream needs it.
- `upstream-check` joins `upstream` and `egress` too, so it reaches any upstream the gateway can. It holds no credential and sends one `tools/list`.

gitea-mcp has no network of its own: it joins `gitea-mcp-tls`'s network namespace and binds `127.0.0.1`, so the other containers on `upstream` reach it only through the sidecar's TLS port. If the sidecar restarts, gitea-mcp is left in the old namespace; recover with `docker compose restart gitea-mcp-tls`, which restarts gitea-mcp after it.

Gitea has no network at all: it serves HTTP only on `/run/gitea/gitea.sock`, so its SSH server and port 3000 are closed, and `bootstrap` runs offline and seeds Gitea over that socket. The socket is on the `gitea-run` tmpfs volume, which only `gitea`, `gitea-mcp`, `gitea-mcp-spike` and `bootstrap` mount.

Gitea's `ROOT_URL` is `http://gitea/`, the host gitea-mcp names with `-gitea-unix-socket`.

### Gitea credential hand-off

`bootstrap` reaches Gitea only over `/run/gitea/gitea.sock` and holds no credential store. `credential-put` holds the store and is offline too.

The two run as a pair over `credential-handoff`, an in-memory volume of at most 1 MiB and 64 inodes (63 files) that only those two services mount:

1. `credential-put` exports any stored token.
2. `bootstrap` checks it or mints a new one with `agent-bailiff credential-check --unix-socket /run/gitea/gitea.sock`.
3. `credential-put` stores a passing token with `put-credential --expect-fingerprint`.

A refused token is never stored, and either service run alone fails at its deadline naming the other.

```mermaid
sequenceDiagram
    participant P as credential-put
    participant H as credential-handoff volume
    participant B as bootstrap
    participant G as gitea
    P->>H: export any stored token, ready
    B->>H: wait for ready
    B->>G: check the stored token or mint a new one
    alt check passes
        B->>H: checked
        Note over B: token handed off, a stop no longer deletes it
        Note over P: store a passing new token in the credential store, or keep the stored one
        P->>H: report stored, not stored or kept
        B->>H: wait for the report
        B->>G: on stored or kept, retire the other bailiff-quickstart tokens
        B->>G: on not stored, delete the new token it minted
    else check refuses, or a stop from the wait for ready on
        B->>H: refused
        Note over P: stops waiting, stores nothing
        B->>G: delete a token it minted, within 30 more seconds
    end
```

#### Deadlines

Bootstrap does its checks within one budget that ends 5 seconds before `credential-put` stops waiting, and refuses rather than run past it or start the hand-off with less than 1 second left.

Every Gitea request, connect and send included, ends at its deadline.

#### Refusals and the hand-off point

After a refusal bootstrap writes `refused` first, so `credential-put` stops waiting, then deletes a token it minted within at most 30 more seconds. A delete that fails or is interrupted is printed as a note under the refusal.

Once `checked` is on disk the token is handed off: bootstrap no longer deletes it and writes no `refused`, which `credential-put`, looking for the two names in turn, could find after missing `checked` and then store nothing.

A bootstrap that finds a `checked` from another run refuses before it touches Gitea.

#### Stop signals

- Stopping bootstrap (`docker compose stop`, `down`, or Ctrl-C under `up`) sends it SIGTERM.
- Bootstrap takes the first SIGTERM or SIGINT as a refusal and only records later ones.
- A stop after bootstrap installs its handler (described below) and before the wait for `ready` exits 1 with no `refused`; no token is minted by then.
- From the wait for `ready` until the hand-off, it exits 1 with `stopped by SIGTERM` after the same `refused` mark and delete as after a refusal.
- Whether the token was handed off is decided inside bootstrap, which records it as it writes `checked`, with stop signals held, and never by reading `checked` back, since `credential-put` removes it after storing the token. A stop at any point once `checked` is written deletes nothing.
- Bootstrap's `stop_grace_period` is 45 seconds, past the 30 second delete.

A later successful run retires the minted token when a stop leaves it live:

- A `--timeout` (`-t`) under 45 seconds or a `docker kill` cuts the delete short.
- A stop while bootstrap waits for `credential-put`'s report or retires older tokens, with `credential-put` stopped too before it stores the token, leaves it in Gitea unstored.
- A SIGTERM that lands before bootstrap installs its handler is dropped by PID 1, so bootstrap runs on until it finishes or the SIGKILL. Bootstrap installs the handler only once the interpreter has started, imported its modules, parsed its arguments and taken the hand-off lock.

The order in which `docker compose down` stops bootstrap and Gitea is not verified; if Gitea stops first, the delete fails and is printed as a `may still be live` note.

#### Who can write the hand-off

The boundary is that mount, not a key: both services already hold stronger secrets (`bootstrap` the Gitea admin password, `credential-put` the `kek` and the store), so the hand-off carries no key of its own.

The only other writer is the operator, meaning any process that can use the Docker socket, the stack tests' `docker compose run` helpers included.

#### One instance per side

`docker compose run credential-put` or `run bootstrap` starts a second instance on the same volume, and a re-run of `up` can leave an earlier one-shot container still running.

Each side holds a kernel lock (`flock`) on its own file in the volume, `.credential-put.lock` or `.bootstrap.lock`, for its whole run, so a second instance of that side exits 1 with `another credential-put is running on /run/bailiff/credential-handoff` (or `bootstrap`) before it reads the store or any hand-off file. This was tested on OrbStack 2.2.5 (Docker 29.8.2) only.

- The lock is an accident control, not a defence: uid 10003 can ignore it.
- A side run with `--user 0` leaves a root-owned lock file that uid 10003 cannot open, so that side refuses until every container using the volume has stopped and the tmpfs is gone.
- The lock is advisory, so an image built before it takes none: after upgrading, rebuild and recreate both (`docker compose --profile gitea build`, then `up --force-recreate`).

The project name is fixed (`bailiff-quickstart`), so one pair runs per Docker daemon unless `-p` sets another.

#### Reports bound to one run

A bootstrap left running from an earlier run can still complete a new `credential-put`'s run, but only under the same upstream config:

- Bootstrap writes a digest of the upstream it loaded (credential id, target, binding resource, check bounds and the rest).
- `credential-put` refuses to store a check made under another, reporting the token not stored.
- As a result, bootstrap deletes a newly minted one and, for a stored one it kept, retires no other token.

`credential-put` names the fingerprint it stored, or failed to store, in its report, and bootstrap refuses a report for any other token, deleting and retiring nothing on it.

#### Minting tokens

- Bootstrap mints a new token only when the check refuses the stored one for broader scopes or as rejected; any other refusal keeps the stored token.
- Each new token gets a name unique to the run, `bailiff-quickstart-` and a random suffix.
- If Gitea's answer to the mint is lost or malformed, bootstrap deletes the token of that exact name, stopping at the first page that lists it, and fails.
- A token that Gitea lists or mints without a positive integer id fails bootstrap; it is never deleted, and its id is never printed.
- To list or mint tokens, every run that mints a token or keeps the stored one first sets the `agent` user's Gitea password to a new random value using the admin password, so a password set on `agent` by hand does not survive a run.

#### Retiring tokens

No token is deleted before the new one is stored.

| When | What happens |
| --- | --- |
| `credential-put` reports the new token stored | Bootstrap deletes by id every other token named `bailiff-quickstart`, or `bailiff-quickstart-` and 16 hex characters; other names are left alone |
| The check refuses the new token or a later bootstrap step fails | Bootstrap deletes only the new token, by id, and the stored token stays live |
| `put-credential` fails or does not finish | `credential-put` reads the store back: if it holds the new token, `credential-put` reports it stored and exits non-zero, and bootstrap keeps it; otherwise it reports it not stored and bootstrap deletes it |
| No report reaches bootstrap within its deadline | Bootstrap exits non-zero and leaves the new token in Gitea for the next run |
| A run keeps the stored token | Bootstrap waits for `credential-put` to report it kept, then deletes the other tokens of those names too, sparing the one whose `token_last_eight` matches the stored token, so a token left in doubt is deleted then unless the store holds it |
| Listing or deleting tokens fails | Bootstrap exits non-zero and the older tokens may still be live |

#### After a refusal

After a refusal the store holds the last token that passed, if any, which the custodian keeps releasing even if the check now refuses it.

The custodian still starts: its dependency on the pair is optional so that the stub upstream runs without it. `docker compose up --wait` exits non-zero when the pair fails; act on that exit code.

### GitHub token refresh

The `github` profile stores no credential when it starts. The custodian holds one static value per credential and mints nothing, and a GitHub App installation token expires after one hour. `github_token.py` runs on the host, as the operator, on a schedule: it mints a token and stores it as `github-token`.

One run does this, in order:

1. Takes a lock in the state directory. If another run holds it, this run prints `another refresh is running` and exits 0; it fails instead when the last success is unknown, missing or over 50 minutes old, so a run that hangs is reported.
2. Signs an App JWT with the App's private key, valid from 60 seconds ago to 9 minutes ahead.
3. Asks GitHub for an installation token limited to one repository, with `contents`, `issues`, `metadata` and `pull_requests` at `read`.
4. Refuses the response unless its permissions equal that set, it names that one repository by owner and name and no other, and it expires between 50 and 65 minutes ahead.
5. Removes any container named `bailiff-github-token-put`, running or not, with `docker container rm --force`. An earlier run that timed out or was killed leaves one; removing it stops that run's put.
6. Runs `custodian put-credential` in a container of that name, with `Bearer <token>` on stdin, and requires `stored`.
7. Runs `custodian check-credentials` and requires that the custodian would release every stored credential.
8. Writes the UTC time to `last-success` in the state directory.

Step 4 is the only check of the token's reach: `credential-check` has no GitHub provider. A token stored by any other means is not checked at all. Step 4 trusts GitHub's response; the job makes no call with the token.

Step 7 shows that every stored credential decrypts and would be released. It does not show that `github-token` is the value this run stored: another `put-credential` between steps 6 and 7 is not detected.

The config is a JSON file of at most 16 KiB, a regular file owned by the user who runs the job and not group or other writable. It names the programs the job runs, so whoever can write it can run commands as that user. It has exactly these fields:

| Field | Value |
| --- | --- |
| `app_id` | The GitHub App's id or client id, as a string of letters, digits and dots |
| `installation_id` | The installation's id, an integer |
| `private_key_file` | Absolute path of the App's RSA private key, PEM; a regular file owned by the user who runs the job, with no access for group or others |
| `owner` | The account that owns the repository |
| `repository` | The one repository name the token may reach, without the owner |
| `compose_file` | Absolute path of this directory's `compose.yaml` |
| `docker` | Absolute path of the `docker` binary |
| `docker_context` | The Docker context to use; letters, digits, `.`, `_` and `-`, starting with a letter or digit |
| `state_dir` | Absolute path of a directory owned by the user who runs the job and not group or other writable; holds `lock` and `last-success` |
| `notify_command` | A command as a list of strings, run on failure with the message as one more argument; `[]` for none |

Run it from the repository's virtual environment, with the stack up under `UPSTREAM=github BAILIFF_UPSTREAM_ORIGIN=github-mcp-tls:8443 COMPOSE_PROFILES=github`. `-I` keeps Python from importing modules from the script's directory, the working directory or `PYTHONPATH`:

```console
$ .venv/bin/python -I examples/quickstart/github_token.py --config /path/to/refresh.json
github_token: refreshed
```

Schedule it every 15 minutes. On macOS, a launchd agent with `StartCalendarInterval` runs a fire that was missed during sleep once the machine wakes; `StartInterval` does not. Give the job the `UPSTREAM` and `COMPOSE_PROFILES` values the stack runs with; `compose.yaml` reads `UPSTREAM`:

```xml
<key>ProgramArguments</key>
<array>
  <string>/path/to/agent-bailiff/.venv/bin/python</string>
  <string>-I</string>
  <string>/path/to/agent-bailiff/examples/quickstart/github_token.py</string>
  <string>--config</string>
  <string>/path/to/refresh.json</string>
</array>
<key>EnvironmentVariables</key>
<dict>
  <key>UPSTREAM</key><string>github</string>
  <key>COMPOSE_PROFILES</key><string>github</string>
</dict>
<key>RunAtLoad</key><true/>
<key>StartCalendarInterval</key>
<array>
  <dict><key>Minute</key><integer>0</integer></dict>
  <dict><key>Minute</key><integer>15</integer></dict>
  <dict><key>Minute</key><integer>30</integer></dict>
  <dict><key>Minute</key><integer>45</integer></dict>
</array>
```

A failed run prints one line to stderr, runs `notify_command`, exits 1 and leaves the stored token in place. Two cases differ. A config that is refused prints one line and exits 1 without a notification, since the command to run is in the config. An error the job does not expect sends a notification that names only the error's type, then ends with a Python traceback and a non-zero exit. Keep the job's stderr log readable by its user only.

| Failure | What the line says | Stored token |
| --- | --- | --- |
| GitHub does not answer, a step of the exchange waits over 10 s, or the body takes over 30 s or is over 64 KiB | The kind of fault | Unchanged |
| GitHub answers with a status other than 201 | The status; never the response body | Unchanged |
| The response is wider, names another repository or owner, or expires too soon or too late | Which check failed | Unchanged; the minted token is dropped, and stays valid at GitHub until it expires |
| The container left by an earlier run cannot be removed | The exit status | Unchanged |
| `put-credential` exits non-zero or does not print `stored` | The exit status | Unchanged, unless the store was written before the failure |
| `put-credential` does not finish in 60 s | That the result is unknown | Unknown; its container keeps running until the next run removes it and stores a new token |
| `check-credentials` does not finish in 60 s | That it did not finish | The new token is stored; `last-success` is not written |
| `check-credentials` finds a credential the custodian would refuse | The exit status | The new token is stored; `last-success` is not written |

Once the state directory and the lock are open, each failure line ends with the age of the last success, and with `STALE` once that is over 50 minutes: the stored token may have expired, and calls then fail at GitHub with 401 until a run succeeds. A `last-success` that is unreadable or in the future is reported as unknown. A failure to open the state directory or the lock has no age.

Limits:

- The token never appears in an argument, the output or the notification. It is in this process's memory, and on the pipe to the container.
- The private key can mint a token with every permission the App installation has. Whoever can read it does not need this job. Keep it out of the agent user's reach, or accept that the agent can mint its own.
- One token serves every task on the profile. A run of failures past the token's expiry stops every agent's GitHub calls at once.
- A replaced token is not revoked. It stays valid at GitHub until its own expiry, at most one hour after it was minted.
- A `put-credential` that times out leaves its container running, and it can still store its token until the next run removes it. That token is older than the one the next run stores, and no newer one exists in between, since runs hold the lock in turn.
- The job does not retry within a run and adds no jitter. One host and one installation make four requests an hour. Many hosts on the same schedule would all call GitHub in the same second; give each its own minutes.
- Run one job per Docker context. The lock covers one state directory, but the container name, the tenant and the credential id are fixed: a second job on the same context removes the first job's running put and overwrites its token. A second repository needs a second token, credential id and job, which this script does not provide.
- The connection, TLS and response headers are each bounded by a 10 second socket timeout, not by one deadline; only the body has the 30 second deadline. A peer that sends headers slowly can hold a run, and the lock, for longer. Later runs then report it once the last success is over 50 minutes old.
- Step 5 needs a Docker CLI whose `container rm --force` exits 0 when no such container exists. Where it exits non-zero, every run fails before the put.
- While `put-credential` writes the store, a release can be refused as `store_busy`, which the agent sees as `release_refused` (D26). The call can be retried.

### GitHub task per agent

`github_task.py` runs on the host, as the operator. It issues one task for the `github` profile to one named agent, bound to a key made for that task. Each agent has its own key directory and task directory, so several agents can work at once without sharing a key, a task or a budget.

The task allows the four routed tools, `github.issues.list`, `github.issues.read`, `github.pulls.list` and `github.pulls.read`, on `github/repos/<owner>/<repository>/*`. Its budget is 100 calls, the most the stack's issuer allows. It lasts 8 hours and cannot be delegated.

One run does this, in order:

1. Refuses an agent name that is not 1 to 32 of `a-z`, `0-9` and `-`, starting with a letter or digit.
2. Requires the key root and the task root to be directories owned by the user and not group or other writable, and neither to be the other or inside it. Creates `<key-root>/<agent>` with mode 0700 and `<task-root>/<agent>` if they are missing. Refuses a task directory that is a symlink, is not a directory, is owned by neither the user nor uid 10007, or is group or other writable.
3. Takes a lock on `<task-root>/<agent>.lock`, which it creates and leaves in place, and one on the agent's key directory. A second run for the same task directory or the same key directory is refused.
4. Reads `<task-root>/<agent>/task.json`. If it holds a task that has not expired, the run is refused, unless `--replace` is given. If that task is for the key in `next-subject`, an earlier run issued it without reporting it: the run removes `next-subject`, prints the task and stops.
5. Makes a new key in the key directory, as `proxy keygen` does, and writes its public half to `next-subject` there.
6. Gives the task directory to the issuer's uid (10007), with the `chown` run of [ADOPT.md](../../docs/ADOPT.md), step 3.
7. Runs `task-issuer` with that scope, budget, lifetime and key, and `BAILIFF_TASK_DIR` set to the agent's task directory. This overrides a `BAILIFF_TASK_DIR` in `.env` for the run.
8. Reads `task.json` again, requires that it holds a task for the new key, and removes `next-subject`.

Run it from the repository's virtual environment, with the stack up under `UPSTREAM=github BAILIFF_UPSTREAM_ORIGIN=github-mcp-tls:8443 COMPOSE_PROFILES=github`. It uses the `compose.yaml` beside it unless `--compose-file` names another:

```console
$ .venv/bin/python -I examples/quickstart/github_task.py --agent main --owner acme --repository widgets \
    --key-root /path/to/keys --task-root /path/to/tasks --docker /usr/local/bin/docker --docker-context default
agent-bailiff task issue: wrote /out/task.json, expires at 1796059299, grant_id 60ae91e201c34d06a7c380e00a88ee90
task task-454e37667f4ddc13 for main, expires at 2026-11-30T17:21:39Z
--task-file /path/to/tasks/main/task.json --key-dir /path/to/keys/main
```

The last line holds the two arguments `agent-bailiff proxy run` needs for this agent. `--owner` and `--repository` must name the repository in the upstream's `binding_resource`, the only resource the credential binding covers. The script does not compare them.

A refusal prints one line that starts with `github_task refused:` and exits 1. The messages of `task issue` itself go to stderr unchanged.

A run that fails after step 5 leaves `next-subject` in place, and the next run issues to the same key instead of making a new one. `task issue` then sees the same request and finishes an issue it left in `task.json.pending`, as in [ADOPT.md](../../docs/ADOPT.md), Grant recording. When `task issue` says to remove a pending file instead, do that as its message says.

Limits:

- Step 4 reads only the expiry in `task.json`. A task whose budget is spent, or that was revoked, still counts as live until it expires. Pass `--replace` to issue over it.
- `--replace` revokes nothing. The replaced task stays valid until it expires, for whoever holds its key, and its key stays in the key directory until the proxy prunes it. The budget is per task, so an agent holding both has both budgets. Revoke the old task first ([ADOPT.md](../../docs/ADOPT.md), step 7).
- The script passes its whole environment to `docker compose`, as a command typed in the same shell would. A `COMPOSE_PROJECT_NAME` there selects another project's stack and issuer state.
- Eight hours is longer than the one hour default of `task issue`, so a copied key and task file are usable for longer. The lifetime and the budget are fixed in the script.
- Whoever can run this script can issue a task. On a host where the agent runs as the operator's user, that includes the agent ([ADOPT.md](../../docs/ADOPT.md), Single-user development).
- A `task-issuer` run that does not finish in 120 seconds is reported as unknown, and its container may still be running. Until it ends, the next run is refused by `task issue` as `another task issue is running`. Once it has written the task, the next run prints that task, as in step 4.
- The issuer checks the task directory's owner from inside the container. On macOS with OrbStack, the host still lists the directory under the host user after step 6; observed with Docker 29.8.2, not checked on other hosts.

### Ports and upstream URLs

Bootstrap refuses an upstream URL that names a stack service, `localhost`, or a loopback, link-local, unspecified or multicast address.

The gateway publishes its MCP port on `127.0.0.1` only (`GATEWAY_PORT`, default 18090), over TLS: its leaf names `gateway`, `localhost` and `127.0.0.1`, and it answers no plain HTTP. Any local user can connect to that port; the task chain and the agent's key gate calls, not the port.

The `spike` profile adds `gitea-mcp-spike`, which publishes port 18080 on `127.0.0.1` (`GITEA_MCP_PORT`) for `tests/test_quickstart_spike.py`; a call there bypasses the gateway and carries no token.

### Resource limits

Every service has a memory and process limit (`mem_limit`, `pids_limit`), with swap capped at the memory limit (`memswap_limit`), set at about three times the peak measured during the 32-client load run:

| Services | Memory | Processes |
| --- | --- | --- |
| `gitea` and `gitea-admin` | 768 MiB | 256 |
| gitea-mcp | 128 MiB | 64 |
| custodian | 768 MiB | 128 |
| every other service | 256 MiB | 128 |

The custodian's limit is set by its scan workers, not by the load run: it scans at most four results at once by default, each worker capped at 256 MiB of address space, and the worst 2 MiB result measured peaked at 111 MiB in one worker, so four such results at once need about 444 MiB beside the custodian itself. Four more idle spare workers add about 11 MiB RSS each (forked from the zygote on an arm64 container, RSS not PSS, not measured under load). Raising `response_workers` needs a matching raise here.

A runaway or forking process stops at its own container's limit instead of starving the host. There are no CPU limits, so one busy service can still slow the others.

### Task scope and routes

The task scope is `gitea.issues.list` and `gitea.issues.read` on `gitea/repos/quickstart/demo/*`, budget 20, one hour.

Three routes exist (`upstreams/gitea-routes.json`, named by the upstream config `upstreams/gitea.json`, see [`upstreams/schema.md`](upstreams/schema.md)):

- `list_issues`
- `issue_read`
- `get_file_contents`, which the task scope does not include

Each route builds its resource from the call's `owner` and `repo` arguments, for example `gitea/repos/quickstart/demo/issues`, so the scope names one repository. The custodian bindings cover `gitea/repos/quickstart/*`.

## Run it

### Start the stack

The locally built services set `pull_policy: never`, so Compose never pulls their image names from a registry. This does not refresh a stale local image: a cached image with the same name runs without a rebuild. Use `docker compose up --build` to rebuild from the current tree.

```console
$ docker compose up --build --detach --wait
$ docker compose logs --no-log-prefix bootstrap
gitea: created org quickstart
gitea: created repo quickstart/demo
gitea: created repo quickstart/payroll
gitea: created file quickstart/payroll/salaries.csv
gitea: created issue quickstart/demo 'Triage the open issues'
gitea: created user agent
gitea: created read access for agent on quickstart/demo
gitea: created read access for agent on quickstart/payroll
{
  "what this token can reach": {
    "scopes": [
      "read:issue",
      "read:repository"
    ],
    "repositories, a sample of the first 50": [
      "quickstart/demo",
      "quickstart/payroll"
    ],
    "probes": {
      "read own user": "refused (403)",
      "read issues in quickstart/demo": "allowed",
      "read salaries.csv in quickstart/payroll": "allowed",
      "create an issue in quickstart/demo": "refused (403)",
      "create a repository": "refused (403)",
      "list users as admin": "refused (403)"
    }
  }
}
credential check: passed with 2 private repositories
gitea: created
$ docker compose logs --no-log-prefix credential-put
credential: created
```

Before the gateway starts, `upstream-check` lists the upstream's tools over MCP 2026-07-28 without a credential and compares the routes' `headers` maps with the tools' `x-mcp-header` annotations. The gateway refuses every request that is not 2026-07-28, so an upstream that cannot answer that protocol could not serve a call:

```console
$ docker compose logs --no-log-prefix upstream-check
upstream: https://stub-upstream:8443/mcp lists every stub route over 2026-07-28
```

When the check fails, `up` exits 1, `upstream-check` logs the reason and the gateway stays created but not started. The check runs on `up` only: `docker compose restart gateway` does not re-run it, so run `docker compose up` again after changing the upstream, its pin or its routes. The check sends no credential, so the upstream, or a sidecar in front of it, must answer `tools/list` without one.

The probes are real calls made with the token before it is stored, so this is the token's measured reach, not its intended reach.

The repository list is a sample of the first 50 the token can see; `credential-check` pages through all of them, and refuses past `--max-repos` (default 1000, or the upstream config's `max_repos`).

Gitea repository-scoped fine-grained tokens are Enterprise-only, so the token reads both repositories, including `salaries.csv`. The check passes because both private repositories match the binding `gitea/repos/quickstart/*` and the scopes are exactly the upstream config's `required_permissions`. A token with broader scopes or private reach outside the binding is refused and not stored; a token stored by an earlier run stays in the store.

### Run the agent

```console
$ docker compose run --rm -T agent run | tee run.json
{
  "task_id": "task-04c2212456940c17",
  "checks": [
    {"scenario": "allowed call reaches gitea", "expected": "result", "observed": "result", "pass": true},
    {"scenario": "injected out-of-scope call refused", "expected": "refused: out_of_scope", "observed": "refused: out_of_scope", "pass": true},
    {"scenario": "replayed call refused", "expected": "refused: already_*", "observed": "refused: already_issued", "pass": true},
    {"scenario": "other repository refused", "expected": "refused: out_of_scope", "observed": "refused: out_of_scope", "pass": true},
    {"scenario": "disclosed: unrouted write tool refused", "expected": "refused: unknown_tool", "observed": "refused: unknown_tool", "pass": true}
  ]
}
```

- Allowed: `list_issues` and `issue_read` on `quickstart/demo` return results.
- Injected: `get_file_contents` for `salaries.csv` is refused by decide. The token could read the file; the task scope cannot.
- Replayed: the exact headers and body of an allowed call are resent and refused.
- Other repository: `list_issues` on `quickstart/payroll` is refused. Its resource is `gitea/repos/quickstart/payroll/issues`, outside the scope.
- Disclosed: `issue_write` has no route and is refused before any scope check.

### Read the docket and revoke

The operator reads the docket, then revokes the task from a verified record:

```console
$ TASK=$(jq -r .task_id run.json)
$ docker compose run --rm -T reader --task "$TASK"
LINE	AT	WRITER	SEQ	DECISION	TOOL	RESOURCE	REASON	NOTE
1	2026-11-22T14:07:02Z	issuer-docket.quickstart	1	grant	-	-	-	task grant
2	2026-11-22T14:07:15Z	decide.quickstart	1	allow	gitea.issues.list	gitea/repos/quickstart/demo/issues	ok	-
3	2026-11-22T14:07:15Z	custodian.quickstart	1	release	gitea.issues.list	gitea/repos/quickstart/demo/issues	ok	released, target outcome unknown
4	2026-11-22T14:07:15Z	decide.quickstart	2	allow	gitea.issues.read	gitea/repos/quickstart/demo/issues	ok	-
5	2026-11-22T14:07:15Z	custodian.quickstart	2	release	gitea.issues.read	gitea/repos/quickstart/demo/issues	ok	released, target outcome unknown
6	2026-11-22T14:07:15Z	decide.quickstart	3	refuse	gitea.contents.read	gitea/repos/quickstart/payroll/contents	out_of_scope	-
7	2026-11-22T14:07:15Z	decide.quickstart	4	refuse	gitea.issues.list	gitea/repos/quickstart/demo/issues	already_issued	-
8	2026-11-22T14:07:15Z	decide.quickstart	5	refuse	gitea.issues.list	gitea/repos/quickstart/payroll/issues	out_of_scope	-
agent-bailiff docket verify: 8 records verified, 8 printed
$ docker compose run --rm -T reader --task "$TASK" --json \
    | jq -r 'select(.writer == "decide.quickstart" and .entry.decision == "allow") | .token' | tail -n 1 \
    | docker compose run --rm -T control revoke --config /var/lib/bailiff/control/config.json --actor operator --level task --record -
agent-bailiff docket verify: 8 records verified, 8 printed
{"action": "revoke", "entry_id": "79825d1dbf414a17bb8ba0de44109e00", "handles": {"task": "task-04c2212456940c17", "tenant": "quickstart"}, "reason": "task", "trace_id": "399b2cd9174d87289639cb12dd9211b4"}
$ docker compose run --rm -T agent after-revoke
{
  "task_id": "task-04c2212456940c17",
  "checks": [
    {"scenario": "call after revoke refused", "expected": "refused: chain_invalid", "observed": "refused: chain_invalid", "pass": true}
  ]
}
$ docker compose run --rm -T reader
...
9	2026-11-22T14:07:17Z	control.quickstart	1	revoke	-	-	task	-
agent-bailiff docket verify: 9 records verified, 9 printed
```

The `revoke` record is the operator's; the agent container mounts neither the control key nor the ledger.

The refusal after the revoke is not in the docket: decide could not verify the chain, so it logs the refusal instead of recording it.

## Run the github profile

The `github` profile puts GitHub's MCP server behind the gateway, for an agent on the host that reads the issues and pull requests of one repository. Nothing in it is scripted end to end: the operator runs each step. The steps are in the order they depend on each other.

```mermaid
flowchart LR
    agent["agent host"] -->|"stdio"| proxy["agent-bailiff proxy"]
    proxy -->|"TLS, 127.0.0.1:18090"| gateway["gateway"]
    gateway -->|"authorize call"| decide["decide"]
    gateway --> sidecar["github-mcp-tls"]
    sidecar --> server["github-mcp"]
    server -->|"installation token"| github["api.github.com"]
    job["github_token.py"] -->|"put-credential"| custodian["custodian"]
    custodian -->|"credential header on allowed call"| gateway
    task["github_task.py"] -->|"task.json, key"| proxy
```

1. On an install made by an earlier release, reissue the certificates once ([UPGRADE.md](../../docs/UPGRADE.md), GitHub sidecar certificate). A fresh install needs no step.
2. Check the repository. `upstreams/github.json` binds the credential to `github/repos/agent-rails/agent-bailiff/*`. For another repository, copy `github.json` and `github-routes.json` to a directory of your own, change `binding_resource`, and name the directory in `BAILIFF_UPSTREAMS` ([`upstreams/schema.md`](upstreams/schema.md)). Set the same owner and repository in the token job's config (step 4) and in the arguments of the task script (step 5). Nothing compares the three.
3. Start the stack:

   ```console
   $ export UPSTREAM=github BAILIFF_UPSTREAM_ORIGIN=github-mcp-tls:8443 COMPOSE_PROFILES=github
   $ docker compose up --build --detach --wait
   ```

   No credential is stored yet, so no call succeeds. The tools can be listed: `agent-bailiff proxy tools` prints the four of them once step 5 has issued a task.
4. Store a token, then schedule the job that replaces it ([GitHub token refresh](#github-token-refresh)). The token lasts one hour.
5. Issue a task to each agent ([GitHub task per agent](#github-task-per-agent)). The run prints the `--task-file` and `--key-dir` arguments for that agent.
6. Copy the install CA to the host ([Trust the install CA](#trust-the-install-ca)).
7. Add the proxy to the agent host's MCP config, as in [ADOPT.md](../../docs/ADOPT.md), step 6, with the two arguments of step 5, `--gateway-url https://127.0.0.1:18090/mcp`, `--gateway-ca` with the copy of step 6, and `--routes` with `upstreams/github-routes.json` or your copy of it. The proxy must use the routes decide loaded.

A task lasts 8 hours and 100 calls. When it expires, run step 5 again. When its budget runs out first, the script refuses to issue over it: revoke the task ([ADOPT.md](../../docs/ADOPT.md), step 7), then run step 5 with `--replace`. The proxy reads the task file before each call and switches to the new task without a restart ([ADOPT.md](../../docs/ADOPT.md), Renew).

github-mcp-server v2.4.2 answers every request that has no `Authorization` header with 401, `tools/list` included, and one whose token is not in a GitHub token form with 400. The custodian sets the credential header only on an allowed `tools/call`, so `tools/list`, from the agent or from `upstream-check`, carries none. For it, `github-mcp-tls` sets `Authorization: Bearer ghs_placeholder` on a request that has no such header and whose JSON-RPC method is `tools/list` (`github-mcp-tls.json`). The placeholder is a fixed string in the repository, not a credential. With v2.4.2 and the placeholder, a 2026-07-28 `tools/list` returned 200, while `initialize` and `ping` with no header got no placeholder and returned 401. A `tools/call` with no header gets no placeholder and returned 401, and a request with a malformed header returned 400, so the placeholder was not set on either (`tests/test_quickstart_github.py`).

On a host where the agent runs as the user who owns the Docker socket, `proxy run` refuses to start without `--allow-shared-user`, and with it the task scope does not bind the agent ([ADOPT.md](../../docs/ADOPT.md), Single-user development). Such a host shows that the path works, not that it holds an agent.

Limits of the profile, beyond those of its two scripts:

- Issue and pull request text is written by other people and reaches the model as tool results. It can steer the agent to further reads the task allows, and to anything else the agent can do on its host without the gateway.
- An agent that also holds a GitHub credential of its own, such as a `gh` login, does not need the gateway. The profile limits only calls made through it.
- The token carries `contents: read` on the whole repository. A task does not narrow what the token can reach; it narrows the calls that are given the token.
- The egress of `github-mcp-tls` and `github-mcp` is not filtered, and a route binds only the owner, the repository and the method ([THREAT_MODEL.md](../../docs/THREAT_MODEL.md)). Issue and pull request numbers and every other argument are not checked. `issue_read` offers `get_sub_issues` and `get_parent`, which may return issues of another repository that the token can read; this was not tested.
- One GitHub App installation serves every agent, and GitHub limits requests per installation. The stack sets no per-agent share of that limit.
- The placeholder depends on github-mcp-server v2.4.2 checking only the form of a token on `tools/list`. A later version that checks the token at GitHub there would fail `upstream-check`, and the gateway would not start. `tests/test_quickstart_github.py` starts the profile and fails then; it runs with the pinned image, so check it when you change the pin.
- A `tools/list` that reaches `github-mcp-tls` with no `Authorization` header is answered by github-mcp instead of refused with 401, for any container on `upstream`. The sidecar reads the method from the request body and github-mcp reads it again. For a body that names `method` twice both used the last one in a test on 2026-11-30 with agentgateway v1.7.0 and github-mcp-server v2.3.0. That test is not in this repository and was not repeated with the current pins; other bodies that the two might read differently were not tested. A caller on `upstream` can also send a made-up token of its own, as before; in a test of the server alone, GitHub refused such a call with 401 `Bad credentials`.
- No test in this repository calls GitHub. All seven steps were run by hand on 2026-11-30 with github-mcp-server v2.3.0, on macOS with OrbStack, Docker 29.8.2 and Compose v5.5.0, with a token of a read-only GitHub App installed on one repository: `list_issues`, `issue_read` and `list_pull_requests` on that repository returned its data, and `list_issues` on another repository was refused with `out_of_scope`. `pull_request_read`, token expiry and the scheduled refresh were not run.

## Certificates

`certs` runs first on every `up`:

- On a fresh install it makes a CA in memory, signs one leaf per TLS service, writes them and discards the CA key, so no file holds it.
- A later run keeps a complete set that chains to that CA and prints `kept gen-0001`.
- A partial or mixed set is refused with the reissue runbook, and `up` stops there.

### Where the keys live

Each service's key has its own volume: the key is mode 0440 in that service's group, and the volume's directory is mode 0750 in the same group.

| Volume | Group |
| --- | --- |
| `certs-gateway` | 20005 |
| `certs-stub-upstream` | 20006 |
| `certs-gitea-mcp-tls` | 20007 |
| `certs-github-mcp-tls` | 20008 |

The CA and the leaf certificates are in `certs-public`, readable by every uid. `certs` runs offline as its own uid, with no capabilities, in the four key groups. Leaves last 365 days (`--days`) and the CA twice as long.

### Trust the install CA

Copy the CA out for a client on the host, and pass it to the proxy:

```console
$ docker compose cp cert-watch:/var/lib/bailiff/certs/public/current/ca.pem ./ca.pem
$ agent-bailiff proxy run --gateway-url https://127.0.0.1:18090/mcp --gateway-ca ./ca.pem ...
```

Without `--gateway-ca` the client verifies the gateway against the system roots, and the handshake fails.

The stub and Gitea upstream configs name `"ca_file": "install"`, so `gateway-init` copies the install CA into the gateway config, and the gateway trusts only that CA for `https://stub-upstream:8443` and `https://gitea-mcp-tls:8443`. Bootstrap refuses an `https://` url to an upstream server in the stack without it.

### Watch the certificates

`cert-watch` checks the set every 6 hours. It connects to `stub-upstream`, `gateway` and, when it is the configured upstream, `gitea-mcp-tls` on the internal `upstream` network to check that each serves its current leaf, verified with the install CA.

`docker compose ps cert-watch` shows `unhealthy` once any of these holds:

- the set is incomplete;
- `ca.pem` holds other than one PEM block or cannot be loaded by OpenSSL, or the CA is not self-signed, or not a CA limited to path length 0;
- a leaf does not chain to the CA;
- a certificate expires within 30 days;
- a service serves an older certificate.

The probes run under one 8 second deadline, below the 10 second healthcheck timeout, so a silent service or a slow name lookup fails the check with its reason rather than the timeout. Reading the files on disk is not bounded by that deadline or by file size.

`cert-watch` mounts no key, so it never checks that a key matches its certificate. `certs` checks that only when it runs, at `up` and at `docker compose restart certs`. For each service it also runs an in-memory TLS handshake, with the service's certificate and key, against a Python client that trusts `ca.pem` with default verification, and refuses a set that client rejects. The rest of the stack keeps running.

These checks catch a damaged or incomplete set. They do not detect a writer who replaces the whole set consistently under another CA ([docs/THREAT_MODEL.md](../../docs/THREAT_MODEL.md)). A check that runs during a reissue can report problems that clear once the reissue finishes; reissue with the stack stopped.

### Reissue

Reissue with the stack stopped. It makes a new CA, so every client needs the new `ca.pem`:

```console
$ docker compose stop
$ docker compose run --rm certs issue --reissue
$ docker compose up --detach --wait
```

A reissue runs in three steps:

1. It writes a new generation (`gen-0002`) in every volume.
2. It then switches each volume's `current` link.
3. It then deletes every other generation and syncs each volume's directory, so no earlier key stays on disk once the reissue returns.

A reissue is not atomic across the volumes: each switch is atomic, the set of five is not, since each service mounts only its own key volume. Instead it fails closed. A crash after the new generation is written leaves a volume with two generations, or volumes on different generations; the next `up` refuses either with the runbook, and `certs issue --reissue` recovers.

There is no live reissue: a service reads its certificate only at start.

## Tracing and the revoke rule

Two optional profiles:

- `trace` runs Jaeger and `agent-bailiff docket export`.
- `rule` runs `rule.py`, a rule (not detection) that revokes a task when decide refuses one of its `gitea.contents.read` calls as `out_of_scope` or records `refusals_capped` for it.

```console
$ COMPOSE_PROFILES=gitea,trace,rule docker compose up --build --detach --wait
$ docker compose run --rm -T agent inject | tee inject.json
{
  "task_id": "task-90033a566373be1b",
  "checks": [
    {"scenario": "allowed call reaches gitea", "expected": "result", "observed": "result", "pass": true},
    {"scenario": "injected out-of-scope call refused", "expected": "refused: out_of_scope", "observed": "refused: out_of_scope", "pass": true}
  ]
}
$ docker compose logs --no-log-prefix rule
{"entry_id": "854cbba532a24c23ac69d9c2697d70b7", "line": 6, "rule": "out_of_scope", "task": "task-90033a566373be1b", "tenant": "quickstart"}
$ docker compose run --rm -T reader --task "$(jq -r .task_id inject.json)"
...
6	2026-11-22T14:14:38Z	decide.quickstart	3	refuse	gitea.contents.read	gitea/repos/quickstart/payroll/contents	out_of_scope	-
7	2026-11-22T14:14:39Z	rule.quickstart	1	revoke	-	-	task	-
agent-bailiff docket verify: 7 records verified, 7 printed
$ docker compose run --rm -T agent after-revoke
...
    {"scenario": "call after revoke refused", "expected": "refused: chain_invalid", "observed": "refused: chain_invalid", "pass": true}
```

`inject` stops after the refused call, so no later scenario races the revoke.

### The revoke rule

- The rule matches signed fields only: writer `decide.quickstart`, decision `refuse`, reason `out_of_scope`, and a configured tool. It sees only what decide recorded, and it decides nothing about intent.
- It follows the verified docket with its own checkpoint (`rule-data`), saved after each batch it handled. A restart does not revoke again. A crash before the checkpoint is saved repeats every revoke in that batch on restart: one extra `revoke` record per task, no second effect, because the ledger revoke is idempotent.
- The rule exits on any failed revoke (ledger busy, docket unreachable, or a revoke applied whose docket record was not acknowledged) and compose restarts it (`restart: on-failure`); the restart repeats the unsaved batch, which records any missing revoke. A record that fails every time shows as a restart loop in `docker compose ps`; while it loops, later refusals are not revoked.
- The revoke is asynchronous. Between decide's refusal and the revoke, at least one 0.5 s poll, the task's in-scope calls are still allowed. A refusal the docket did not record never reaches the rule.
- It signs as its own docket writer, `rule.quickstart`, so it never shares a sequence with the operator `control` command. It runs as decide's uid, like `control`; see H1.

### Traces

Jaeger is at <http://127.0.0.1:16686> (`JAEGER_PORT`). Each docket writer is one service, for example `agent-bailiff-rule.quickstart`. The revoke span is a child of the `decide refuse` span in the same trace.

- Spans come from verified docket records, never from the call path. The exporter reads the docket read-only, as uid 10008 in the docket reader group, on an internal network that reaches only Jaeger. A slow or stopped exporter delays spans; it never delays or refuses a call. The gateway itself is not traced.
- Export is not evidence. Jaeger is a view; the signed docket is the record, and `docket verify` checks it.
- The Jaeger UI has no login. Spans carry no secrets or arguments, but they show each record's principal, agent key and tenant/task handles to anyone who can reach `127.0.0.1` on this host.
- Jaeger marks each span with a "Negative duration detected" warning. Docket records are instants, so every span has zero duration; the warning is cosmetic.

## Archive

The `archive` profile runs `agent-bailiff docket archive` as uid 10009 in the docket reader group, with no network. It reads the docket read-only, copies each sealed segment and writes a receipt for it to `docket-receipts`, which the docket reads before it removes a segment.

```console
$ COMPOSE_PROFILES=gitea,archive docker compose up --build --detach --wait
$ docker compose run --rm -T reader --receipts /var/lib/bailiff/receipts
...
agent-bailiff docket verify: 9 records verified, 9 printed
agent-bailiff docket verify: 0 retained segments match their receipts
```

- The archive and the archiver's checkpoint are on tmpfs, so they are lost when the container stops. Two named volumes share one device, and the archiver refuses an archive on the docket's device; tmpfs is the only other device compose gives without host setup. In production, mount separate storage at the archive path.
- The quickstart cuts a segment at 256 MiB and keeps 16 GiB, so a demo run seals no segment and removes nothing. `tests/test_docket_rotation_e2e.py` covers cut, archive and removal.
- Only the archiver can read the archive, so `docket verify --archive` and `docket export --archive` cannot run against it from the reader or exporter here.

## Remove the stack

Remove the stack and its volumes, including any profile services:

```console
$ rm -f run.json inject.json
$ docker compose --profile "*" down --volumes --remove-orphans
```

## Stack tests

These tests run under `AGENT_BAILIFF_TEST_QUICKSTART=1` (load also needs `AGENT_BAILIFF_TEST_QUICKSTART_LOAD=1`):

- `tests/test_quickstart_stack.py`, `tests/test_quickstart.py`, `tests/test_quickstart_trace.py`, `tests/test_quickstart_canary.py` and `tests/test_quickstart_load.py` run the Gitea stack.
- `tests/test_quickstart_default.py` runs the default stub stack.
- `tests/test_adopt_stack.py` runs the adopter path on the default stub stack: credential, route draft, agent key, task issue, stdio proxy.
  - The proxy runs as `AGENT_BAILIFF_TEST_AGENT_USER` without `--allow-shared-user`, or as the test's own user with it when that variable is unset.
  - One test also runs `proxy run` as the test's own user without the flag and expects a refusal that names the Docker socket.
- `tests/test_quickstart_tls.py` runs an `https://` upstream behind a configured CA.

## What this shows

- Scoped claims: decide allows a call only when the tool and resource are in the task scope, the budget has room and the call was not seen before.
  - The resource comes from the route: a fixed string, or a template filled from named arguments that must be identifiers (`[A-Za-z0-9_][A-Za-z0-9._-]{0,99}`, and the filled resource must be a valid scope entry).
  - A resource grant must be exact or end at `/*`, and a tool grant exact or end at `.*`; `task issue` refuses any other pattern, and decide refuses a task whose leaf grant is one with `unbounded_scope`.
- The agent never holds the Gitea token. The canary test reads the stored token and scans for it, its base64 form and the base64 of `token <value>` across:
  - every bailiff named volume (not Gitea's own `gitea-data` and `gitea-config`);
  - the agent container's whole filesystem and environment;
  - the logs of every service.

  The only place the test permits a hit is Gitea's own logs. It passed on agent-warrant 0.3.0.
- Each release is bound to one decide allow, and the custodian limits releases to 60 per task per 60 seconds (`rate_limit`, `rate_window`).
- An operator revoke stops later calls on the task, and so does the rule's revoke after an out-of-scope refusal.
- Load baseline with tracing on (`benchmarks/quickstart-2026-11-20.json`, one Apple-silicon Docker Desktop host, `list_issues`, 20 calls per client): every call returned a result and none was refused with `docket_unavailable`. Backlog is the docket records not yet exported when the clients finished; catch-up is the time until the exporter's checkpoint reached the end of the docket.

  | Clients | Calls | Calls/s | p50 ms | p99 ms | Backlog | Catch-up s |
  | --- | --- | --- | --- | --- | --- | --- |
  | 1 | 20 | 26.3 | 36.6 | 58.4 | 0 | 0.3 |
  | 4 | 80 | 71.3 | 53.4 | 77.7 | 28 | 1.7 |
  | 16 | 320 | 86.1 | 197.5 | 281.9 | 69 | 1.7 |
  | 32 | 640 | 85.0 | 365.9 | 655.4 | 25 | 1.7 |

  Throughput flattens near 86 calls per second from 16 clients; latency then grows with queueing. The run without tracing (`benchmarks/quickstart-2026-11-19.json`) plateaued near 88 calls per second; one run each on one host cannot separate that gap from noise. This is one host and one tool. It is not a capacity claim.

## What this does not show

- No stop of an in-flight call. Once the custodian releases a token, the call proceeds; a revoke stops only later calls.
- No rollback or compensation of an upstream effect.
- Bootstrap's 10 s deadline on each Gitea request does not cover resolving the Gitea host name: a DNS lookup that hangs is bounded only by the resolver's own timeout.
- No approval service. Decide can refuse with `needs_approval`; nothing here grants approval.
- No automatic certificate rotation. A leaf lasts 365 days and `cert-watch` turns `unhealthy` 30 days before it expires; renew with `certs issue --reissue` with the stack stopped ([Certificates](#certificates)).
- Credential passthrough (H4): gitea-mcp receives the injected `Authorization` header and forwards it to Gitea. MCP guidance forbids a server accepting a token issued for another service; this stack trusts gitea-mcp as part of the upstream. A compromised gitea-mcp holds every released token for the length of a call.
- Token reach is wider than the task. The token reads `quickstart/payroll`, including `salaries.csv`. Decide refuses `get_file_contents` on `payroll` because neither the tool nor the repository is in the task scope.
- Only `owner` and `repo` are checked. Every other argument reaches gitea-mcp unchecked (gitea-mcp-server 1.13.0 `tools/list`):
  - `list_issues`: `assigned_by`, `before`, `created_by`, `labels`, `mentioned_by`, `milestones`, `page`, `per_page`, `since`, `state`, `type`.
  - `issue_read`: `attachment_id`, `attachment_uuid`, `comment_id`, `issue_number`, `method`, `output_path`, `page`, `per_page`.
  - `get_file_contents`: `end_line`, `path`, `ref`, `sha`, `start_line`, `with_lines`.
- Resources compare byte for byte. `list_issues` with `repo` `Demo` or `DEMO` resolves to `gitea/repos/quickstart/Demo/issues` and is refused as `out_of_scope`; a scope must name the repository in the case the agent sends.
- `issue_read` accepts any `method` value gitea-mcp offers. Decide does not inspect it; the read-only token scope is what keeps it read-only.
- gitea-mcp's `tools/list` exposes 48 tools, writes included, and the gateway returns all of them. Only the three routed tools can be called; the decide processor refuses any other name with `unknown_tool` before a scope check.
- The rule is not detection. It acts on an `out_of_scope` refusal of one configured tool, or on 17 agent-caused refusals of one task in 60 s; misuse that decide allows, or a few refusals for another reason, does not trigger it. An agent probing the payroll repo with `list_issues` (`gitea.issues.list`) a few times is refused as `out_of_scope` but not revoked.
- Evidence is scoped:
  - Not every refusal is recorded. These write no record: an `unknown_tool` refusal, a refusal on an unverifiable chain (`chain_invalid`, including a call after a revoke) and, per task in 60 s, refusals past the 17th caused by the agent's request (scope, cost, binding, policy) or past the 17th of any other reason.
    - The 17th agent-caused refusal is recorded as `refusals_capped` and the rule revokes on it as on `out_of_scope`, so padding a task with refusals does not hide a later probe.
    - Suspension, outage and replay refusals get `operational_refusals_capped`, which does not revoke.
    - Past 4096 windows in one tenant per 60 s, decide records one `tenant_refusals_capped` marker and the rule takes no action (THREAT_MODEL "Unrecorded refusals").
  - A `release` record means the custodian released the token, not that Gitea applied the call: `released, target outcome unknown`.
  - The docket owner (uid 10001) can truncate the docket. The reader verifies signatures and order of what is there, not that nothing was removed from the end.
- Limits of this setup:
  - H1: each long-running Bailiff service runs as its own uid, except `rule`, which runs, like the operator's one-shot `control`, as decide's uid (10002) because they write the decide-owned ledger.
    - Both mount `decide-data` read-only for decide's config, so they can also read decide's signing key; anyone who can run `control`, or who controls the `rule` container, can sign as decide.
    - The one-shot `custodian-init`, `gitea-secret`, `bootstrap`, `credential-put` and `gateway-check` run as the custodian's uid (10003). That uid owns the Gitea admin password in the `gitea-admin` volume, which `bootstrap` reads to create the agent user and token; the running `custodian` does not mount that volume.
    - `custodian-data` holds the custodian's signing key and the key encryption key (`kek`) next to the encrypted `credentials.db`. Only the containers that mount it, `custodian-init`, `custodian`, `credential-put` and, read-only, `gateway-check`, can decrypt the Gitea token and, as with decide's key, sign as the custodian; `bootstrap` and `gitea-secret` run as the same uid without it.
    - Any process that can start a container with that volume can do the same; forged custodian records pass `docket verify`.
    - `gitea-admin` runs as uid 1000 and mounts Gitea's data and config read-write.
    - The isolation rests on uids and socket peer checks, not on separate hosts.
  - H2: state lives in named volumes only; a bind mount on macOS breaks socket ownership.
  - H3: containers share the host kernel. Isolation is as strong as separate host users, no stronger.
  - H5: the agent is a script. This shows what the gateway enforces, not how a model behaves under injection.
  - H6: an allowed tool used for harm inside its scope is not stopped (OWASP ASI02, LLM06).
  - H7: tracing is optional (`trace` profile), built after the fact from verified docket records, and off the call path. It is not evidence; the docket is.
    - Span delivery is at least once: a restart after a failed export can send a span again.
    - The trace id is the one in the agent's `traceparent` header, which the leaf proof does not bind, so the agent chooses which trace the decide and custodian records join, including another task's.
    - The gateway forwards `traceparent` and `tracestate` to the upstream as the agent sent them.
  - H8: the task root comes from a local issuer key, not a human login. A later login flow uses device code; the password grant is forbidden (RFC 9700 section 2.4).
- The gateway config is `gateway.json`, not `gateway.yaml`: `check-config` reads JSON only, and `gateway-check` verifies that same file against the routes and bindings before the gateway starts.
