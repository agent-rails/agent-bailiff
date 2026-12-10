# Changelog

Notable changes. This project follows [Semantic Versioning](https://semver.org). While on `0.x`, minor versions may include breaking changes.

## [Unreleased]

### Added

- `docket tasks --ledger PATH --ledger-uid UID --ledger-group GID` reads decide's ledger read-only after the docket scan and adds its revocation state to each row. A task whose docket STATE and ledger state differ is flagged `mismatch` and the command exits 5, so a revocation a control key recorded without changing the ledger no longer reads as revoked. See [docs/DOCKET.md](docs/DOCKET.md).

### Fixed

- Webhook audit: one deadline now covers the whole audit, not only the access reviews. The live-object, Pod, EndpointSlice, node and binding requests count against it, each request's socket timeout is the time left (at most 10 s), and a retry whose wait would reach the deadline fails the audit at once. Before, those requests had no deadline, and a 30 s `Retry-After` on every attempt held one of them for about 150 s. Node and role binding lists stop after 200 pages and report a finding, so a `continue` token that never ends no longer loops forever. The deadline never passes the audit token's `exp` less 5 s, so a token with 5 s or less left fails the audit before any request ([#251](https://github.com/agent-rails/agent-bailiff/issues/251)).
- Webhook audit: a node, cluster role binding or role binding list it cannot read in full (a failed request, a malformed page, or a `continue` token after 200 pages) now stops the audit before any access review, with an `AuditIncomplete` error that names the list. Before, it was reported as a finding and the access reviews ran on the partial list, missing the nodes and groups it left out. A failed access review is raised as `AuditIncomplete` too, quoting the failure, instead of the bare `RuntimeError`.
- `agent-bailiff-webhook audit` reads the host clock to a fraction of a second when it sets the token deadline (exp less 5 s), so the deadline no longer runs up to 1 s past it. RELEASE_WEBHOOK.md states the clock-skew assumption and the 595 s ceiling on a whole audit.
- `agent-bailiff-webhook audit` deadline is now a hard bound: every response read checks it, so an API server that trickles a response one byte at a time can no longer hold a request, or the process exit, past `--deadline`. `PooledTransport.request` takes an optional absolute monotonic `deadline` and raises `DeadlinePassed` when it passes; without one it behaves as before. With a deadline, a response the server closes the connection after is still read whole, and a reconnect after a stale kept-alive connection gets only the time left.
- `agent-bailiff-webhook audit` treats a response that is not JSON as an incomplete audit (exit 2) instead of a traceback. Its errors no longer quote a list's `continue` token, and it replaces its own token with `[redacted]` in every finding and error, so an API server that echoes the token cannot get it printed.
- `agent-bailiff-webhook audit` exits 2 with one line on stderr when the audit does not finish (it passed its deadline, could not read a list in full, or an access review failed), instead of a traceback and exit 1. Exit 1 now means findings only, so a script can tell findings from no verdict.
- Quickstart certificates: `examples/quickstart/issue_certs.py check` reports every problem it finds. A fault in one leaf's certificate or key, or a probe that cannot start, no longer hides the other problems, and a key with an unknown algorithm is reported instead of raising.
- `check` and the `issue` keep path report a `ca.pem` that holds other than one PEM block or that OpenSSL cannot load, and a CA that is not self-signed, has an unreadable public key or extensions, or is not a CA limited to path length 0.
- Under `check --keys`, and when `issue` keeps a set, each service completes an in-memory TLS handshake with its own certificate and key against a Python client that trusts `ca.pem` with default verification. A set that client rejects is reported. agentgateway verifies with its own TLS stack, which this handshake does not exercise.
- Effector: a refused outcome after an attempt (suspension, an expired token at send time, or a Kubernetes 4xx) whose docket entry is not confirmed now logs an `effector_refusal_unrecorded` event with its op_id, tenant, task and reason, as a `refuse` entry already did.
- Effector drift check: it checks the effector and audit tokens' `exp` by the host's clock before each request and fails instead of sending an expired token, so the RBAC gate closes at the first check after `exp`. It reads the token again before each throttle retry, so a token rotated during a backoff is the one sent.
- `agent-bailiff-webhook audit`: it refuses a token without `iat` and `exp` claims and fails before any request that would carry an expired token. A token or manifest the audit cannot start with is reported as a usage error, exit code 2, instead of a traceback.
- A service account token whose payload is nested past the JSON decoder's recursion limit is refused as unreadable instead of raising `RecursionError`.
- Scan workers: a call result has one 5 s deadline that covers the wait for an idle worker, any replacement start and the scan. Before, a result could wait 5 s for a worker and then get another 5 s, about 10 s in all, the gateway's processor timeout. A worker that becomes free only after a result's deadline goes back unused instead of being killed. A result left with under 300 ms when it takes an empty slot is refused without starting a worker, instead of starting one and killing it at the deadline. docs/AGENTGATEWAY.md now gives the scan workers' worst-case start time, `response_workers` x 2 s.

### Changed

- Breaking: gateway check-config refuses an `mcp.targets` entry whose name is not a gateway-bound service, and refuses `config.tracing` and `config.metrics` outright. Before, only the services the routes name had their transport checked, so an extra plaintext target to a remote host or a stdio target running a shell passed, and a tracing block with an external `otlpEndpoint`, custom `headers` and a `randomSampling` CEL expression over `request.headers.authorization` passed. No shipped config sets either block; remove them, and any extra target, before upgrading ([#290](https://github.com/agent-rails/agent-bailiff/issues/290)).
- Breaking: gateway check-config requires `frontendPolicies.accessLog.remove` to include `agentgateway.session`. The pinned agentgateway v1.8.1 logs that field from a header the agent sets, such as `x-claude-code-session-id`, so without the removal an agent can write a forged session ID of its choosing into the access log. In the tests, a value made only of `[A-Za-z0-9_-]` characters was logged verbatim and a value with a space, a double quote, `=` or a tab dropped the field, so it cannot write arbitrary text; other characters were not tested. The quickstart template and `examples/live-run` already remove it. Add `"agentgateway.session"` to `accessLog.remove` in your `gateway.json` before upgrading.
- agentgateway moves from v1.7.0 to v1.8.1 everywhere: `fetch_gateway.sh` and its sha256 pins, the quickstart and live-run images, the e2e tests and the docs ([#222](https://github.com/agent-rails/agent-bailiff/pull/222) moved only the quickstart images). The ExtMcp proto is unchanged. v1.8.1 now routes `tasks/*`, `skills/list`, `skills/get` and `resources/directory/read` to decide, which refuses them with `method_refused`, and adds `agentgateway.session` to the access line, which the quickstart template and `examples/live-run` now remove. The bundled libzstd is still 1.5.7 without the CVE-2026-124851 fix.
- Breaking: `agent-bailiff-webhook audit --review-deadline` is now `--deadline`, and `WebhookAudit(review_deadline=)` is now `deadline=`, because the deadline covers the whole audit. The default stays 300 s.
- The 0.1.0 known limit planned to pin the CA fingerprint outside the writable certificate tree. That pin is dropped. Only the `certs` service mounts the trees writable; anyone else who can write them (host root, the docker group) can write a pin as well, so a pin keeps out no writer. The checks above detect accidental damage, not a hostile writer; see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## [0.1.0] - 2026-12-07

First release on PyPI. Pre-release: interfaces and wire formats may change, and it is not ready for production use.

### Components

- decide, custodian, docket and control, the agentgateway `ExtMcp` processors and `check-config`, the Kubernetes effector and the release-verifying admission webhook, as described in the [README](https://github.com/agent-rails/agent-bailiff/blob/v0.1.0/README.md).
- Install with `uv tool install agent-bailiff==0.1.0`; see [docs/ADOPT.md](https://github.com/agent-rails/agent-bailiff/blob/v0.1.0/docs/ADOPT.md).

### Known limits

- Quickstart certificates: `examples/quickstart/issue_certs.py check` trusts the CA at `public/current/ca.pem` in the tree it checks. Whoever can write that tree can replace the whole set with one under their own CA, and `check --keys` passes it and `issue` keeps it. The CA's self-signature and profile are not checked either. A fix that pins the CA fingerprint outside the writable tree is planned for 0.1.x.
- The rest are listed under "What it does not protect" in the README and in [docs/THREAT_MODEL.md](https://github.com/agent-rails/agent-bailiff/blob/v0.1.0/docs/THREAT_MODEL.md).
