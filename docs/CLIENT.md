# Agent-side client (contract v2)

`agent_bailiff.client.BailiffClient` signs and sends an agent's `tools/call` through agentgateway. It holds the agent's key and chain, never a service credential. It imports neither the gateway adapter, gRPC nor protobuf.

```python
from agent_bailiff.client import BailiffClient, Holder

client = BailiffClient(url, Holder(task_root, links, agent_key, decider_id), routes)
outcome = client.call("gitea", "get_me", {})
```

## Request contract

- Gateway url: `https` to any host, or `http` only to `127.0.0.1` or `[::1]`. The client raises `ValueError` for any other `http` host and for a url with a non-ASCII character, user info, a query, a fragment, whitespace, a control character, a backslash, or an empty, zero or out-of-range port. The stdio proxy applies the same check at startup. A service name such as `gateway` is refused over `http`: an absent name falls through to the host resolver, so the name does not fix the peer. `localhost` is refused over `http` too, since the client resolves it after the check.
- `cafile`: a CA file the gateway's certificate must chain to, used instead of the system roots. `proxy tools` and `proxy run` take it as `--gateway-ca`. It needs an `https` url, and a missing or unreadable file raises at construction. A certificate it does not verify, such as one from another CA, for another name or expired, raises `ssl.SSLCertVerificationError` on the first request, before any proof header is sent, and is not retried. The quickstart gateway serves TLS with its install CA; copy `ca.pem` out with `docker compose cp` (see the quickstart README, Certificates).
- Routes are the same `agent_bailiff.routes.ToolRoutes` the gateway adapter reads. `prepare(service, name, arguments)` maps the call to its scope `tool` and `resource`, and raises `ValueError` before signing for an unrouted tool, or for arguments the route refuses: outside the schema of a catalog route, or schema arguments of a route document that are missing or not identifiers.
- A route document (`ToolRoutes.from_document`) lists routes with exactly `service`, `name`, `tool` and `resource`, and optionally `schema` and `headers`. `schema` is a list of `{"name": ..., "kind": "identifier"}` items naming each `{placeholder}` in `resource` once; each placeholder must be a whole `/`-separated segment. An identifier is `[A-Za-z0-9_][A-Za-z0-9._-]{0,99}`, so it cannot be `.`, `..` or contain `/`, and the filled resource must be a valid scope entry (at most 128 characters). The client raises `ValueError` for a call that fails these checks; the gateway refuses it with `malformed_request`. Only schema arguments are checked; any other argument passes to the upstream unchecked. `headers` maps schema arguments to header names (`[A-Za-z0-9-]{1,64}`, each once ignoring case); the custodian sets `mcp-param-<header>` from those arguments on a released call, and the client sends none of them. A document route cannot route a `k8s.*` tool; those come from the effector catalog, whose routes refuse any argument outside their schema.

  ```json
  {"service": "gitea", "name": "list_issues", "tool": "gitea.issues.list",
   "resource": "gitea/repos/{owner}/{repo}/issues",
   "schema": [{"name": "owner", "kind": "identifier"}, {"name": "repo", "kind": "identifier"}]}
  ```

- A scope is `{"permissions": [{"tools": [...], "resources": [...], "max_cost_per_call": n}, ...]}`. A call needs one permission that covers both its tool and its resource, with its cost at most that permission's cap; tools and resources from different permissions do not combine (D21).
- Scope resource grants must be exact or end at `/*`, and tool grants exact or end at `.*`. Decide refuses a call whose root or any link scope holds any other pattern, such as `gitea/repos/acme-*` or `gitea.issues_*`, with `unbounded_scope`, even when the leaf is exact; the custodian refuses such a chain on release, `task issue` refuses such a scope, and the custodian refuses to load a binding with such a resource. `/*` covers every resource below that segment; resources compare byte for byte, so `Demo` is not `demo`. `.*` is a string prefix, not a segment: `x.*` covers every valid tool id after `x.`, including `x.a_b`, `x.a/b`, `x.a-b`, `x.a:b` and `x.a.b`.
- Nonce: 16 random bytes, hex. Each `prepare` makes a new nonce, so each prepared call is a new operation.
- Leaf proof: signed by the holder key over the last record in the chain, with `audience` set to the decider id, `iat` from the client clock, and `request_digest` = `request_digest(tool, resource, arguments, nonce)` (`agent_bailiff/decide/identity.py`).
- Headers: `mcp-protocol-version: 2026-07-28`, `mcp-method: tools/call`, `mcp-name` set to the tool name, `x-bailiff-task-root`, `x-bailiff-leaf-proof`, `x-bailiff-nonce`, `traceparent`, and `x-bailiff-links` (comma-joined) when the holder is a delegate.
- `traceparent`: W3C version `00`, generated with random non-zero trace and parent ids, or supplied by the caller and validated. The gateway adapter treats an all-zero id as absent.
- Body: one JSON-RPC `tools/call` request, compact JSON with sorted keys. `params._meta` carries `io.modelcontextprotocol/protocolVersion` (`2026-07-28`), `io.modelcontextprotocol/clientCapabilities` (`{}`) and `io.modelcontextprotocol/clientInfo` (`agent-bailiff-client`, version `1`).
- `Holder` rejects a key that is not the subject of the last record in the chain.
- Golden vectors: `tests/vectors/client-v2.json` (root holder and delegated holder). `tests/test_client.py` checks that the client produces them and that the gateway adapter reads them back to the same tool, resource, arguments, links, trace id and request digest.

## Delegating to a sub-agent

```python
links = client.delegate(sub_agent_key.public_key(), scope=scope, budget=10, ttl=600)
sub_agent = BailiffClient(url, Holder(task_root, links, sub_agent_key, decider_id), routes)
```

- `delegate` signs the next chain link with the holder key, at the client clock, naming the sub-agent's public key as subject. It returns the holder's links plus the new one. `Holder.delegate(..., now=)` does the same without a client.
- The sub-agent's private key never reaches the parent: only its public key goes in. Pass the returned links to the sub-agent; they are public, signed records.
- `scope` is a v2 scope. It narrows the holder's when each of its permissions sits inside one of the holder's permissions: tools and resources covered by that one permission, and a `max_cost_per_call` no higher. A permission drawing tools from one holder permission and resources from another does not narrow. `delegate` refuses, with `ValueError`, a scope that does not narrow the holder's, a budget above the holder's, a depth past the root's `max_depth`, a non-positive `ttl`, or a holder record not valid now. Expiry is clamped to the holder's. These are local link-construction checks (`agent_warrant.chain.delegate`), the same rules decide applies to scope, budget, depth and expiry. Decide independently verifies the whole chain on every call: root trust, every link's signature, the possession proof and revocation.
- Calls from the sub-agent are checked against the narrowed link. A call outside it is refused (`out_of_scope`), and its docket entries carry the sub-agent key and the `link` handle. Pass a signed docket record of a verified sub-agent call to `control revoke --level link` to revoke that link; the holder's own calls go on. A call refused as `chain_invalid` has no verified sub-agent, so its record carries no link handle.
- `issued_at` comes from the client clock. Decide refuses a link issued more than 5 s (`CLOCK_SKEW_SECONDS`) ahead of its own clock, so keep the client clock within that of decide's.
- Every link travels in one request header, about 690 characters per link with a one-permission scope; a larger scope makes each link larger. One link passed through agentgateway v1.7.0 and v1.8.1 in the Kubernetes live run ([results](../examples/live-run/README.md#delegation), 2026-12-09). Depth 2 and above was not tested through the gateway, and proxy header limits on the path were not checked.

## Protocol

- MCP Streamable HTTP at protocol `2026-07-28`, which has no `initialize` and no session. The client sends no `initialize`, `notifications/initialized` or `Mcp-Session-Id`. Every request is a POST carrying `mcp-protocol-version: 2026-07-28`, an `mcp-method` header naming its method and the `_meta` keys above; a `tools/call` also carries `mcp-name`.
- A gateway running a checked config answers a request without exactly one `mcp-protocol-version: 2026-07-28` header with 403 before decide or the upstream sees it (see [AGENTGATEWAY.md](AGENTGATEWAY.md#mcp-protocol-version)). An older client therefore cannot reach the upstream through it.
- If `tools/list` gets JSON-RPC error `-32022` (unsupported protocol version), `GatewayError` names the versions the error's `data.supported` lists. A `tools/call` answered that way is `OutcomeUnknown`: `http_<status>` on a non-200 status, `jsonrpc_error_-32022` on 200. A gateway running a checked config drops `data` from every JSON-RPC error and answers 503 to an upstream non-200 (D35), so through it the message cannot name the versions.
- `tools/list` retries up to 3 attempts with full-jitter backoff (0.2 s base, 2 s cap) on a transport error or HTTP 429, 502, 503 or 504. It follows `nextCursor` for at most 10 pages and 4 MiB in total, and raises `GatewayError` on a repeated or empty cursor, a duplicate tool name or a page without a tool list. `tools/call` is never retried; a transport failure on it is `OutcomeUnknown("transport: <error type>")`.
- One keep-alive connection. A client is used only by the thread that created it.

## Outcomes of `send` and `call`

| Outcome | Meaning |
| --- | --- |
| `Result(result)` | The upstream answered. `is_error` is the MCP tool-error flag. Where the upstream echoed the released credential, the result holds `[redacted by agent-bailiff]` instead. |
| `Refused(reason)` | The gateway refused the call (`REFUSAL_REASONS`) and did not forward it upstream. |
| `NeedsApproval()` | The gateway refused the call with `needs_approval`: the policy requires a human. The call was not forwarded upstream. |
| `OutcomeUnknown(detail)` | Timeout, dropped connection, oversized or non-UTF-8 response, response id not matching the request, non-200 status (a checked gateway answers 503 for any upstream non-200), JSON-RPC error (including an upstream answer the refusal guard rejected and a result the redactor refused with a `response_*` reason) or a result whose `resultType` is `input_required` or unknown. The credential may have been released and the target may have acted. |

- A result without `resultType` counts as `complete`. The 2026-07-28 schema (`schema.ts` lines 229-232, `Result.resultType`) requires servers that implement it to send the field, and requires clients to treat its absence as `complete` for servers that implement an earlier version. The client follows the client rule. `agent-bailiff routes probe` holds the upstream to the server rule, but only for `tools/list` pages and only when the probe runs (by an operator before deploy, or by the quickstart before the gateway starts): it fails a listing page without `resultType: "complete"`. The client still accepts a `tools/call` result without `resultType`, from any upstream.
- `Refused` and `NeedsApproval` carry `action` and `retryable`, fixed per reason by `refusal_action`, so an agent knows what to do next without parsing the reason:
  - `retry_later` (`retryable` true): `docket_unavailable`, `ledger_unavailable`, `internal_error`. A component was unavailable and the gateway did not forward the call; a later call may pass. Budget for the refused attempt may already be spent: decide refuses with `docket_unavailable` after it reserved and issued the operation, and its `ledger_unavailable` does not say how far the reservation got. A retry is a new operation with a new nonce and spends budget again, so bound retries and back off.
  - `ask_user`: `needs_approval`, `suspended`. A human has to act before the task can go on. `suspended` means an operator suspended the gateway; the user may not be able to resume it, so the agent stops and does not retry until it is resumed.
  - `stop`: every other reason, `unbounded_scope` included: the task's scope must be reissued. The gateway did not forward the call. The reason does not say whether a later call could pass: `already_*` means this nonce was already used, and `release_refused` covers every custodian refusal, a custodian ledger outage included, after decide issued the operation. The agent does not retry it or reach the same effect another way, and reports to the user.
  The action comes from the reason alone. It does not say which scope, binding or policy rule refused the call.
- An effector behind the gateway answers with a `Result` whose `is_error` is true. If its only content is one text item starting with `effector_`, `Result.effector_error` gives that reason and `effector_error_action(reason)` the action. These reasons are disjoint from `REFUSAL_REASONS` and pass the refusal guard. The effector may have claimed the release, so a retry is a new call that spends budget again:
  - `retry_later`: `effector_busy`, `effector_docket_unavailable`, `effector_rbac_unverified`, `effector_restart_unverified`, `effector_webhook_unverified`, `effector_token_expired`, `effector_token_unusable`, `effector_token_unchecked`, `effector_kubernetes_429`. Kubernetes did not act on the call. `effector_token_expired` and `effector_token_unusable` last until the operator's minter installs a fresh token, `effector_token_unchecked` until the operator fixes the effector host, and each retry spends budget, so back off.
  - `ask_user`: `effector_suspended`.
  - `stop`: every other reason, including one the client does not know. `effector_outcome_unknown` means Kubernetes may have acted; treat it like `OutcomeUnknown`. `effector_request_unsent` means the effector could not build the request, sent nothing and used the release; it is an effector defect, so report it rather than retry.
- On managed clusters the effector serves the `kubernetes-read` catalog, so `tools/list` offers no write tools and `effector_restart_unverified` and `effector_webhook_unverified` do not occur. The effector's tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) are hints; decide and the effector enforce what a call may do. `read_pod_log` returns untrusted text.
- A gateway refusal is an HTTP 200 tool error whose only content is one text item equal to the reason. An upstream cannot deliver that shape to the client through a gateway running a checked config: check-config requires a response-phase refusal guard on `tools/call` that turns any upstream tool error whose only content is a bailiff reason into a JSON-RPC error, which the client classifies as `OutcomeUnknown`. Gateway refusals never reach a response-phase processor.
- `OutcomeUnknown` from a JSON-RPC error carries only the error code (`jsonrpc_error_<code>`), never the error text, and event-stream messages for other ids are dropped. Neither passes the gateway's echo redaction. A gateway running a checked config already withholds both (D35); the client does it too, for a gateway that does not.
- The classification relies on the gateway running a config that passed check-config. A client pointed at a gateway without the guard cannot tell an upstream's text from a refusal.
- A non-200 status after the gateway forwarded the call, such as an upstream rejecting the released credential, is `OutcomeUnknown`.
- An `OutcomeUnknown` from a `response_*` refusal means the upstream ran the call and may have acted; only its result was withheld. The custodian tries to record the refusal in the docket; some cases are only logged (see AGENTGATEWAY.md). Reconcile against the target before going on, and do not retry a call that is not idempotent.
- After `OutcomeUnknown`, do not assume the call failed. Preparing the call again is a new operation with a new nonce and spends budget again.
- `GatewayError` is raised only by `tools/list`.
- A restart is not idempotent: each one that lands starts a new rollout. In Enforce, the release webhook refuses a Bailiff restart of a Deployment restarted within its restart interval ([RELEASE_WEBHOOK.md](RELEASE_WEBHOOK.md#restart-interval)), so a restart repeated after `OutcomeUnknown` or `effector_outcome_unknown` returns `effector_kubernetes_403`, and its action stays `stop`. That 403 may mean the first restart landed; it does not prove it. An expired release, RBAC drift, a human restart and an unreadable `restartedAt` give the agent the same 403. Two restarts sent close to a release's expiry can also leave the losing one refused as an expired release rather than a recent restart. Check the Deployment's rollout, or tell the user, rather than restarting again.

## Limits

- Responses are capped at 4 MiB. `timeout` (default 30 s) is one deadline for each request, from before it is sent until its response (headers, then JSON body or event stream) is read; a `tools/list` retry gets a new one. The host name lookup before a new connection is not bounded, and each address tried and the TLS handshake get their own `timeout`; a request is not sent once the deadline has passed.
- Event streams: lines may end in CR, CRLF or LF, as in `routes probe`. Empty-data events (such as a priming event) and messages for other ids are skipped. A stream that ends before the result is `OutcomeUnknown`; the client does not resume with `GET` and `Last-Event-ID`.
- A `PreparedCall` is sent at most once. Its `headers` and `body` stay readable, which is how the quickstart's replay scenario captures and resends a call.
- Not in v2: event-stream resumption, tool-name prefixes from a multi-target gateway, approval resubmission, outcome reconciliation by op_id.
