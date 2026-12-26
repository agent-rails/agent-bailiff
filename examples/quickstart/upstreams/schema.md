# Upstream config, version 1

Bootstrap reads one upstream config, `BAILIFF_UPSTREAM` (`upstreams/${UPSTREAM:-stub}.json`; set `BAILIFF_UPSTREAMS` to mount another directory as `upstreams/`), in the `decide`, `custodian`, `bootstrap` and `credential-put` steps. It sets the routes, the cost table, and the credential bindings for one Streamable HTTP MCP server.

```json
{
  "version": 1,
  "service": "gitea",
  "url": "https://gitea-mcp-tls:8443/mcp",
  "credential_id": "gitea-token",
  "credential_header": "Authorization",
  "target": "gitea",
  "binding_resource": "gitea/repos/quickstart/*",
  "routes_file": "gitea-routes.json",
  "ca_file": "install",
  "provider": "gitea",
  "provider_api_url": "http://gitea/api/v1",
  "required_permissions": ["read:issue", "read:repository"]
}
```

| Field | Rule |
| --- | --- |
| `version` | `1` |
| `service` | Route service name: ASCII printable, no whitespace or `*`. `k8s` is reserved for catalogs. |
| `url` | `https://<host>[:port][/path]`; plain http is refused, since the gateway reaches no upstream on loopback. No credentials, query or fragment. Not `localhost`, a stack service other than the upstream servers, or a loopback, link-local, unspecified or multicast address; a hostname that resolves to one is not checked. An `https://` url to an upstream server in the stack (`stub-upstream`, `gitea-mcp-tls`, `github-mcp-tls`) needs `"ca_file": "install"`; `gitea` and `gitea-mcp` are reached only through `gitea-mcp-tls`, and `github-mcp` only through `github-mcp-tls`. Set `BAILIFF_UPSTREAM_ORIGIN` in `.env` to the url's host and port, with 443 when the url gives none, such as `notes.example.com:443`, and `BAILIFF_UPSTREAM_SERVICE` to `service` when it differs from `UPSTREAM`; otherwise `gateway-init` refuses the config. |
| `credential_id`, `target` | The custodian credential the gateway injects for every route. Store it with `agent-bailiff custodian put-credential --tenant quickstart --credential-id <id> --target <target>`. |
| `credential_header` | HTTP field name the custodian sets, for example `Authorization`. |
| `binding_resource` | Resource the credential binding covers; a wildcard only as a final `/*` segment. |
| `ca_file` | Optional, `https://` only. PEM certificates beside this file; the gateway trusts only these for the upstream, not the system roots. Bootstrap keeps the certificates alone, so a bundled private key is dropped, and fails on a file with none. Without it the gateway uses its system roots. The reserved value `install` names the install CA that `certs` issues (`/var/lib/bailiff/certs/public/current/ca.pem`); it is required for, and allowed only for, an upstream server in the stack. `gateway-init` reads it, so a missing or reissued CA shows up on the next `up`. |
| `provider`, `provider_api_url`, `required_permissions` | Optional, all three or none; the `gitea` profile needs them. `provider` is `gitea`. `provider_api_url` must be `http://gitea/<path>`, the stack's Gitea, for example `http://gitea/api/v1`: bootstrap runs offline and `agent-bailiff credential-check --unix-socket /run/gitea/gitea.sock` reaches Gitea only over its Unix socket. `required_permissions` lists the scopes the bindings need and must include `read:repository` or `write:repository`. Before the custodian stores a token, `credential-check` refuses one with broader scopes or with private reach outside `binding_resource`. |
| `max_repos`, `check_timeout_seconds` | Optional, each alone or both, and only with the provider fields. Integers, not booleans or decimals. `max_repos`, from 1 to 10000, default 1000: `credential-check` refuses the token as `too_many_repos` when either repository search reports or serves more. `check_timeout_seconds`, from 1 to 60, default 10: the wall-clock deadline for the whole check, past which it refuses as `deadline_exceeded`, or as `provider_unreachable` when the deadline cuts off a request in flight. Bootstrap passes them as `--max-repos` and `--timeout`. Raise them for a bot user that reaches more repositories or a slow Gitea; the check still makes one attempt, with no retry. Each check makes up to one token request and two searches of `max_repos` / 50 pages each: 401 requests at the cap, 150 ms each in 60 seconds, so a slower Gitea is refused at the deadline. A refused stored token and its replacement are checked once each, so a replacing run makes up to twice that. Bootstrap's work before the hand-off shares one budget of 295 seconds, which starts before bootstrap signals `credential-put` that it has started; `credential-put` then waits 300 seconds for the checked token, and the 5 seconds between cover the hand-off. Every Gitea call and the health wait get at most what is left of the budget, and the check's process gets at most what is left, never more than `check_timeout_seconds` plus 60 seconds. Bootstrap refuses, naming the budget, rather than mint a token or start a check with less than `check_timeout_seconds` plus 1 second left, or hand off once the budget is spent. Deleting a minted token after a refusal, by id or, when the mint's answer is lost, by its exact name, runs under its own 30 second deadline across the token list and the deletes, so `refused` can reach `credential-put` up to 30 seconds after its wait ends; if the delete fails, bootstrap reports the first error and adds that the token may still be live. `credential-put` waits at most 300 seconds for bootstrap to start, 300 seconds for the checked token and 60 seconds for `put-credential`, about 660 seconds in all. A responsive Gitea leaves room for two checks at the 60 second cap; when every call runs to its own 10 second deadline, the budget runs out first, and bootstrap refuses before it replaces a stored token. |
| `routes_file` | Route table beside this file: `{"routes": [...]}`, non-empty, every route on `service`, every resource filled. `agent-bailiff routes generate` drafts one from the server's `tools/list`. A route may carry `headers`, an object mapping argument names to header names, for an upstream whose `tools/list` annotates arguments with `x-mcp-header` (MCP 2026-07-28). Every key must be a `schema` argument, so a header-mapped argument is always a required identifier and a resource placeholder; an upstream tool whose annotated argument is optional or not a string cannot be routed. A header name matches `[A-Za-z0-9-]{1,64}`, a deliberate subset of the HTTP token characters, and appears once ignoring case. On each released `tools/call` the custodian sets `Mcp-Param-<header>` to the argument's value from the call body, byte for byte, and no agent-sent `Mcp-Param-*` header reaches the upstream on that request. |

The file is strict JSON of at most 64 KiB with exactly these fields, `ca_file`, the provider fields and the check bounds optional; duplicate keys, symlinks and unknown fields fail bootstrap. Every routed tool costs 1 unit of task budget.

The gateway reaches only the one configured upstream. It does not follow redirects: a `307` comes back to the agent as `outcome_unknown: http_307`, and the redirect target receives nothing.
