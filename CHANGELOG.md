# Changelog

Notable changes. This project follows [Semantic Versioning](https://semver.org). While on `0.x`, minor versions may include breaking changes.

## [0.1.0] - 2026-12-07

First release on PyPI. Pre-release: interfaces and wire formats may change, and it is not ready for production use.

### Components

- decide, custodian, docket and control, the agentgateway `ExtMcp` processors and `check-config`, the Kubernetes effector and the release-verifying admission webhook, as described in the [README](https://github.com/agent-rails/agent-bailiff/blob/v0.1.0/README.md).
- Install with `uv tool install agent-bailiff==0.1.0`; see [docs/ADOPT.md](https://github.com/agent-rails/agent-bailiff/blob/v0.1.0/docs/ADOPT.md).

### Known limits

- Quickstart certificates: `examples/quickstart/issue_certs.py check` trusts the CA at `public/current/ca.pem` in the tree it checks. Whoever can write that tree can replace the whole set with one under their own CA, and `check --keys` passes it and `issue` keeps it. The CA's self-signature and profile are not checked either. A fix that pins the CA fingerprint outside the writable tree is planned for 0.1.x.
- agentgateway stays at v1.7.0. The docs, threat model, tests and `fetch_gateway.sh` are measured against it; moving to v1.8.1 ([#222](https://github.com/agent-rails/agent-bailiff/pull/222)) needs all of them moved together.
- The rest are listed under "What it does not protect" in the README and in [docs/THREAT_MODEL.md](https://github.com/agent-rails/agent-bailiff/blob/v0.1.0/docs/THREAT_MODEL.md).
