FROM --platform=linux/amd64 node:26.14.0-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389 AS claude

WORKDIR /opt/claude
COPY examples/live-run/package.json examples/live-run/package-lock.json ./
RUN npm ci --no-audit --no-fund && ./node_modules/.bin/claude --version

FROM --platform=linux/amd64 python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

RUN apt-get update \
    && apt-get install --yes --no-install-recommends --only-upgrade libzstd1 libssl3t64 openssl openssl-provider-legacy libc6 libc-bin \
    && dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' libzstd1)" ge 1.5.7+dfsg-1+deb13u1 \
    && for package in libssl3t64 openssl openssl-provider-legacy; do \
        dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' "$package")" ge 3.5.10-1~deb13u1 || exit 1; \
    done \
    && for package in libc6 libc-bin; do \
        dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' "$package")" ge 2.41-12+deb13u6 || exit 1; \
    done \
    && apt-get dist-clean
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DISABLE_AUTOUPDATER=1 AGENT_BAILIFF_CACHE=/opt/agent-bailiff \
    PATH=/opt/claude/node_modules/.bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ADD --checksum=sha256:9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c --chmod=0755 \
    https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl /usr/local/bin/kubectl
ADD --checksum=sha256:69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191 --chmod=0755 \
    https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-linux-amd64 \
    /opt/agent-bailiff/agentgateway/v1.8.1/agentgateway-linux-amd64
COPY --from=claude /opt/claude /opt/claude
RUN useradd --no-create-home --shell /usr/sbin/nologin bailiff

WORKDIR /app
COPY requirements-ci.txt /tmp/requirements-ci.txt
RUN python -m pip install --no-cache-dir --require-hashes -r /tmp/requirements-ci.txt
COPY pyproject.toml README.md LICENSE /app/
COPY agent_bailiff /app/agent_bailiff
RUN python -m pip install --no-cache-dir --no-deps --no-build-isolation . \
    && python -m pip check \
    && python -m pip uninstall --yes pip \
    && rm -rf /app/agent_bailiff /app/agent_bailiff.egg-info /app/build /usr/local/lib/python3.13/ensurepip
COPY examples/live-run/run.py examples/live-run/kubernetes.py examples/live-run/kubectl_guard.py \
    examples/live-run/shim.py examples/live-run/upstream.py examples/live-run/entrypoint.sh /app/examples/live-run/
RUN claude --version && kubectl version --client && setpriv --version \
    && /opt/agent-bailiff/agentgateway/v1.8.1/agentgateway-linux-amd64 --version
ENTRYPOINT ["/app/examples/live-run/entrypoint.sh"]
