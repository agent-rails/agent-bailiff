FROM node:26.15.1-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS claude

WORKDIR /opt/claude
COPY examples/live-run/package.json examples/live-run/package-lock.json ./
RUN npm ci --no-audit --no-fund && ./node_modules/.bin/claude --version
ADD --checksum=sha256:dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8 --chmod=0755 \
    https://dl.k8s.io/release/v1.37.4/bin/linux/amd64/kubectl /tools/amd64/kubectl
ADD --checksum=sha256:266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871 --chmod=0755 \
    https://dl.k8s.io/release/v1.37.4/bin/linux/arm64/kubectl /tools/arm64/kubectl
ADD --checksum=sha256:69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191 --chmod=0755 \
    https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-linux-amd64 \
    /tools/amd64/agentgateway-linux-amd64
ADD --checksum=sha256:c80655859647440468679f93644503860ac232016ebda57364db57cfc22c4a5e --chmod=0755 \
    https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-linux-arm64 \
    /tools/arm64/agentgateway-linux-arm64

FROM python:3.13.18-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

COPY deploy/debian/upgrade.sh deploy/debian/floors.txt /tmp/debian/
RUN sh /tmp/debian/upgrade.sh /tmp/debian/floors.txt && rm -r /tmp/debian
ARG TARGETARCH
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DISABLE_AUTOUPDATER=1 AGENT_BAILIFF_CACHE=/opt/agent-bailiff \
    PATH=/opt/claude/node_modules/.bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY --from=claude /tools/${TARGETARCH}/kubectl /usr/local/bin/kubectl
COPY --from=claude /tools/${TARGETARCH}/agentgateway-linux-${TARGETARCH} \
    /opt/agent-bailiff/agentgateway/v1.8.1/agentgateway-linux-${TARGETARCH}
COPY --from=claude /opt/claude /opt/claude
RUN useradd --no-create-home --shell /usr/sbin/nologin bailiff

WORKDIR /app
COPY requirements-ci.txt /tmp/requirements-ci.txt
RUN python -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements-ci.txt
COPY pyproject.toml README.md LICENSE /app/
COPY agent_bailiff /app/agent_bailiff
RUN python -m pip install --no-cache-dir --no-deps --no-build-isolation . \
    && python -m pip check \
    && python -m pip uninstall --yes pip \
    && rm -rf /app/agent_bailiff /app/agent_bailiff.egg-info /app/build /usr/local/lib/python3.13/ensurepip
COPY examples/live-run/run.py examples/live-run/kubernetes.py examples/live-run/kubectl_guard.py \
    examples/live-run/shim.py examples/live-run/upstream.py examples/live-run/entrypoint.sh /app/examples/live-run/
RUN python -m compileall -q -j0 --invalidation-mode unchecked-hash /usr/local/lib/python3.13 /app
RUN claude --version && kubectl version --client && setpriv --version \
    && "/opt/agent-bailiff/agentgateway/v1.8.1/agentgateway-linux-${TARGETARCH}" --version
ENTRYPOINT ["/app/examples/live-run/entrypoint.sh"]
