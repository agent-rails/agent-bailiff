FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS quickstart

RUN apt-get update \
    && apt-get install --yes --no-install-recommends --only-upgrade libzstd1 libssl3t64 openssl openssl-provider-legacy libc6 libc-bin login.defs passwd \
    && dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' libzstd1)" ge 1.5.7+dfsg-1+deb13u1 \
    && for package in libssl3t64 openssl openssl-provider-legacy; do \
        dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' "$package")" ge 3.5.10-1~deb13u1 || exit 1; \
    done \
    && for package in libc6 libc-bin; do \
        dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' "$package")" ge 2.41-12+deb13u6 || exit 1; \
    done \
    && for package in login.defs passwd; do \
        dpkg --compare-versions "$(dpkg-query --show --showformat='${Version}' "$package")" ge 1:4.17.5-0+deb13u1 || exit 1; \
    done \
    && apt-get dist-clean
ARG REQUIREMENTS=deploy/kubernetes/webhook-requirements.txt
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
WORKDIR /app
COPY ${REQUIREMENTS} /tmp/requirements.txt
RUN python -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
    && python -m pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip
COPY agent_bailiff /app/agent_bailiff
RUN python -c "import agent_bailiff.adapters.agentgateway._proto.ext_mcp_pb2"
COPY examples/quickstart/bootstrap.py examples/quickstart/agent.py examples/quickstart/baseline.py examples/quickstart/proxy_bench.py examples/quickstart/rule.py examples/quickstart/issue_certs.py /app/quickstart/
COPY examples/quickstart/gateway.json /app/quickstart/
COPY examples/quickstart/upstreams /app/quickstart/upstreams
COPY examples/quickstart/stub-upstream/server.py /app/quickstart/stub-upstream/
RUN install -d -m 0755 /pins /var/lib/bailiff /run/bailiff \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/bailiff/docket \
    && install -d -o 10002 -g 20001 -m 0700 /var/lib/bailiff/decide /var/lib/bailiff/control /var/lib/bailiff/rule \
    && install -d -o 10002 -g 20001 -m 0750 /var/lib/bailiff/ledger \
    && install -d -o 10003 -g 10003 -m 0700 /var/lib/bailiff/custodian \
    && install -d -o 10003 -g 10003 -m 0755 /var/lib/bailiff/gateway \
    && install -d -o 10003 -g 20004 -m 0750 /var/lib/bailiff/gitea-admin \
    && install -d -o 10007 -g 10007 -m 0700 /var/lib/bailiff/issuer /var/lib/bailiff/issuer-docket \
    && install -d -o 10007 -g 10007 -m 0755 /var/lib/bailiff/tasks \
    && install -d -o 10005 -g 10005 -m 0700 /var/lib/bailiff/reader \
    && install -d -o 10006 -g 10006 -m 0700 /var/lib/bailiff/agent \
    && install -d -o 10006 -g 10006 -m 0755 /var/lib/bailiff/agent-public \
    && install -d -o 10008 -g 10008 -m 0700 /var/lib/bailiff/exporter \
    && install -d -o 10009 -g 20003 -m 0750 /var/lib/bailiff/receipts \
    && install -d -o 10012 -g 10012 -m 0755 /var/lib/bailiff/certs/public \
    && install -d -o 10012 -g 20005 -m 0750 /var/lib/bailiff/certs/gateway \
    && install -d -o 10012 -g 20006 -m 0750 /var/lib/bailiff/certs/stub-upstream \
    && install -d -o 10012 -g 20007 -m 0750 /var/lib/bailiff/certs/gitea-mcp-tls \
    && install -d -o 10012 -g 20008 -m 0750 /var/lib/bailiff/certs/github-mcp-tls \
    && install -d -o 10001 -g 20000 -m 0750 /run/bailiff/docket \
    && install -d -o 10002 -g 20002 -m 0750 /run/bailiff/decide \
    && install -d -o 10003 -g 20002 -m 0750 /run/bailiff/custodian \
    && install -d -o 10002 -g 10002 -m 0755 /pins/decide /pins/control /pins/rule \
    && install -d -o 10003 -g 10003 -m 0755 /pins/custodian \
    && install -d -o 10007 -g 10007 -m 0755 /pins/issuer
USER 65532:65532
ENTRYPOINT ["python"]
