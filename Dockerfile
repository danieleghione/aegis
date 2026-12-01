# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends git postgresql-client util-linux openssh-client curl ca-certificates busybox-static \
    && rm -rf /var/lib/apt/lists/* && useradd -m -u 10001 aegis
ARG KUBECTL_VERSION=v1.31.4
RUN curl -fsSLo /usr/local/bin/kubectl https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl \
 && curl -fsSL https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl.sha256 | awk '{print $1"  /usr/local/bin/kubectl"}' | sha256sum -c - \
 && chmod 0755 /usr/local/bin/kubectl
WORKDIR /opt/aegis
COPY pyproject.toml README.rst ./
RUN mkdir aegis && touch aegis/__init__.py && pip install ".[server,scanners]" && pip uninstall -y aegis-platform && rm -rf aegis build *.egg-info    # strato delle dipendenze: si ricostruisce solo se cambia pyproject
COPY aegis ./aegis
COPY deploy/client/helpers.sh /opt/aegis/client/helpers.sh
COPY deploy/client/kube-deployer-kubeconfig.sh /opt/aegis/client/kube-deployer-kubeconfig.sh
RUN pip install --no-deps ".[server,scanners]" && mkdir -p /opt/aegis/client && pip wheel --no-deps -w /opt/aegis/client . && mkdir -p /var/lib/aegis /var/lib/aegis-signer /var/lib/aegis-escrow /var/lib/aegis-vault /state && chmod 700 /var/lib/aegis-signer /var/lib/aegis-vault && chown -R aegis /var/lib/aegis /var/lib/aegis-signer /var/lib/aegis-escrow /var/lib/aegis-vault /state
USER aegis
ENV AEGIS_DATA=/var/lib/aegis
ENTRYPOINT ["aegis"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
