# One container, one node: Web on 7777 (loopback), agent API on 6969, state on
# /data, and a TLS terminator for the published port. Not HA and not the
# Postgres profile - those are enterprise/docker-compose.yml.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build

ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv/oculi
COPY pyproject.toml README.md ./
COPY oculi ./oculi
COPY schema ./schema
RUN python -m venv /opt/venv && /opt/venv/bin/pip install .

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ARG OCULI_VERSION=0.3.0
LABEL org.opencontainers.image.title="Oculi" \
      org.opencontainers.image.description="Self-hosted, offline-first SIEM: server, agent, TLS, RBAC and local retention" \
      org.opencontainers.image.source="https://github.com/TheVoidThatConsumes/Oculi" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.version="$OCULI_VERSION"

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    OCULI_DATA=/data \
    HOME=/data

RUN apt-get update \
 && apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 oculi \
 && useradd --uid 10001 --gid oculi --no-create-home \
      --shell /usr/sbin/nologin oculi

COPY --from=build /opt/venv /opt/venv
WORKDIR /srv/oculi
COPY --chown=oculi:oculi packaging/docker/entrypoint.sh /usr/local/bin/oculi-entrypoint
COPY --chown=oculi:oculi packaging/docker/mintcert.py /usr/local/bin/oculi-mintcert.py
RUN chmod 0755 /usr/local/bin/oculi-entrypoint \
 && mkdir -p /data && chown oculi:oculi /data

USER 10001:10001
VOLUME ["/data"]
EXPOSE 6006 6969
HEALTHCHECK --interval=30s --timeout=6s --start-period=40s --retries=3 \
  CMD python -c "import ssl,urllib.request; ctx=ssl._create_unverified_context(); assert urllib.request.urlopen('https://127.0.0.1:7777/health', context=ctx, timeout=5).status == 200"
ENTRYPOINT ["/usr/local/bin/oculi-entrypoint"]
