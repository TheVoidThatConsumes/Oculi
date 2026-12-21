# One container, one node: Web on 7777, agent API on 6969, state on /data.
# Not HA and not the Postgres profile - those are enterprise/docker-compose.yml.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OCULI_DATA=/data \
    HOME=/data

RUN groupadd --gid 10001 oculi \
 && useradd --uid 10001 --gid oculi --no-create-home \
      --shell /usr/sbin/nologin oculi

WORKDIR /srv/oculi
COPY pyproject.toml README.md ./
COPY oculi ./oculi
COPY schema ./schema
RUN pip install --no-cache-dir . \
 && mkdir -p /data && chown oculi:oculi /data

COPY --chown=oculi:oculi packaging/docker/entrypoint.sh /usr/local/bin/oculi-entrypoint
COPY --chown=oculi:oculi packaging/docker/mintcert.py /usr/local/bin/oculi-mintcert.py
COPY --chown=oculi:oculi packaging/docker/tlsproxy.py /usr/local/bin/oculi-tlsproxy.py
RUN chmod 0755 /usr/local/bin/oculi-entrypoint

USER 10001:10001
VOLUME ["/data"]
EXPOSE 6006 6969
HEALTHCHECK --interval=30s --timeout=6s --start-period=40s --retries=3 \
  CMD python -c "import ssl,urllib.request; ctx=ssl._create_unverified_context(); assert urllib.request.urlopen('https://127.0.0.1:7777/health', context=ctx, timeout=5).status == 200"
ENTRYPOINT ["/usr/local/bin/oculi-entrypoint"]
