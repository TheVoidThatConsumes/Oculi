"""Enrichment for ocelli-server.

Currently offline GeoIP. If ``geoip2`` is installed and an offline
``GeoLite2-Country``/``GeoLite2-City`` MMDB is configured, IP fields
(``data.src_ip`` / ``data.dest_ip``) are annotated with country/ISO. Otherwise
this is a graceful no-op. Nothing is fetched over the network (Gossamer
offline-first rule); GeoIP DB updates are explicit, separate, never automatic.
"""
from __future__ import annotations

import ipaddress
from typing import Any

_reader = None


def _get_reader(geoip_db: str | None):
    global _reader
    if _reader is not None:
        return _reader
    if not geoip_db:
        return None
    try:
        import geoip2.database  # noqa
        _reader = geoip2.database.Reader(geoip_db)
    except Exception:
        _reader = None
    return _reader


def _is_public_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _lookup(reader, ip: str) -> dict | None:
    try:
        resp = reader.country(ip)
        return {
            "country": resp.country.name,
            "iso": resp.country.iso_code,
        }
    except Exception:
        return None


def enrich(event: dict, geoip_db: str | None = None) -> dict:
    """Annotate src_ip/dest_ip with GeoIP. Mutates a copy. No-op if unavailable."""
    reader = _get_reader(geoip_db)
    if reader is None:
        return event
    data = event.get("data")
    if not isinstance(data, dict):
        return event
    geo = {}
    for field in ("src_ip", "dest_ip"):
        ip = data.get(field)
        if _is_public_ip(ip):
            info = _lookup(reader, ip)
            if info:
                geo[field] = info
    if geo:
        event = {**event, "data": {**data, "geoip": geo}}
    return event
