"""Normalize CycloneDX / SPDX SBOMs and VSAC reports for the Supply Chain view.

VSAC's ``sbom`` command emits a standards document directly (CycloneDX 1.7 or
SPDX 2.3). ``scan --json`` emits the usual Gossamer finding envelope. This
module turns either into the report shape the Web view understands, adding a
``dependencies`` array when an SBOM is supplied.
"""
from __future__ import annotations

from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _license(component: dict) -> str | None:
    lic = component.get("licenses")
    if isinstance(lic, list):
        names = []
        for item in lic:
            if isinstance(item, dict):
                l = item.get("license") or {}
                names.append(l.get("id") or l.get("name") or "")
            elif isinstance(item, str):
                names.append(item)
        names = [n for n in names if n]
        return ", ".join(names) or None
    return None


def _eco(purl: str | None) -> str | None:
    if not purl or not purl.startswith("pkg:"):
        return None
    return purl[4:].split("/", 1)[0]


def _cyclonedx(doc: dict) -> dict:
    meta = doc.get("metadata") or {}
    root = meta.get("component") or {}
    repo = root.get("name") or doc.get("name") or "sbom"
    sev_by_ref: dict[str, str] = {}
    for vuln in doc.get("vulnerabilities") or []:
        ratings = vuln.get("ratings") or []
        sev = None
        for r in ratings:
            if r.get("severity"):
                sev = str(r["severity"]).upper()
                break
        if not sev:
            continue
        for aff in vuln.get("affects") or []:
            ref = aff.get("ref")
            if ref:
                sev_by_ref.setdefault(ref, sev)
        if vuln.get("id"):
            sev_by_ref.setdefault(vuln["id"], sev)

    deps = []
    seen = set()
    for c in doc.get("components") or []:
        name = c.get("name")
        version = c.get("version")
        purl = c.get("purl")
        key = purl or f"{name}@{version}"
        if not name or key in seen:
            continue
        seen.add(key)
        ref = c.get("bom-ref") or purl
        deps.append({
            "name": name,
            "version": version,
            "purl": purl,
            "ecosystem": _eco(purl),
            "license": _license(c),
            "severity": sev_by_ref.get(ref) or sev_by_ref.get(purl),
        })
    return {
        "schema_version": "1.0", "tool": "vsac", "kind": "sbom",
        "sbom_format": "cyclonedx", "timestamp": meta.get("timestamp") or _now(),
        "repo": repo, "findings": [], "dependencies": deps,
        "summary": {"total": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0,
                    "LOW": 0, "INFO": 0},
    }


def _spdx(doc: dict) -> dict:
    repo = doc.get("name") or "sbom"
    deps = []
    seen = set()
    for p in doc.get("packages") or []:
        name = p.get("name")
        version = p.get("versionInfo")
        purl = None
        for ref in p.get("externalRefs") or []:
            if str(ref.get("referenceType", "")).lower() == "purl":
                purl = ref.get("referenceLocator")
                break
        key = purl or f"{name}@{version}"
        if not name or key in seen:
            continue
        seen.add(key)
        deps.append({
            "name": name, "version": version, "purl": purl,
            "ecosystem": _eco(purl), "license": p.get("licenseDeclared"),
            "severity": None,
        })
    return {
        "schema_version": "1.0", "tool": "vsac", "kind": "sbom",
        "sbom_format": "spdx", "timestamp": _now(), "repo": repo,
        "findings": [], "dependencies": deps,
        "summary": {"total": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0,
                    "LOW": 0, "INFO": 0},
    }


def normalize(report):
    """Return a Web/Store report; pass through unrecognised documents."""
    if not isinstance(report, dict):
        return report
    if str(report.get("bomFormat", "")).lower() == "cyclonedx":
        return _cyclonedx(report)
    if str(report.get("spdxVersion", "")).startswith("SPDX"):
        return _spdx(report)
    return report
