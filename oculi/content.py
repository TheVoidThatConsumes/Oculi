"""Read-only verification for a Wyrmwood/Oculi content pack.

The pack is data, not executable code. This module checks the manifest,
relative file paths, file hashes, rule and correlation identity, fixture
coverage, deprecation records, and the pack digest. It does not evaluate Sigma
rules or execute anything from the pack.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from pathlib import Path, PurePosixPath
from typing import Any

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
SHA_RE = re.compile(r"^[a-f0-9]{64}$")
TOP_LEVEL = {
    "schema_version", "pack_id", "name", "version", "created",
    "sigma_version", "event_schema_version", "content_owner",
    "evaluation_owner", "duplicate_policy", "compatibility", "files",
    "rules", "correlations", "fixtures", "fixtures_sha256", "deprecated",
    "pack_sha256",
}


class ContentPackError(ValueError):
    pass


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha_file(path: Path) -> str:
    return _sha_bytes(path.read_bytes())


def _safe_relative(root: Path, value: Any, label: str,
                   errors: list[str]) -> Path | None:
    if not isinstance(value, str) or not value:
        errors.append(f"{label} must be a non-empty relative path")
        return None
    pure = PurePosixPath(value)
    if pure.is_absolute() or ".." in pure.parts:
        errors.append(f"{label} must not be absolute or contain '..'")
        return None
    path = root.joinpath(*pure.parts)
    if not path.is_file():
        errors.append(f"{label} is missing: {value}")
        return None
    return path


def _uuid(value: Any, label: str, errors: list[str]) -> str | None:
    try:
        parsed = uuid.UUID(str(value))
    except (TypeError, ValueError):
        errors.append(f"{label} must be a UUID")
        return None
    if parsed.version != 4:
        errors.append(f"{label} must be a UUID4")
        return None
    return str(parsed)


def _sha(value: Any, label: str, errors: list[str]) -> str | None:
    text = str(value or "")
    if not SHA_RE.fullmatch(text):
        errors.append(f"{label} must be a lowercase SHA-256")
        return None
    return text


def _dict(value: Any, label: str, errors: list[str]) -> dict:
    if not isinstance(value, dict):
        errors.append(f"{label} must be an object")
        return {}
    return value


def _list(value: Any, label: str, errors: list[str]) -> list:
    if not isinstance(value, list):
        errors.append(f"{label} must be an array")
        return []
    return value


def _text(value: Any, label: str, errors: list[str]) -> str | None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label} must be a non-empty string")
        return None
    return value.strip()


def _version(value: Any) -> tuple[int, int, int] | None:
    parts = str(value or "").split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)  # type: ignore[return-value]


def _version_satisfies(current: tuple[int, int, int], spec: str) -> bool:
    """Small semver comparison for optional pack compatibility constraints.

    Supports comma-separated clauses with ==, !=, >=, <=, >, or <.
    """
    for raw in str(spec or "").split(","):
        clause = raw.strip()
        if not clause:
            continue
        match = re.match(r"^(==|!=|>=|<=|>|<|=)?\s*(\d+\.\d+\.\d+)$", clause)
        if not match:
            raise ValueError(f"unsupported version constraint: {clause}")
        wanted = _version(match.group(2))
        if wanted is None:
            raise ValueError(f"invalid version constraint: {clause}")
        op = match.group(1) or "=="
        if op in ("=", "==") and current != wanted:
            return False
        if op == "!=" and current == wanted:
            return False
        if op == ">=" and current < wanted:
            return False
        if op == "<=" and current > wanted:
            return False
        if op == ">" and current <= wanted:
            return False
        if op == "<" and current >= wanted:
            return False
    return True


def load_pack_rules(pack_dir: str | Path,
                    manifest: dict | None = None) -> list[dict]:
    """Load rule documents from a pack, carrying their manifest identity.

    The verifier is still the authority on whether a pack is safe. This helper
    is for runtime evaluation and fixture execution, and fails closed by
    returning no rules for a missing or unsafe source.
    """
    root = Path(pack_dir)
    if manifest is None:
        try:
            manifest = json.loads(
                (root / "pack.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
    if not isinstance(manifest, dict):
        return []
    from . import sigma

    deprecated_ids = {
        str(item.get("id"))
        for item in (manifest.get("deprecated") or [])
        if isinstance(item, dict) and item.get("id")
    }
    by_file: dict[str, dict[str, dict]] = {}
    for item in manifest.get("rules") or []:
        if not isinstance(item, dict):
            continue
        rel = str(item.get("file") or "")
        rule_id = str(item.get("id") or "")
        if rel and rule_id:
            by_file.setdefault(rel, {})[rule_id] = item
    rules: list[dict] = []
    root_resolved = root.resolve()
    for rel, items in by_file.items():
        path = (root / rel).resolve()
        try:
            path.relative_to(root_resolved)
        except ValueError:
            continue
        if not path.is_file():
            continue
        for rule in sigma.load_rules(path):
            meta = items.get(str(rule.get("id") or ""))
            if not meta:
                continue
            item = dict(rule)
            item["_content"] = {
                "pack_id": manifest.get("pack_id"),
                "version": manifest.get("version"),
                "revision": meta.get("sha256"),
                "file": rel,
                "name": meta.get("name"),
                "deprecated": (
                    str(meta.get("status") or "").lower() == "deprecated"
                    or str(rule.get("id") or "") in deprecated_ids),
            }
            rules.append(item)
    return rules


def execute_fixtures(root: Path, manifest: dict,
                     fixtures: dict) -> dict:
    """Evaluate positive/negative rule fixtures against the pack's rules.

    This is deliberately read-only and uses the same Sigma evaluator as
    ingest. Timeframe/aggregation rules need a sequence rather than one event,
    so they are reported as skipped instead of being scored incorrectly.
    """
    from . import sigma

    entries = fixtures.get("fixtures") if isinstance(fixtures, dict) else {}
    entries = entries if isinstance(entries, dict) else {}
    rules = {str(r.get("id") or ""): r
             for r in load_pack_rules(root, manifest)}
    errors: list[str] = []
    warnings: list[str] = []
    executed = 0
    skipped = 0
    for item in manifest.get("rules") or []:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("id") or "")
        entry = entries.get(rule_id)
        if not isinstance(entry, dict):
            continue
        rule = rules.get(rule_id)
        if rule is None:
            errors.append(
                f"fixture {rule_id} has no matching rule source")
            continue
        if sigma.AggregationEngine.parse(rule):
            warnings.append(
                f"fixture {rule_id} skipped: timeframe rules need an "
                "event sequence")
            skipped += 1
            continue
        positive = entry.get("positive")
        negative = entry.get("negative")
        if not isinstance(positive, dict) or not isinstance(negative, dict):
            errors.append(
                f"fixture {rule_id} needs positive and negative objects")
            continue
        try:
            positive_match = sigma.evaluate(rule, positive)
            negative_match = sigma.evaluate(rule, negative)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"fixture {rule_id} could not run: {exc}")
            continue
        if not positive_match:
            errors.append(
                f"fixture {rule_id} positive event did not match")
        if negative_match:
            errors.append(
                f"fixture {rule_id} negative event matched")
        executed += 1
    return {"executed": executed, "skipped": skipped,
            "errors": errors, "warnings": warnings}


def load_active_pack_rules(storage) -> list[dict]:
    """Load the currently active registry pack from its local source path."""
    try:
        registry = storage.content_registry()
    except Exception:  # noqa: BLE001
        return []
    active = registry.get("active") if isinstance(registry, dict) else None
    if not isinstance(active, dict):
        return []
    source = str(active.get("source") or "")
    if not source:
        return []
    manifest = active.get("manifest")
    rules = load_pack_rules(
        source, manifest if isinstance(manifest, dict) else None)
    # A deprecated rule must not silently keep firing. It remains in the
    # registry and its fixture still runs, but runtime evaluation skips it.
    return [rule for rule in rules
            if not (rule.get("_content") or {}).get("deprecated")]


SIGNATURE_FILE = "pack.json.sig"
_WINDOW_RE = re.compile(r"^(\d+)([smhd])$")


def _path_get(obj: Any, path: str):
    current = obj
    for part in str(path or "").split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _window_seconds(value: Any) -> int | None:
    match = _WINDOW_RE.match(str(value or "").strip().lower())
    if not match:
        return None
    return int(match.group(1)) * {
        "s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]


def _correlation_condition(matches: list[tuple], corr: dict) -> bool:
    """Evaluate one correlation window from (timestamp, rule, event) matches."""
    condition = (corr.get("condition") or {}) if isinstance(
        corr.get("condition"), dict) else {}
    try:
        threshold = int(condition.get("gte", 0))
    except (TypeError, ValueError):
        return False
    if not matches or len(matches) < threshold:
        return False
    kind = str(corr.get("type") or "event_count").lower()
    if kind == "value_count":
        field = str(condition.get("field") or "host")
        values = {_path_get(event, field) for _, _, event in matches}
        return len([value for value in values if value is not None]) >= threshold
    if kind == "temporal_ordered":
        wanted = [str(name) for name in (corr.get("rules") or [])]
        seen = [rule for _, rule, _ in matches]
        pos = 0
        for name in seen:
            if pos < len(wanted) and name == wanted[pos]:
                pos += 1
        return pos == len(wanted)
    return len(matches) >= threshold


def _correlation_fixture_matches(events: list[dict],
                                 rules: dict[str, dict],
                                 corr: dict) -> list[tuple]:
    from . import sigma
    names = [str(name) for name in (corr.get("rules") or [])]
    matches: list[tuple] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        stamp = str(event.get("timestamp") or "")
        for name in names:
            rule = rules.get(name)
            if rule is None:
                continue
            try:
                if sigma.evaluate(rule, event):
                    matches.append((stamp, name, event))
            except Exception:  # noqa: BLE001
                continue
    return matches


def _correlation_fixture_satisfied(events: list[dict],
                                   rules: dict[str, dict],
                                   corr: dict) -> bool:
    matches = _correlation_fixture_matches(events, rules, corr)
    if not matches:
        return False
    window = _window_seconds(corr.get("timespan")) or 0
    groups: dict[tuple, list[tuple]] = {}
    group_by = corr.get("group-by") or []
    for match in matches:
        key = tuple(_path_get(match[2], field) for field in group_by) \
            if group_by else ("",)
        groups.setdefault(key, []).append(match)
    for items in groups.values():
        items.sort(key=lambda item: item[0])
        if not window:
            if _correlation_condition(items, corr):
                return True
            continue
        for index in range(len(items)):
            start = _parse_ts(items[index][0])
            if start is None:
                continue
            bucket = []
            for item in items[index:]:
                moment = _parse_ts(item[0])
                if moment is not None and moment - start <= window:
                    bucket.append(item)
            if _correlation_condition(bucket, corr):
                return True
    return False


def _parse_ts(value: Any) -> float | None:
    from datetime import datetime
    try:
        text = str(value or "").replace("Z", "+00:00")
        return datetime.fromisoformat(text).timestamp()
    except (TypeError, ValueError):
        return None


def execute_correlation_fixtures(root: Path, manifest: dict,
                                 fixtures: dict) -> dict:
    """Evaluate declared correlation fixtures without starting the server."""
    import yaml

    entries = fixtures.get("correlations") if isinstance(fixtures, dict) else {}
    entries = entries if isinstance(entries, dict) else {}
    rules = {str(rule.get("name") or ""): rule
             for rule in load_pack_rules(root, manifest)}
    errors: list[str] = []
    warnings: list[str] = []
    executed = 0
    skipped = 0
    by_file: dict[str, dict[str, dict]] = {}
    for item in manifest.get("correlations") or []:
        if not isinstance(item, dict):
            continue
        rel = str(item.get("file") or "")
        cid = str(item.get("id") or "")
        if rel and cid:
            by_file.setdefault(rel, {})[cid] = item
    for rel, items in by_file.items():
        path = (root / rel).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError:
            continue
        if not path.is_file():
            continue
        try:
            docs = [doc for doc in yaml.safe_load_all(
                path.read_text(encoding="utf-8")) if isinstance(doc, dict)]
        except (OSError, ValueError):
            continue
        for doc in docs:
            item = items.get(str(doc.get("id") or ""))
            if not item:
                continue
            entry = entries.get(str(doc.get("id") or ""))
            corr = doc.get("correlation")
            if not isinstance(entry, dict) or not isinstance(corr, dict):
                continue
            kind = str(corr.get("type") or "").lower()
            if not corr.get("rules") or not isinstance(
                    corr.get("condition"), dict):
                warnings.append(
                    f"correlation fixture {doc.get('id')} skipped: "
                    "incomplete correlation schema")
                skipped += 1
                continue
            if kind not in ("event_count", "temporal", "temporal_ordered",
                            "value_count"):
                warnings.append(
                    f"correlation fixture {doc.get('id')} skipped: "
                    f"unsupported type {kind or 'unknown'}")
                skipped += 1
                continue
            positive = entry.get("events")
            negative = entry.get("negative_events")
            if not isinstance(positive, list) or not isinstance(negative, list):
                errors.append(
                    f"correlation fixture {doc.get('id')} needs events and "
                    "negative_events")
                continue
            try:
                positive_ok = _correlation_fixture_satisfied(
                    positive, rules, corr)
                negative_ok = _correlation_fixture_satisfied(
                    negative, rules, corr)
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"correlation fixture {doc.get('id')} could not run: {exc}")
                continue
            if not positive_ok:
                errors.append(
                    f"correlation fixture {doc.get('id')} positive events "
                    "did not satisfy the condition")
            if negative_ok:
                errors.append(
                    f"correlation fixture {doc.get('id')} negative events "
                    "satisfied the condition")
            executed += 1
    return {"executed": executed, "skipped": skipped,
            "errors": errors, "warnings": warnings}


def _manifest_bytes(manifest: dict) -> bytes:
    return json.dumps(
        manifest, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")


def _verify_signature(root: Path, manifest: dict,
                      public_key: str | Path,
                      errors: list[str]) -> bool:
    signature_path = root / SIGNATURE_FILE
    try:
        payload = json.loads(signature_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        errors.append(f"signed pack requires {SIGNATURE_FILE}")
        return False
    except (OSError, ValueError) as exc:
        errors.append(f"cannot read {SIGNATURE_FILE}: {exc}")
        return False
    if not isinstance(payload, dict):
        errors.append(f"{SIGNATURE_FILE} must contain an object")
        return False
    if str(payload.get("algorithm") or "").lower() != "ed25519":
        errors.append(f"{SIGNATURE_FILE}.algorithm must be ed25519")
        return False
    try:
        signature = base64.b64decode(
            str(payload.get("signature") or ""), validate=True)
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_public_key(
            Path(public_key).read_bytes())
        key.verify(signature, _manifest_bytes(manifest))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"pack signature verification failed: {exc}")
        return False
    return True


def verify_pack(pack_dir: str | Path,
                public_key: str | Path | None = None) -> dict:
    """Return a verification result. Never raises for malformed packs."""
    root = Path(pack_dir)
    errors: list[str] = []
    warnings: list[str] = []
    result: dict[str, Any] = {
        "ok": False,
        "pack": str(root),
        "pack_id": None,
        "version": None,
        "counts": {},
        "errors": errors,
        "warnings": warnings,
    }
    manifest_path = root / "pack.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        errors.append("missing pack.json")
        return result
    except (OSError, ValueError) as exc:
        errors.append(f"cannot read pack.json: {exc}")
        return result
    if not isinstance(manifest, dict):
        errors.append("pack.json must contain an object")
        return result

    missing = TOP_LEVEL - set(manifest)
    if missing:
        errors.append("missing fields: " + ", ".join(sorted(missing)))
    if manifest.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    pack_id = _uuid(manifest.get("pack_id"), "pack_id", errors)
    result["pack_id"] = pack_id
    version = manifest.get("version")
    if not VERSION_RE.fullmatch(str(version or "")):
        errors.append("version must be semver")
    result["version"] = version
    if manifest.get("event_schema_version") != 1:
        errors.append("event_schema_version must be 1")
    _text(manifest.get("sigma_version"), "sigma_version", errors)
    _text(manifest.get("content_owner"), "content_owner", errors)
    # Packs built before the Oculi rename still say ocelli; accept both until
    # Wyrmwood ships the new owner string.
    if manifest.get("evaluation_owner") not in ("oculi", "ocelli"):
        errors.append("evaluation_owner must be oculi")
    _text(manifest.get("duplicate_policy"), "duplicate_policy", errors)
    compatibility = _dict(manifest.get("compatibility"), "compatibility",
                          errors)
    event_schema = compatibility.get(
        "oculi_event_schema", compatibility.get("ocelli_event_schema"))
    if event_schema != 1:
        errors.append("compatibility.oculi_event_schema must be 1")
    from . import __version__ as oculi_version
    current_version = _version(oculi_version)
    minimum = compatibility.get("min_oculi_version",
                                compatibility.get("min_ocelli_version"))
    if minimum is not None:
        parsed = _version(minimum)
        if parsed is None:
            errors.append("compatibility.min_oculi_version must be semver")
        elif current_version is not None and current_version < parsed:
            errors.append(
                f"pack requires Oculi >= {minimum}; running {oculi_version}")
    maximum = compatibility.get("max_oculi_version",
                                compatibility.get("max_ocelli_version"))
    if maximum is not None:
        parsed = _version(maximum)
        if parsed is None:
            errors.append("compatibility.max_oculi_version must be semver")
        elif current_version is not None and current_version > parsed:
            errors.append(
                f"pack requires Oculi <= {maximum}; running {oculi_version}")
    for key in ("oculi_version", "oculi"):
        constraint = compatibility.get(key)
        if constraint is None:
            continue
        if not isinstance(constraint, str) or not constraint.strip():
            errors.append(f"compatibility.{key} must be a version constraint")
            continue
        if current_version is None:
            errors.append(
                f"cannot check compatibility.{key}; server version is invalid")
            continue
        try:
            if not _version_satisfies(current_version, constraint):
                errors.append(
                    f"pack requires Oculi {constraint}; "
                    f"running {oculi_version}")
        except ValueError as exc:
            errors.append(f"compatibility.{key}: {exc}")

    files = {} if not isinstance(manifest.get("files"), list) else {}
    file_entries: list[dict] = []
    for index, entry in enumerate(_list(manifest.get("files"), "files",
                                        errors)):
        label = f"files[{index}]"
        item = _dict(entry, label, errors)
        path = _safe_relative(root, item.get("path"), f"{label}.path", errors)
        digest = _sha(item.get("sha256"), f"{label}.sha256", errors)
        if path is None or digest is None:
            continue
        actual = _sha_file(path)
        if actual != digest:
            errors.append(f"{label}.sha256 does not match {item.get('path')}")
        rel = str(item.get("path"))
        if rel in files:
            errors.append(f"duplicate file entry: {rel}")
        files[rel] = digest
        file_entries.append({"path": rel, "sha256": digest})

    rules: list[dict] = []
    rule_ids: set[str] = set()
    deprecated_status_ids: set[str] = set()
    for index, entry in enumerate(_list(manifest.get("rules"), "rules",
                                        errors)):
        label = f"rules[{index}]"
        item = _dict(entry, label, errors)
        rid = _uuid(item.get("id"), f"{label}.id", errors)
        if rid:
            if rid in rule_ids:
                errors.append(f"{label}.id is duplicated")
            rule_ids.add(rid)
        for field in ("name", "title", "level", "status", "source", "file",
                      "owner", "fixture"):
            _text(item.get(field), f"{label}.{field}", errors)
        if rid and str(item.get("status") or "").lower() == "deprecated":
            deprecated_status_ids.add(rid)
        digest = _sha(item.get("sha256"), f"{label}.sha256", errors)
        rel = str(item.get("file") or "")
        if rel and rel not in files:
            errors.append(f"{label}.file is not listed in files")
        elif rel and digest and files.get(rel) != digest:
            errors.append(f"{label}.sha256 does not match files entry")
        _safe_relative(root, item.get("fixture"), f"{label}.fixture", errors)
        rules.append(item)

    correlations: list[dict] = []
    correlation_ids: set[str] = set()
    for index, entry in enumerate(_list(manifest.get("correlations"),
                                        "correlations", errors)):
        label = f"correlations[{index}]"
        item = _dict(entry, label, errors)
        cid = _uuid(item.get("id"), f"{label}.id", errors)
        if cid:
            if cid in correlation_ids:
                errors.append(f"{label}.id is duplicated")
            correlation_ids.add(cid)
        for field in ("name", "title", "type", "file", "owner", "fixture"):
            _text(item.get(field), f"{label}.{field}", errors)
        digest = _sha(item.get("sha256"), f"{label}.sha256", errors)
        rel = str(item.get("file") or "")
        if rel and rel not in files:
            errors.append(f"{label}.file is not listed in files")
        elif rel and digest and files.get(rel) != digest:
            errors.append(f"{label}.sha256 does not match files entry")
        _safe_relative(root, item.get("fixture"), f"{label}.fixture", errors)
        correlations.append(item)

    fixtures_path = _safe_relative(root, manifest.get("fixtures"),
                                   "fixtures", errors)
    fixtures_sha = _sha(manifest.get("fixtures_sha256"),
                        "fixtures_sha256", errors)
    fixtures: dict = {}
    if fixtures_path is not None:
        if fixtures_sha is not None and _sha_file(fixtures_path) != fixtures_sha:
            errors.append("fixtures_sha256 does not match fixtures file")
        try:
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            errors.append(f"cannot read fixtures: {exc}")
            fixtures = {}
        if not isinstance(fixtures, dict):
            errors.append("fixtures must contain a JSON object")
            fixtures = {}

    if fixtures:
        if fixtures.get("pack_id") != pack_id:
            errors.append("fixtures.pack_id does not match pack_id")
        fixture_rules = _dict(fixtures.get("fixtures"), "fixtures.fixtures",
                              errors)
        fixture_correlations = _dict(fixtures.get("correlations"),
                                     "fixtures.correlations", errors)
        for rid in rule_ids:
            entry = fixture_rules.get(rid)
            if not isinstance(entry, dict):
                errors.append(f"missing rule fixture: {rid}")
                continue
            if not isinstance(entry.get("positive"), dict):
                errors.append(f"rule fixture {rid} has no positive event")
            if not isinstance(entry.get("negative"), dict):
                errors.append(f"rule fixture {rid} has no negative event")
        for cid in correlation_ids:
            entry = fixture_correlations.get(cid)
            if not isinstance(entry, dict):
                errors.append(f"missing correlation fixture: {cid}")
                continue
            events = entry.get("events")
            if not isinstance(events, list) or len(events) < 2:
                errors.append(f"correlation fixture {cid} needs at least two events")
        extra_rules = set(fixture_rules) - rule_ids
        extra_correlations = set(fixture_correlations) - correlation_ids
        if extra_rules:
            warnings.append(
                f"fixtures contain {len(extra_rules)} unused rule entries")
        if extra_correlations:
            warnings.append(
                f"fixtures contain {len(extra_correlations)} unused correlation entries")

    fixture_execution = {"executed": 0, "skipped": 0}
    if fixtures:
        executed = execute_fixtures(root, manifest, fixtures)
        errors.extend(executed["errors"])
        warnings.extend(executed["warnings"])
        fixture_execution = {
            "executed": executed["executed"],
            "skipped": executed["skipped"],
        }
        correlations = execute_correlation_fixtures(root, manifest, fixtures)
        errors.extend(correlations["errors"])
        warnings.extend(correlations["warnings"])
        if correlations["executed"]:
            fixture_execution["correlations_executed"] = correlations[
                "executed"]
        if correlations["skipped"]:
            fixture_execution["correlations_skipped"] = correlations[
                "skipped"]
    result["fixtures"] = fixture_execution

    deprecated = _list(manifest.get("deprecated"), "deprecated", errors)
    deprecated_ids: set[str] = set()
    for index, entry in enumerate(deprecated):
        label = f"deprecated[{index}]"
        item = _dict(entry, label, errors)
        did = _uuid(item.get("id"), f"{label}.id", errors)
        _text(item.get("date"), f"{label}.date", errors)
        _text(item.get("reason"), f"{label}.reason", errors)
        if did:
            if did in deprecated_ids:
                errors.append(f"{label}.id is duplicated")
            deprecated_ids.add(did)
        if item.get("replaced_by") is not None:
            replacement = _uuid(
                item.get("replaced_by"), f"{label}.replaced_by", errors)
            if replacement and replacement == did:
                errors.append(f"{label}.replaced_by cannot be itself")
    missing_ledger = sorted(deprecated_status_ids - deprecated_ids)
    if missing_ledger:
        errors.append(
            "deprecated rules need a deprecated ledger entry: "
            + ", ".join(missing_ledger))

    expected_pack_sha = _sha_bytes(_canonical({
        "files": sorted(file_entries, key=lambda item: item["path"]),
        "fixtures_sha256": fixtures_sha,
        "rules": sorted(rule_ids),
        "correlations": sorted(correlation_ids),
    }).encode("utf-8"))
    declared_pack_sha = _sha(manifest.get("pack_sha256"), "pack_sha256", errors)
    if declared_pack_sha is not None and declared_pack_sha != expected_pack_sha:
        errors.append("pack_sha256 does not match the manifest content")

    if public_key is not None:
        if not Path(public_key).is_file():
            errors.append(f"public key is missing: {public_key}")
        elif _verify_signature(root, manifest, public_key, errors):
            result["signature"] = "verified"
        else:
            result["signature"] = "invalid"
    elif (root / SIGNATURE_FILE).is_file():
        result["signature"] = "unverified"
        warnings.append(
            f"{SIGNATURE_FILE} is present but no --public-key was supplied")
    else:
        result["signature"] = "unsigned"

    result["counts"] = {
        "files": len(files),
        "rules": len(rule_ids),
        "correlations": len(correlation_ids),
        "deprecated": len(deprecated),
    }
    result["ok"] = not errors
    return result


def load_pack(path: str | Path,
              public_key: str | Path | None = None) -> dict:
    """Verify and return the manifest, or raise ContentPackError."""
    result = verify_pack(path, public_key=public_key)
    if not result["ok"]:
        raise ContentPackError("; ".join(result["errors"][:5]))
    return json.loads((Path(path) / "pack.json").read_text(encoding="utf-8"))
