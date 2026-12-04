#!/usr/bin/env python3
"""Offline supply-chain verifier for Ocelli.

Checks (all stdlib-only, no network):

* every container image in the enterprise/HA compose stacks, Dockerfiles, and
  CI service blocks is pinned to a ``@sha256:`` digest and present in
  ``config/container-images.txt``;
* the bundled Web assets contain no external URLs/CDNs/fonts;
* Python runtime code has no hard-coded external URL constants except the
  explicitly user-invoked GeoIP fetcher;
* compiled requirement locks are fully hash-pinned and match the ``.in``
  sources and ``pyproject.toml`` core dependencies;
* GitHub Actions in owned workflows are pinned to 40-hex commit SHAs.

``release.yml`` is owned by the release lead, so its tag-pinned actions are
reported as a known exception unless ``--strict-actions`` is used.
"""
from __future__ import annotations

import argparse
import ast
import re
import sys
import tomllib
from pathlib import Path

from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]

DIGEST_RE = re.compile(r"^[^\s@]+:[^\s@]+@sha256:[0-9a-f]{64}$")
FLOATING_RE = re.compile(r":latest(?:@|$)")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*[\"']?([^\"'\s#]+)")
FROM_RE = re.compile(r"^\s*FROM\s+([^\s]+)", re.IGNORECASE)
IMAGE_RE = re.compile(r"^\s*image:\s*[\"']?([^\"'\s#]+)")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+")

# SVG/XML namespace identifiers are not network fetches.
WEB_URL_ALLOW = (
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/1999/xlink",
    "http://www.w3.org/1999/xhtml",
    "https://www.w3.org/2000/svg",
    "https://www.w3.org/1999/xlink",
)

# Hard-coded runtime URLs that are deliberate. Keep narrow and justified.
PY_URL_ALLOW = {
    ("ocelli/geoip.py", "DBIP_BASE"): (
        "explicit opt-in `ocelli geoip fetch`; never called automatically"
    ),
    ("ocelli/saml.py", "NS_DS"): "XML signature namespace identifier, not fetched",
}

OWNED_WORKFLOWS = {
    ".github/workflows/test.yml",
    ".github/workflows/platform-trust.yml",
    ".github/workflows/enterprise-postgres.yml",
    ".github/workflows/security.yml",
}
RELEASE_WORKFLOW = ".github/workflows/release.yml"

COMPOSE_FILES = (
    "enterprise/docker-compose.yml",
    "enterprise/ha/docker-compose.yml",
)
DOCKERFILES = (
    "enterprise/ha/Dockerfile.patroni",
)
WORKFLOW_IMAGE_FILES = (
    ".github/workflows/enterprise-postgres.yml",
)

REQUIRED_LOCKS = ("runtime", "dev", "build", "ci")


def _rel(root: Path, path: Path) -> str:
    return str(path.relative_to(root))


def load_inventory(root: Path) -> set[str]:
    path = root / "config/container-images.txt"
    refs: set[str] = set()
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        refs.add(line)
    return refs


def _image_refs(root: Path) -> list[tuple[str, int, str]]:
    refs: list[tuple[str, int, str]] = []
    for rel in COMPOSE_FILES + WORKFLOW_IMAGE_FILES:
        path = root / rel
        for number, raw in enumerate(path.read_text().splitlines(), 1):
            line = raw.split("#", 1)[0]
            match = IMAGE_RE.match(line)
            if match:
                refs.append((rel, number, match.group(1)))
    for rel in DOCKERFILES:
        path = root / rel
        for number, raw in enumerate(path.read_text().splitlines(), 1):
            line = raw.split("#", 1)[0]
            match = FROM_RE.match(line)
            if match and match.group(1).lower() != "scratch":
                refs.append((rel, number, match.group(1)))
    return refs


def check_images(root: Path) -> list[str]:
    problems: list[str] = []
    inventory = load_inventory(root)
    if not inventory:
        problems.append("config/container-images.txt: inventory is empty")
    for ref in sorted(inventory):
        if not DIGEST_RE.match(ref):
            problems.append(
                f"config/container-images.txt: image is not digest-pinned: {ref}"
            )
        if FLOATING_RE.search(ref):
            problems.append(
                f"config/container-images.txt: floating ':latest' tag: {ref}"
            )
    seen: set[str] = set()
    for rel, number, ref in _image_refs(root):
        seen.add(ref)
        if not DIGEST_RE.match(ref):
            problems.append(f"{rel}:{number}: image is not digest-pinned: {ref}")
        if FLOATING_RE.search(ref):
            problems.append(f"{rel}:{number}: floating ':latest' tag: {ref}")
        if ref not in inventory:
            problems.append(
                f"{rel}:{number}: image missing from config/container-images.txt: {ref}"
            )
    for ref in sorted(inventory - seen):
        problems.append(
            "config/container-images.txt: image is not referenced by any compose "
            f"file/Dockerfile/CI service: {ref}"
        )
    return problems


def _web_files(root: Path) -> Iterable[Path]:
    base = root / "ocelli" / "web"
    for path in sorted(base.rglob("*")):
        if path.is_file() and path.suffix.lower() in {
            ".html", ".htm", ".js", ".mjs", ".css", ".svg",
        }:
            yield path


def _allowed_web_url(url: str) -> bool:
    for allowed in WEB_URL_ALLOW:
        if url == allowed:
            return True
        if url.startswith(allowed) and url[len(allowed):][:1] in ("/", "#", "?",):
            return True
    return False


def check_web_assets(root: Path) -> list[str]:
    problems: list[str] = []
    for path in _web_files(root):
        text = path.read_text(errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            for match in URL_RE.finditer(line):
                url = match.group(0).rstrip(".,;")
                if not _allowed_web_url(url):
                    problems.append(
                        f"{_rel(root, path)}:{number}: external URL in Web "
                        f"asset: {url}"
                    )
            if re.search(r"(?:src|href)\s*=\s*[\"']//", line, re.IGNORECASE):
                problems.append(
                    f"{_rel(root, path)}:{number}: protocol-relative asset URL"
                )
            if re.search(r"url\(\s*[\"']?(?:https?:)?//", line, re.IGNORECASE):
                problems.append(
                    f"{_rel(root, path)}:{number}: remote CSS url()/font"
                )
            if re.search(r"@import\s+(?:url\()?[\"']?(?:https?:)?//", line,
                         re.IGNORECASE):
                problems.append(
                    f"{_rel(root, path)}:{number}: remote CSS @import"
                )
    return problems


def _imported_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    return None


def check_python_runtime_urls(root: Path) -> list[str]:
    problems: list[str] = []
    for path in sorted((root / "ocelli").glob("*.py")):
        rel = _rel(root, path)
        tree = ast.parse(path.read_text(), filename=rel)
        for node in ast.walk(tree):
            targets: list[str] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets = [n for t in node.targets if (n := _imported_name(t))]
                value = node.value
            elif isinstance(node, ast.AnnAssign):
                targets = [n for n in [_imported_name(node.target)] if n]
                value = node.value
            if not targets or value is None:
                continue
            strings: list[str] = []
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                strings = [value.value]
            elif isinstance(value, (ast.Tuple, ast.List)):
                strings = [
                    elt.value for elt in value.elts
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                ]
            for text in strings:
                for match in URL_RE.finditer(text):
                    url = match.group(0).rstrip(".,;")
                    if not any((rel, name) in PY_URL_ALLOW for name in targets):
                        problems.append(
                            f"{rel}:{node.lineno}: hard-coded runtime URL "
                            f"constant {targets[0]}={url}"
                        )
            # Direct urlopen("http://...") is never acceptable.
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if re.search(r"url(?:open|retrieve)\(\s*[\"']https?://", line):
                problems.append(f"{rel}:{number}: direct remote urlopen literal")
    return problems


def _lock_entries(text: str) -> list[tuple[str, str]]:
    """Return (requirement-line, accumulated-hash-text) pairs."""
    entries: list[tuple[str, str]] = []
    current: str | None = None
    hashes = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if raw[:1].isspace() or line.startswith("--hash"):
            hashes += line
            continue
        if current is not None:
            entries.append((current, hashes))
        current = line
        hashes = line if "--hash=" in line else ""
    if current is not None:
        entries.append((current, hashes))
    return entries


def check_requirements(root: Path) -> list[str]:
    problems: list[str] = []
    pyproject = tomllib.loads((root / "pyproject.toml").read_text())
    core = {
        re.split(r"[<>=!~;\[]", dep, maxsplit=1)[0].strip().lower()
        for dep in pyproject["project"]["dependencies"]
    }
    runtime_in = root / "requirements/runtime.in"
    runtime_names = {
        re.split(r"[<>=!~;\[]", line.strip(), maxsplit=1)[0].lower()
        for line in runtime_in.read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    missing = core - runtime_names
    if missing:
        problems.append(
            "requirements/runtime.in: missing pyproject core dependencies: "
            + ", ".join(sorted(missing))
        )
    requires = pyproject.get("build-system", {}).get("requires", [])
    if not any(dep.startswith("hatchling==") for dep in requires):
        problems.append(
            "pyproject.toml: build-system hatchling is not pinned to an exact "
            f"version: {requires}"
        )
    for base in REQUIRED_LOCKS:
        lock = root / f"requirements/{base}.txt"
        source = root / f"requirements/{base}.in"
        if not lock.is_file():
            problems.append(f"requirements/{base}.txt: missing hash lock")
            continue
        if not source.is_file():
            problems.append(f"requirements/{base}.in: missing source file")
        entries = _lock_entries(lock.read_text())
        if not entries:
            problems.append(f"{_rel(root, lock)}: no pinned requirements found")
        for req, hashes in entries:
            if "==" not in req:
                problems.append(f"{_rel(root, lock)}: requirement is not pinned: {req}")
            if "--hash=sha256:" not in hashes:
                problems.append(
                    f"{_rel(root, lock)}: requirement has no sha256 hash: {req}"
                )
    return problems


def _workflow_uses(root: Path) -> list[tuple[str, int, str]]:
    uses: list[tuple[str, int, str]] = []
    for path in sorted((root / ".github/workflows").glob("*.yml")):
        rel = _rel(root, path)
        for number, raw in enumerate(path.read_text().splitlines(), 1):
            match = USES_RE.match(raw)
            if match:
                uses.append((rel, number, match.group(1)))
    return uses


def check_actions(root: Path, *, strict_actions: bool = False) -> list[str]:
    problems: list[str] = []
    for rel, number, ref in _workflow_uses(root):
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        if rel == RELEASE_WORKFLOW and not strict_actions:
            print(
                f"warning: {rel}:{number}: release workflow is lead-owned; "
                f"unpinned action reported but not failed: {ref}",
                file=sys.stderr,
            )
            continue
        if not re.search(r"@[0-9a-f]{40}$", ref):
            problems.append(
                f"{rel}:{number}: GitHub Action is not pinned to a commit SHA: {ref}"
            )
    return problems


def gather(
    root: Path = ROOT,
    *,
    check_action_pins: bool = False,
    strict_actions: bool = False,
) -> list[str]:
    problems: list[str] = []
    problems.extend(check_images(root))
    problems.extend(check_web_assets(root))
    problems.extend(check_python_runtime_urls(root))
    problems.extend(check_requirements(root))
    if check_action_pins or strict_actions:
        problems.extend(check_actions(root, strict_actions=strict_actions))
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--actions",
        action="store_true",
        help="also verify GitHub Action commit-SHA pins in owned workflows",
    )
    parser.add_argument(
        "--strict-actions",
        action="store_true",
        help="also fail on unpinned actions in the lead-owned release.yml",
    )
    args = parser.parse_args(argv)
    problems = gather(
        ROOT,
        check_action_pins=args.actions or args.strict_actions,
        strict_actions=args.strict_actions,
    )
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}")
        print(f"\n{len(problems)} supply-chain problem(s) found")
        return 1
    print("supply-chain verification OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
