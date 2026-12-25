# Release packaging

Oculi ships as a Python wheel/sdist and can optionally be frozen into
single-file binaries with PyInstaller.

## Build artifacts

```bash
python -m pip install build
python -m build --outdir dist
```

The `release` GitHub workflow builds the wheel/sdist and SHA-256 checksums on
tags or manual dispatch. It signs with GPG and fails closed when
`GPG_PRIVATE_KEY` is missing. PyPI upload uses Trusted Publishing (OIDC,
`id-token: write`, `pypi` environment) rather than an API token; the detached
GPG signatures are attached to the GitHub release, not uploaded to PyPI. The
same upload also attaches **PEP 740 digital attestations** — Sigstore-keyless
signatures binding each distribution to the workflow identity — which PyPI
verifies at upload time and surfaces as package provenance. Attestations are
only produced by the CI Trusted Publishing path; a manual `twine` upload cannot
carry them. Windows Authenticode and Apple notarization remain
separate release-operator steps.

Optional native binaries:

```bash
OCULI_BUILD_BINARIES=1 ./packaging/build-release.sh
```

The container image is built from `packaging/docker/` and published with
`packaging/publish-image.sh` (see [`docs/REGISTRY.md`](../docs/REGISTRY.md));
`packaging/zot/` is a LAN registry template.

PyInstaller is not a runtime dependency. The build script installs it only
when binaries are requested.

## Signing

Signing keys are never stored in this repository. Set the relevant
environment variables and the build script applies the signature after the
artifact is produced:

| Platform | Variable | Tool |
|---|---|---|
| macOS | `APPLE_SIGN_IDENTITY` | `codesign` |
| Windows | `WINDOWS_CERT_PATH`, `WINDOWS_CERT_PASSWORD` | `signtool` |
| Linux | `GPG_KEY_ID` | `gpg --detach-sign` |

Examples:

```bash
APPLE_SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" \
  OCULI_BUILD_BINARIES=1 ./packaging/build-release.sh
```

Windows signing must run in a Windows shell with the Windows SDK `signtool`
on `PATH`. macOS notarization/stapling is intentionally left to the release
operator after signing; it requires an Apple notarization credential.

## Services

The repository includes systemd units under `systemd/` and `systemd/user/`.
Windows and macOS service wrappers are environment-specific; use the native
service manager (NSSM/Task Scheduler or launchd) and point it at the installed
`oculi up`/`oculi server` command.

## Verification

```bash
sha256sum -c dist/SHA256SUMS
scripts/verify-release.sh dist
```

`verify-release.sh` fails closed: it requires a detached signature for every
artifact and for `SHA256SUMS`, imports the published key, and verifies each
signature. Use `--checksums-only` for a local build that has not been signed
yet.

The release is only as trustworthy as the key used to sign it; publish the
public key/fingerprint separately from the artifacts.
