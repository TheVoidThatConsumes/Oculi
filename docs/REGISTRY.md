# Registry publication

Oculi's container image reaches a site through three channels. They do not
compete: the **archive is canonical**, a registry is convenience.

| Channel | Job | Serves |
|---|---|---|
| OCI archive (`docker save`, `scripts/offline-bundle.sh`) | the artifact itself | fully disconnected installs |
| zot on the LAN (`packaging/zot/`) | local registry | same-LAN fleets, air-gapped sites after seeding |
| GHCR (`ghcr.io/thevoidthatconsumes/oculi`) | public mirror | evaluation, CI, `docker pull` |

Tags are mutable; **digests are the identity**. Every deployment reference
should pin a digest, the same way `offline-bundle.sh` refuses tag-only images.

## Publishing

Tagged releases run `.github/workflows/release.yml`: after the artifacts are
signed, the `publish-image` job pushes `linux/amd64` + `linux/arm64` to GHCR,
records the manifest digest and GPG-signs it. The digest record
(`oculi-image-<tag>.digest` + `.asc`) is uploaded as an artifact.

To publish by hand:

```bash
ghcr() { echo "$GITHUB_TOKEN" | docker login ghcr.io -u "$USER" --password-stdin; }
packaging/publish-image.sh ghcr.io/thevoidthatconsumes/oculi 0.3.0
```

`PUSH=0` builds locally without pushing; `SIGN=0` skips GPG; `PLATFORMS`
selects buildx platforms (multi-platform requires `PUSH=1`).

## Verifying

```bash
gpg --verify oculi-image-0.3.0.digest.asc oculi-image-0.3.0.digest
cat oculi-image-0.3.0.digest      # ghcr.io/.../oculi@sha256:...
docker pull "$(cat oculi-image-0.3.0.digest)"
docker inspect --format '{{index .RepoDigests 0}}' ghcr.io/thevoidthatconsumes/oculi:0.3.0
```

The last two must agree: a mismatch means the tag moved.

## zot on the LAN

`packaging/zot/` holds a tested configuration (`config.json`, compose file):

1. Mint a certificate for the registry host from the Oculi CA - clients
   already trust it for the console, so no new trust step:
   `python packaging/docker/mintcert.py <oculi-data-dir> <registry-host>`
   and place `lan.crt`/`lan.key` in `packaging/zot/tls/`.
2. `htpasswd -nbB oculi-pull '<password>' > htpasswd`
3. `docker compose up -d` (reads `config.json`, `htpasswd`, `tls/`).

The config keeps `"compat": ["docker2s2"]`: zot 2.x rejects the Docker
schema-2 manifest that the Docker daemon still sends (HTTP 415) without it.
Storage is `/var/lib/zot` - back it up like any data directory.

Seeding an air-gapped site: push the digest-pinned image to zot on the
connected side, copy the storage volume (or `skopeo copy` between registries),
start zot there, pull. No internet is ever needed.
