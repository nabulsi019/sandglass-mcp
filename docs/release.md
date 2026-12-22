# Releasing a version

Sandglass has one version number (#189): `version` in `pyproject.toml`. The
installed package's metadata carries it, `sandglass --version` prints it, and
the git tag of a release is `v` plus it (`0.6.0` → `v0.6.0`).

## What runs where

[`.github/workflows/release.yml`](../.github/workflows/release.yml) has two
jobs. Neither is a required check; `ci.yml` and `sandbox.yml` are unchanged.

| Job | When it runs | What it does |
|---|---|---|
| `verify` | every `v*` tag push | fails if the tag isn't `v` + `pyproject.toml`'s version; builds the sandbox image. Pushes nothing. |
| `publish-image` | only when the owner starts it by hand (Actions → Release → Run workflow) on a commit of `main`, and approves the `release` environment | builds the image for `linux/amd64` and `linux/arm64`, pushes `ghcr.io/nabulsi019/sandglass-sandbox:<version>`, and writes the multi-arch index digest to the job summary and the `image-digest` artifact |

A tag never publishes anything. `publish-image` refuses to run for anyone
but the owner, in a fork, or on a commit that isn't on `main`
(`git merge-base --is-ancestor`). The autonomous run never dispatches it.

[`.github/workflows/pypi.yml`](../.github/workflows/pypi.yml) (#51) is a
separate file, so one "Run workflow" click can never publish both the image
and the package:

| Job | When it runs | What it does |
|---|---|---|
| `build-dist` | every `v*` tag push | fails if the tag isn't `v` + the version or `image_digests.json` has no digest for it; `uv build`; checks the wheel and sdist (`scripts/check_dist.py --require-digest`); installs the wheel in a fresh venv outside the checkout and checks `sandglass --version`; uploads `dist/` as an artifact. Publishes nothing. |
| `build` | only when the owner starts it by hand (Actions → PyPI → Run workflow, "Use workflow from" the `vX` **tag**) | refuses unless the ref is a tag, its commit is on `main`, the tag is `v` + the version and the digest is recorded; the same build and checks; uploads `dist/` as the `pypi-dist` artifact. Has no `id-token`, so nothing in it can publish. |
| `publish-pypi` | after `build`, once the owner approves the `pypi` environment | downloads `pypi-dist` and only runs PyPI trusted publishing (`pypa/gh-action-pypi-publish`, pinned to a commit of `release/v1`; a short-lived OIDC token: no token or secret in the repository) |

`build` and `publish-pypi` run only in this repository and only when both
the actor and the triggering actor (whoever started or re-runs the run) are
the owner.

On every PR, [`.github/workflows/package.yml`](../.github/workflows/package.yml)
(job `wheel`, not required) runs the same build, contents check (without
the digest: digests are recorded only at release time) and fresh-venv
`sandglass --version`. Locally:

```bash
uv build && python3 scripts/check_dist.py dist
```

The wheel holds the `sandglass` package, the policy templates (copied at
build time from `policies/templates/` to `sandglass/policy_templates/`), the
runtime baselines, the four helpers the image is checked against and
`image_digests.json`. The sdist holds only `sandglass/`,
`policies/templates/`, README, LICENSE, NOTICE and `pyproject.toml`: never
the test servers or the decoy home's fake keys.

A tag push runs the workflows of the **tagged commit**. v0.5.0 and v0.5.1
were tagged on commits without `release.yml`, so `verify` never ran for
them; the next tag pushed will be the first one it checks.

## The order, for version X

1. **Bump the version** in a PR: `version = "X"` in `pyproject.toml`, then
   `uv lock` (both required checks run `uv sync --locked`). Merge it.
2. **Owner: publish the image.** Actions → Release → Run workflow, on
   `main` at that commit; approve the `release` environment. Copy the digest
   (`sha256:...`) from the job summary.
3. **Owner: record the digest** in a PR that adds `"X": "sha256:..."` to
   [`sandglass/image_digests.json`](../sandglass/image_digests.json). Merge it.
4. **Tag** that merge commit `vX` and push the tag. `verify` checks the tag
   against the version and builds the image; `build-dist` builds and checks
   the wheel and sdist.
5. **Owner: paste the digest into the GitHub release** for `vX`, with the
   image name `ghcr.io/nabulsi019/sandglass-sandbox:X`.
6. <a id="pypi"></a>**Owner: publish to PyPI.** Actions → PyPI → Run
   workflow, "Use workflow from": Tags → `vX`; approve the `pypi`
   environment. Then, in a fresh venv:
   `pip install sandglass-mcp==X && sandglass --version`.

If step 3 is forgotten, the image side still works (Sandglass prints the
build command instead of pulling, see below), but `build-dist` and
`publish-pypi` fail: no wheel ships without its image digest.

## How Sandglass finds its image

Before anything runs in a container, `sandbox.ensure_image()`:

1. **Local image first.** If `docker image inspect sandglass-sandbox`
   succeeds, that image is used as it is and nothing is pulled. This is
   what `scripts/check_fixtures.py` and CI use (they build the image).
2. **Else pull by digest.** If `sandglass/image_digests.json` has a digest
   for this version, Sandglass runs
   `docker pull ghcr.io/nabulsi019/sandglass-sandbox@<digest>`. A pull only
   downloads layers, and Docker itself checks the content against the
   digest. As a second check, the pulled image's `RepoDigests` must contain
   the recorded digest; if not, the image is refused (exit 3, INCOMPLETE,
   the message names both digests) and never tagged, so nothing runs in it.
   On a match it is tagged `sandglass-sandbox`, so every `docker run`
   argument stays the same.
3. **Else build.** With no recorded digest, or a pull that fails (no
   network, a private package, no login), Sandglass stops with the exact
   command: `docker build -t sandglass-sandbox .` in a checkout, or
   `docker build -t sandglass-sandbox https://github.com/nabulsi019/sandglass-mcp.git#vX`
   otherwise.

After that, the image freshness check (#159, the sha256 of the launcher,
sink, relay and DNS recorder in the image against this checkout) runs as
before.

A pulled image stays tagged `sandglass-sandbox`. To pull a newer one later,
remove it first: `docker rmi sandglass-sandbox`, then run Sandglass again.

## Owner queue (one-time setup)

Both environments must exist before the first dispatch:

- Create the GitHub environment `release` (Settings → Environments) with
  yourself as the required reviewer, and deployment branches and tags
  limited to `main` and `v*`.
- Create the GitHub environment `pypi` the same way: yourself as the
  required reviewer, deployment branches and tags limited to `main` and `v*`.
- Check that the name `sandglass-mcp` is free on PyPI
  (<https://pypi.org/project/sandglass-mcp/> should be a 404).
- Add a trusted publisher on PyPI (Account → Publishing → Add a new pending
  publisher, since the project doesn't exist yet): PyPI project name
  `sandglass-mcp`, owner `nabulsi019`, repository `sandglass-mcp`, workflow
  `pypi.yml`, environment `pypi`. No API token is created or stored.
- After the first push, make the GHCR package
  `ghcr.io/nabulsi019/sandglass-sandbox` public (Package settings →
  Change visibility); until then pulls fail and users get the build command.
