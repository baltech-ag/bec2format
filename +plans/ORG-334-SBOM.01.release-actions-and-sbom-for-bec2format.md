# Release Actions and SBOM for bec2format

Ticket: ORG-334 (CRA: SBOM on every release)

## Situation

bec2format was released manually: a "[feature] Version X" commit bumped the
version in `pyproject.toml`, `package.json` (MicroPython mip manifest),
`uv.lock` and the install snippets in `README.md`, then a tag `vX.YY.ZZ` was
pushed by hand. The central SBOM generation of ci-scripts only runs inside the
Release Actions pipeline, so bec2format is moved onto that pipeline
(decision of the user: option 1, provided MicroPython compatibility is kept).

## Steps

1. **Release Actions onboarding** (one commit)
   - `VERSION` with the current version `1.05.00` (tag format `v1.05.00` stays).
   - `.github/workflows/org-release-actions.yml`: verbatim copy of the
     ci-scripts template (hash-checked by the pipeline).
   - `.github/workflows/repo-release-actions-deploy.yml`: no deployment, since
     consumers install directly from the git tag (pip/uv/mip); a single job
     only logs this.
   - invoke task `apply-version --version=X` (called via `tox -- apply-version`):
     writes the version into `pyproject.toml`, `package.json`, the README install
     snippets and refreshes `uv.lock` (`uv lock`).
   - tox: the windows runner has no `.python-version`-managed Python issue; tox
     calls `uv run --all-extras inv ...` as before.

2. **SBOM Variant 1** (one commit)
   - `.syft.yaml` (plain Syft config) switches central generation on.
   - `sbom-config.yaml` with `python-runtime: false`: bec2format is a library
     and ships no Python interpreter (`.python-version` is not exact anyway).
   - Inputs: only `uv.lock` (runtime deps without dev group and without the
     optional `aes` extra) -> no third-party components; the SBOM describes the
     library itself. `package.json` is a mip manifest, not npm; there is no
     `package-lock.json`, no Dockerfile, no shipped binaries.

## MicroPython compatibility

No library code changes. The mip manifest keeps its file list; only its
`version` is maintained by `apply-version`. The new files (`VERSION`,
`.syft.yaml`, `sbom-config.yaml`, `sbom.cdx.json`) are not listed in the
manifest and therefore never installed on MicroPython. The `[release]` commit
runs the existing CI (including the MicroPython verify jobs) before auto-merge.

## Verification

- Run `apply-version` locally with a test version, check the diff, revert.
- Run the ci-scripts generator (master, commit 994d2ab) locally with Syft
  1.58.0, then Grype on the result.
- Run tests and lint.

## Open points (not doable from the repo)

- GitHub repo variables `PROJECT`, `VERSION_TEMPLATE` (YouTrack project/version
  naming), "Allow auto-merge" and the bot/YouTrack secrets must be set up.
- SBOM location `sboms/` requested by the user: the generator writes
  `<project folder>/sbom.cdx.json`; a different location needs a change in
  ci-scripts.
