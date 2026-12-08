# ainexlayer-native-crypto

Reviewed, pinned `cryptography` wheels for the two platforms where PyPI has no
wheel for the pinned version:

- macOS on Intel (`macosx_13_0_x86_64`)
- Windows on ARM64 (`win_arm64`)

Everything else keeps using the standard PyPI wheels. Nothing here is a fork of
`cryptography`: the source is the PyPI sdist, pinned by SHA-256, and the only
additions are a reviewed build recipe and the checks in `scripts/`.

## What is in this repository

| Path | Purpose |
|---|---|
| `manifest.json` | The reviewed recipe: sdist and OpenSSL sources with SHA-256, Rust toolchain, deployment floor, build targets. |
| `scripts/build_wheel.py` | Builds one target on its native runner. Refuses unverified sources and invalid wheels. |
| `scripts/wheel_checks.py` | Checks metadata, native module architecture, macOS deployment floor and linked libraries. |
| `scripts/verify_release.py` | Gate before publishing: exactly the expected wheels, all checks passing, checksums written. |
| `scripts/proof_install.py` | Smoke test run in a fresh venv that contains only the wheel. |
| `scripts/recipe.py` | Validates `manifest.json`; prints the CI matrix and release tag. |
| `.github/workflows/release.yml` | Manual release pipeline (build, prove, verify, publish). |
| `.github/workflows/ci.yml` | Tests for the checks and the manifest on every change. |

## Consuming a release

Each release is a GitHub Release tagged `cryptography-<version>-<build_revision>`
with these assets:

- `cryptography-<version>-cp311-abi3-<platform>.whl` for each target
- `SHA256SUMS`, the checksums for the wheels
- `manifest.json`, the recipe that produced them
- `<target>.json`, one build record per target

Consumers pin the wheel URL and its SHA-256 in their own lock file and install
with `--require-hashes`. They do not need a package index or `--find-links`.

## Releasing

1. Change `manifest.json` (for example, bump `build_revision` for a rebuild).
2. Merge to `main`.
3. Run the **Build and release cryptography wheels** workflow manually.
4. A reviewer approves the `release` environment. The publish job runs only on
   `main`, refuses an existing tag, and attaches the assets above.

Published tags are never moved or replaced. A rebuild gets a new
`build_revision`.

## Verification

- `python -m pytest` runs the checks against synthetic wheels.
- `python scripts/recipe.py check` validates the manifest.
- Each release wheel is built on its own native runner, checked by
  `wheel_checks`, and installed into a fresh virtual environment that runs
  `proof_install.py` (OpenSSL version, known-answer hash, AES-GCM, Ed25519,
  X25519, RSA sign and verify).

Wheel bytes may not reproduce exactly across builders. The guarantee is that
each published wheel comes from a logged workflow run on a native runner and is
pinned by SHA-256, not that anyone else can rebuild identical bytes.

## Licensing

`cryptography` is distributed under Apache-2.0 OR BSD-3-Clause, and OpenSSL
under Apache-2.0. See `NOTICE`. The build recipe in this repository is
Apache-2.0, see `LICENSE`.

## Reporting problems

See `SECURITY.md`.
