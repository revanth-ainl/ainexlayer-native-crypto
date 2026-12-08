"""Load and check the reviewed build recipe in manifest.json.

Command line, used by the release workflow:

    python scripts/recipe.py check                # validate the manifest
    python scripts/recipe.py outputs >> "$GITHUB_OUTPUT"   # matrix and release tag
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "manifest.json"
SCHEMA = 1
TARGET_NAMES = ("macos-x86_64", "windows-arm64")
PYTHON_ABI = "cp311-abi3"
_VERSION = re.compile(r"\d+\.\d+\.\d+")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def load_manifest(path: Path = MANIFEST) -> dict[str, Any]:
    spec = json.loads(path.read_text(encoding="utf-8"))
    validate(spec)
    return spec


def validate(spec: dict[str, Any]) -> None:
    """Reject anything that is not an exact, HTTPS-pinned recipe."""
    if spec.get("schema") != SCHEMA:
        raise ValueError("Unsupported manifest schema")
    revision = spec.get("build_revision")
    if type(revision) is not int or revision < 1:
        raise ValueError("build_revision must be a positive integer")

    crypto = spec["cryptography"]
    version = crypto["version"]
    if not _VERSION.fullmatch(version):
        raise ValueError("cryptography.version must be X.Y.Z")
    sdist = crypto["sdist_url"]
    if not sdist.startswith("https://files.pythonhosted.org/") or not sdist.endswith(
        f"/cryptography-{version}.tar.gz"
    ):
        raise ValueError("cryptography sdist must be the PyPI file for the pinned version")
    if not _DIGEST.fullmatch(crypto["sha256"]):
        raise ValueError("cryptography.sha256 must be 64 lowercase hex characters")

    openssl = spec["openssl"]
    if not _VERSION.fullmatch(openssl["version"]):
        raise ValueError("openssl.version must be X.Y.Z")
    if not openssl["url"].startswith("https://github.com/openssl/openssl/releases/download/"):
        raise ValueError("openssl source must come from the OpenSSL project releases")
    if not _DIGEST.fullmatch(openssl["sha256"]):
        raise ValueError("openssl.sha256 must be 64 lowercase hex characters")

    if not _VERSION.fullmatch(spec["rust"]):
        raise ValueError("rust must be an exact X.Y.Z toolchain")
    if not re.fullmatch(r"\d+\.\d+", spec["macos_deployment_target"]):
        raise ValueError("macos_deployment_target must be X.Y")

    targets = spec["targets"]
    if sorted(t["name"] for t in targets) != sorted(TARGET_NAMES):
        raise ValueError("targets must be exactly macos-x86_64 and windows-arm64")
    for target in targets:
        for key in ("runner", "python_arch", "platform_tag", "rust_target", "openssl_configure"):
            if not target.get(key):
                raise ValueError(f"target {target.get('name')!r} is missing {key}")
        if not target["platform_tag"].startswith(("macosx_", "win_")):
            raise ValueError(f"target {target['name']!r} has an unexpected platform tag")


def target(spec: dict[str, Any], name: str) -> dict[str, Any]:
    for row in spec["targets"]:
        if row["name"] == name:
            return row
    raise KeyError(f"unknown target {name!r}")


def release_tag(spec: dict[str, Any]) -> str:
    return f"cryptography-{spec['cryptography']['version']}-{spec['build_revision']}"


def wheel_filename(spec: dict[str, Any], name: str) -> str:
    row = target(spec, name)
    return f"cryptography-{spec['cryptography']['version']}-{PYTHON_ABI}-{row['platform_tag']}.whl"


def matrix(spec: dict[str, Any]) -> dict[str, list[dict[str, str]]]:
    return {
        "include": [
            {"name": row["name"], "runner": row["runner"], "python_arch": row["python_arch"]}
            for row in spec["targets"]
        ]
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("check", "outputs"))
    args = parser.parse_args(argv)
    spec = load_manifest()
    if args.command == "check":
        print(f"manifest ok: cryptography {spec['cryptography']['version']} -> {release_tag(spec)}")
        return 0
    print(f"matrix={json.dumps(matrix(spec), separators=(',', ':'))}")
    print(f"tag={release_tag(spec)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
