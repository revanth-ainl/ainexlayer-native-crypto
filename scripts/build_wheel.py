"""Build the reviewed cryptography wheel for one native target.

Run on the matching native builder: Intel macOS for macos-x86_64, Windows ARM64
for windows-arm64. Every source is fetched over HTTPS and checked against its
pinned SHA-256 before any of its build scripts run. The finished wheel must pass
wheel_checks before it is written, and it is never published from this script.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import recipe  # noqa: E402
import wheel_checks  # noqa: E402

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_MAX_SOURCE_BYTES = 64 * 1024 * 1024


def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=CREATE_NO_WINDOW,
        **kwargs,
    )


def download_verified(url: str, digest: str, destination: Path) -> None:
    """Fetch one pinned HTTPS source and refuse it unless its digest matches."""
    if not url.startswith("https://") or not recipe._DIGEST.fullmatch(digest):
        raise ValueError("A pinned HTTPS source and SHA-256 are required")
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - HTTPS checked above
        content = response.read(_MAX_SOURCE_BYTES + 1)
    if len(content) > _MAX_SOURCE_BYTES:
        raise ValueError("Source is larger than the reviewed limit")
    if hashlib.sha256(content).hexdigest() != digest:
        raise ValueError(f"SHA-256 mismatch for {url}")
    destination.write_bytes(content)


def host_target(spec: dict[str, Any]) -> str:
    machine = platform.machine().lower()
    if sys.platform == "darwin" and machine in {"x86_64", "amd64"}:
        return "macos-x86_64"
    if sys.platform == "win32" and machine in {"arm64", "aarch64"}:
        return "windows-arm64"
    raise RuntimeError("Build on a native Intel macOS or Windows ARM64 machine")


def verify_native_links(wheel: Path, target: str, scratch: Path) -> None:
    """Confirm each native module imports only what the wheel ships or the OS provides."""
    with zipfile.ZipFile(wheel) as archive:
        for index, name in enumerate(n for n in archive.namelist() if n.endswith((".so", ".pyd"))):
            binary = scratch / f"{index}-{Path(name).name}"
            binary.write_bytes(archive.read(name))
            if target == "macos-x86_64":
                links = run(["otool", "-L", str(binary)], capture_output=True).stdout
                identities = run(["otool", "-D", str(binary)], capture_output=True).stdout
                outside = wheel_checks.unbundled_libraries(links, identities)
            else:
                links = run(["dumpbin", "/dependents", str(binary)], capture_output=True).stdout
                outside = wheel_checks.windows_external_libraries(links)
            if outside:
                raise RuntimeError(f"Wheel imports libraries it does not ship: {outside}")


def build(spec: dict[str, Any], target: str, output: Path) -> Path:
    row = recipe.target(spec, target)
    if host_target(spec) != target:
        raise RuntimeError(f"Target {target} must be built on its own native runner")
    output.mkdir(parents=True, exist_ok=True)
    if list(output.glob("*.whl")):
        raise RuntimeError("The output directory already contains wheels")

    env = os.environ.copy()
    env["RUSTUP_TOOLCHAIN"] = spec["rust"]
    env["OPENSSL_STATIC"] = "1"
    # The build is native: host and target are the same triple, so cargo must not
    # be given --target (forcing it breaks proc-macro resolution on Intel macOS).
    env.pop("CARGO_BUILD_TARGET", None)
    if target == "macos-x86_64":
        env["MACOSX_DEPLOYMENT_TARGET"] = spec["macos_deployment_target"]
    run(["rustup", "toolchain", "install", spec["rust"], "--profile", "minimal"])
    run(["rustup", "target", "add", row["rust_target"], "--toolchain", spec["rust"]])

    crypto_version = spec["cryptography"]["version"]
    with tempfile.TemporaryDirectory(prefix="native-crypto-build-") as raw:
        scratch = Path(raw)
        download_verified(spec["openssl"]["url"], spec["openssl"]["sha256"], scratch / "openssl.tar.gz")
        download_verified(spec["cryptography"]["sdist_url"], spec["cryptography"]["sha256"],
                          scratch / "cryptography.tar.gz")
        with tarfile.open(scratch / "openssl.tar.gz") as archive:
            archive.extractall(scratch / "source", filter="data")
        source = scratch / "source" / f"openssl-{spec['openssl']['version']}"
        prefix = scratch / "openssl"
        env["OPENSSL_DIR"] = str(prefix)
        run(
            ["perl", "Configure", row["openssl_configure"], "no-shared", "no-tests",
             f"--prefix={prefix}", "--libdir=lib"],
            cwd=source,
            env=env,
        )
        make = "make" if target == "macos-x86_64" else "nmake"
        run([make, *(["-j2"] if make == "make" else [])], cwd=source, env=env)
        run([make, "install_sw"], cwd=source, env=env)
        run(
            [sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-cache-dir",
             "--config-settings=build-args=--locked --features=pyo3/abi3-py311",
             "--wheel-dir", str(output), str(scratch / "cryptography.tar.gz")],
            env=env,
        )

        expected = recipe.wheel_filename(spec, target)
        built = sorted(output.glob(f"cryptography-{crypto_version}-{recipe.PYTHON_ABI}-*.whl"))
        if [path.name for path in built] != [expected]:
            raise RuntimeError(f"Expected exactly {expected}, built {[p.name for p in built]}")
        wheel = built[0]
        content = wheel.read_bytes()
        wheel_checks.validate_wheel(content, target, crypto_version)
        verify_native_links(wheel, target, scratch)

    record = {
        "target": target,
        "filename": wheel.name,
        "sha256": hashlib.sha256(content).hexdigest(),
        "cryptography": crypto_version,
        "openssl": spec["openssl"]["version"],
        "rust": spec["rust"],
        "release_tag": recipe.release_tag(spec),
        "python": sys.version.split()[0],
        "runner": os.environ.get("RUNNER_NAME", "local"),
    }
    (output / f"{target}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2), flush=True)
    return wheel


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", required=True, choices=sorted(recipe.TARGET_NAMES))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    build(recipe.load_manifest(), args.target, args.output.resolve())
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
