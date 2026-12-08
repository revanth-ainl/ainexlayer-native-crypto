"""Check the wheels collected for a release against the recipe before publishing.

    python scripts/verify_release.py --dir dist --write dist/SHA256SUMS

Every wheel the recipe names must be present exactly once, have the pinned
filename, pass wheel_checks, and be recorded in the checksum file that is
published next to it. Nothing extra may be present.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import recipe  # noqa: E402
import wheel_checks  # noqa: E402


def verify(spec: dict, directory: Path) -> dict[str, str]:
    """Return {filename: sha256} for the release, or raise on the first problem."""
    expected = {recipe.wheel_filename(spec, row["name"]): row["name"] for row in spec["targets"]}
    present = sorted(path.name for path in directory.glob("*.whl"))
    if sorted(expected) != present:
        raise ValueError(f"Expected wheels {sorted(expected)}, found {present}")
    digests: dict[str, str] = {}
    for filename, target in expected.items():
        content = (directory / filename).read_bytes()
        wheel_checks.validate_wheel(content, target, spec["cryptography"]["version"])
        digests[filename] = hashlib.sha256(content).hexdigest()
    return digests


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--write", type=Path, help="write a sha256sum-format file here")
    args = parser.parse_args(argv)
    digests = verify(recipe.load_manifest(), args.dir.resolve())
    if args.write:
        lines = [f"{digest}  {name}" for name, digest in sorted(digests.items())]
        args.write.write_text("\n".join(lines) + "\n", encoding="utf-8")
    for name, digest in sorted(digests.items()):
        print(f"{digest}  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
