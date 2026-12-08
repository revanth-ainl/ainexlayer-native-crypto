from __future__ import annotations

import json

import pytest

import fixtures
import recipe
import verify_release


def populate(directory, spec):
    for row in spec["targets"]:
        if row["name"] == "macos-x86_64":
            module = fixtures.macho_x86_64()
        else:
            module = fixtures.pe_arm64()
        content = fixtures.wheel(spec["cryptography"]["version"], module, "_rust.abi3.so")
        (directory / recipe.wheel_filename(spec, row["name"])).write_bytes(content)


@pytest.fixture
def spec():
    return json.loads((recipe.ROOT / "manifest.json").read_text(encoding="utf-8"))


def test_release_with_both_wheels_is_verified(tmp_path, spec):
    populate(tmp_path, spec)
    digests = verify_release.verify(spec, tmp_path)
    assert sorted(digests) == sorted(recipe.wheel_filename(spec, r["name"]) for r in spec["targets"])
    assert all(len(value) == 64 for value in digests.values())


def test_missing_wheel_blocks_the_release(tmp_path, spec):
    populate(tmp_path, spec)
    (tmp_path / recipe.wheel_filename(spec, "windows-arm64")).unlink()
    with pytest.raises(ValueError, match="Expected wheels"):
        verify_release.verify(spec, tmp_path)


def test_extra_file_blocks_the_release(tmp_path, spec):
    populate(tmp_path, spec)
    (tmp_path / "cryptography-50.0.2-cp311-abi3-manylinux.whl").write_bytes(b"x")
    with pytest.raises(ValueError, match="Expected wheels"):
        verify_release.verify(spec, tmp_path)


def test_wheel_that_fails_the_native_checks_blocks_the_release(tmp_path, spec):
    populate(tmp_path, spec)
    bad = fixtures.wheel("50.0.2", fixtures.macho_x86_64(minos=14 << 16), "_rust.abi3.so")
    (tmp_path / recipe.wheel_filename(spec, "macos-x86_64")).write_bytes(bad)
    with pytest.raises(ValueError, match="macOS floor"):
        verify_release.verify(spec, tmp_path)
