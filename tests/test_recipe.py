from __future__ import annotations

import copy
import json

import pytest

import recipe

ROOT = recipe.ROOT


def spec() -> dict:
    return json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))


def test_checked_in_manifest_is_valid():
    loaded = recipe.load_manifest()
    assert recipe.release_tag(loaded) == "cryptography-50.0.2-1"


def test_wheel_filenames_follow_the_pinned_platform_tags():
    loaded = spec()
    assert recipe.wheel_filename(loaded, "macos-x86_64") == (
        "cryptography-50.0.2-cp311-abi3-macosx_13_0_x86_64.whl"
    )
    assert recipe.wheel_filename(loaded, "windows-arm64") == (
        "cryptography-50.0.2-cp311-abi3-win_arm64.whl"
    )


def test_matrix_lists_both_native_runners():
    matrix = recipe.matrix(spec())
    assert {(row["name"], row["runner"]) for row in matrix["include"]} == {
        ("macos-x86_64", "macos-15-intel"),
        ("windows-arm64", "windows-11-arm"),
    }


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda s: s.update(schema=2), "schema"),
        (lambda s: s.update(build_revision=0), "build_revision"),
        (lambda s: s["cryptography"].update(sdist_url="http://files.pythonhosted.org/x.tar.gz"), "sdist"),
        (lambda s: s["cryptography"].update(sha256="ABC"), "sha256"),
        (lambda s: s["openssl"].update(url="https://example.com/openssl.tar.gz"), "OpenSSL"),
        (lambda s: s.update(rust="stable"), "rust"),
        (lambda s: s["targets"].pop(), "exactly"),
        (lambda s: s["targets"][0].update(runner=""), "runner"),
    ],
)
def test_manifest_rejects_unpinned_or_foreign_sources(mutate, message):
    broken = copy.deepcopy(spec())
    mutate(broken)
    with pytest.raises(ValueError, match=message):
        recipe.validate(broken)
