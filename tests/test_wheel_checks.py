from __future__ import annotations

import pytest

import fixtures
import wheel_checks

VERSION = "50.0.2"


def test_macos_module_on_the_deployment_floor_passes():
    wheel_checks.validate_macho(fixtures.macho_x86_64(minos=13 << 16))


def test_macos_module_built_for_a_newer_floor_is_rejected():
    with pytest.raises(ValueError, match="macOS floor"):
        wheel_checks.validate_macho(fixtures.macho_x86_64(minos=14 << 16))


def test_arm64_mach_o_is_not_accepted_as_intel():
    data = bytearray(fixtures.macho_x86_64())
    data[4:8] = (0x0100000C).to_bytes(4, "little")  # cputype ARM64
    with pytest.raises(ValueError, match="Intel"):
        wheel_checks.validate_macho(bytes(data))


def test_arm64_pe_passes_and_x64_pe_is_rejected():
    wheel_checks.validate_pe_arm64(fixtures.pe_arm64())
    with pytest.raises(ValueError, match="ARM64"):
        wheel_checks.validate_pe_arm64(fixtures.pe_arm64(machine=0x8664))


def test_valid_macos_wheel_is_accepted():
    content = fixtures.wheel(VERSION, fixtures.macho_x86_64(), "_rust.abi3.so")
    assert wheel_checks.validate_wheel(content, "macos-x86_64", VERSION) == [
        "cryptography/hazmat/bindings/_rust.abi3.so"
    ]


def test_valid_windows_wheel_is_accepted():
    content = fixtures.wheel(VERSION, fixtures.pe_arm64(), "_rust.pyd")
    assert wheel_checks.validate_wheel(content, "windows-arm64", VERSION)


def test_wheel_for_another_version_is_rejected():
    content = fixtures.wheel("49.0.0", fixtures.macho_x86_64(), "_rust.abi3.so")
    with pytest.raises(ValueError, match="pinned distribution"):
        wheel_checks.validate_wheel(content, "macos-x86_64", VERSION)


def test_wheel_for_another_distribution_is_rejected():
    content = fixtures.wheel(VERSION, fixtures.macho_x86_64(), "_rust.abi3.so", distribution="evil")
    with pytest.raises(ValueError, match="pinned distribution"):
        wheel_checks.validate_wheel(content, "macos-x86_64", VERSION)


def test_wheel_without_native_module_is_rejected():
    content = fixtures.wheel(VERSION, b"print('no native code')", "helper.py")
    with pytest.raises(ValueError, match="no native modules"):
        wheel_checks.validate_wheel(content, "macos-x86_64", VERSION)


def test_unbundled_library_is_reported_but_system_and_self_are_not():
    identities = "/tmp/_rust.abi3.so\n/tmp/_rust.abi3.so\n"
    links = (
        "/tmp/_rust.abi3.so:\n"
        "\t/tmp/_rust.abi3.so (compatibility version 0.0.0)\n"
        "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n"
        "\t/opt/homebrew/lib/libssl.3.dylib (compatibility version 3.0.0)\n"
    )
    assert wheel_checks.unbundled_libraries(links, identities) == ["/opt/homebrew/lib/libssl.3.dylib"]


def test_windows_system_dlls_are_allowed_and_others_reported():
    dependents = "Image has the following dependencies:\n\n  KERNEL32.dll\n  ws2_32.dll\n  libcrypto.dll\n"
    assert wheel_checks.windows_external_libraries(dependents) == ["libcrypto.dll"]
