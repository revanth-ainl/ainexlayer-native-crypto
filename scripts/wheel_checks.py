"""Checks that a built cryptography wheel is the one this recipe asked for.

A wheel passes only if its metadata names the pinned version, it contains the
native module, every native module has the expected architecture, and macOS
modules still load on the deployment floor. Imports of libraries that are not
shipped in the wheel (other than system libraries) are rejected too.
"""

from __future__ import annotations

import email.parser
import io
import struct
import zipfile

# Thin Intel Mach-O 64-bit header: magic and CPU type (x86_64).
_MACHO_MAGIC_X86_64 = (0xFEEDFACF, 0x01000007)
_LC_VERSION_MIN_MACOSX = 0x24
_LC_BUILD_VERSION = 0x32
_MACOS_PLATFORM = 1
_PE_ARM64 = 0xAA64

# DLLs a static OpenSSL build may import from Windows itself.
_WINDOWS_SYSTEM_DLLS = frozenset({
    "python3.dll",
    "kernel32.dll",
    "advapi32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "crypt32.dll",
    "ncrypt.dll",
    "ntdll.dll",
    "ws2_32.dll",
    "user32.dll",
    "vcruntime140.dll",
    "ucrtbase.dll",
})


def validate_macho(data: bytes, max_minos: int = 13 << 16) -> None:
    """Thin x86_64 Mach-O whose deployment floor is at most ``max_minos``."""
    if len(data) < 32 or struct.unpack_from("<II", data) != _MACHO_MAGIC_X86_64:
        raise ValueError("Native Mac module must be a thin Intel Mach-O")
    count, command_bytes = struct.unpack_from("<II", data, 16)
    if 32 + command_bytes > len(data):
        raise ValueError("Invalid Mach-O load command extent")
    position, versions = 32, []
    for _ in range(count):
        if position + 8 > 32 + command_bytes:
            raise ValueError("Invalid Mach-O load command")
        command, size = struct.unpack_from("<II", data, position)
        if size < 8 or position + size > 32 + command_bytes:
            raise ValueError("Invalid Mach-O load command size")
        if command == _LC_BUILD_VERSION and size >= 24:
            system, minimum = struct.unpack_from("<II", data, position + 8)
            if system != _MACOS_PLATFORM:
                raise ValueError("Expected a macOS deployment target")
            versions.append(minimum)
        elif command == _LC_VERSION_MIN_MACOSX and size >= 16:
            versions.append(struct.unpack_from("<I", data, position + 8)[0])
        position += size
    if not versions or any(version > max_minos for version in versions):
        raise ValueError("Native Mac module must load on the reviewed macOS floor")


def validate_pe_arm64(data: bytes) -> None:
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Expected a Windows PE module")
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset + 6 > len(data) or data[offset : offset + 4] != b"PE\0\0":
        raise ValueError("Invalid PE header")
    if struct.unpack_from("<H", data, offset + 4)[0] != _PE_ARM64:
        raise ValueError("Native Windows module must be ARM64")


def unbundled_libraries(links: str, identities: str) -> list[str]:
    """Dependencies of a Mach-O module that are neither its own nor system libraries.

    ``otool -D`` output lists the module's own install name first, and
    ``otool -L`` repeats it, so that name is excluded.
    """
    own_names = {line.strip() for line in identities.splitlines()[1:] if line.strip()}
    dependencies = [line.strip().split(" ", 1)[0] for line in links.splitlines()[1:]]
    return [
        path
        for path in dependencies
        if path not in own_names and not path.startswith(("/usr/lib/", "/System/Library/"))
    ]


def windows_external_libraries(dependents: str) -> list[str]:
    """DLL imports outside the Windows system set (``dumpbin /dependents`` output)."""
    imports = [
        line.strip().lower()
        for line in dependents.splitlines()
        if line.strip().lower().endswith(".dll")
    ]
    return [
        name
        for name in imports
        if name not in _WINDOWS_SYSTEM_DLLS and not name.startswith("api-ms-win-")
    ]


def validate_wheel(content: bytes, target: str, version: str) -> list[str]:
    """Return the native module names after checking the wheel for ``target``."""
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        metadata = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
        if len(metadata) != 1:
            raise ValueError("Wheel must describe exactly one distribution")
        fields = email.parser.BytesParser().parsebytes(archive.read(metadata[0]))
        if fields.get_all("Name") != ["cryptography"] or fields.get_all("Version") != [version]:
            raise ValueError("Wheel metadata does not match the pinned distribution")
        modules = [name for name in archive.namelist() if name.endswith((".so", ".pyd"))]
        if not modules:
            raise ValueError("Wheel has no native modules")
        for name in modules:
            data = archive.read(name)
            if target == "macos-x86_64":
                validate_macho(data)
            elif target == "windows-arm64":
                validate_pe_arm64(data)
            else:
                raise ValueError(f"Unknown target {target!r}")
    return modules
