"""Synthetic wheels and headers for tests. No real binaries are built or shipped."""

from __future__ import annotations

import io
import struct
import zipfile


def macho_x86_64(minos: int = 13 << 16) -> bytes:
    """Minimal thin x86_64 Mach-O with one LC_BUILD_VERSION (macOS platform)."""
    build_version = struct.pack("<IIIIII", 0x32, 24, 1, minos, minos, 0)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, len(build_version), 0, 0)
    return header + build_version


def pe_arm64(machine: int = 0xAA64) -> bytes:
    """Minimal PE image with an ARM64 (or, for tests, any) machine field."""
    data = bytearray(0x100)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    return bytes(data)


def wheel(
    version: str,
    module: bytes,
    module_name: str,
    distribution: str = "cryptography",
) -> bytes:
    metadata = (
        f"Metadata-Version: 2.1\nName: {distribution}\nVersion: {version}\n"
    ).encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"cryptography-{version}.dist-info/METADATA", metadata)
        archive.writestr(f"cryptography/hazmat/bindings/{module_name}", module)
    return buffer.getvalue()
