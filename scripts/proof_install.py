"""Prove an installed cryptography wheel works on this machine.

Stand-alone on purpose: the release workflow runs it inside a fresh virtual
environment that contains only the wheel under test, not this repository.

    python proof_install.py --version 50.0.2 --openssl 4.0.3
"""

from __future__ import annotations

import argparse
import sys
from importlib.metadata import version as distribution_version


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--openssl", required=True)
    args = parser.parse_args()

    installed = distribution_version("cryptography")
    if installed != args.version:
        raise SystemExit(f"installed cryptography {installed}, expected {args.version}")

    from cryptography.hazmat.backends.openssl.backend import backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, padding, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    openssl_text = backend.openssl_version_text()
    if not openssl_text.startswith(f"OpenSSL {args.openssl} "):
        raise SystemExit(f"linked {openssl_text!r}, expected OpenSSL {args.openssl}")

    digest = hashes.Hash(hashes.SHA256())
    digest.update(b"abc")
    if digest.finalize().hex() != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
        raise SystemExit("SHA-256 known-answer test failed")

    aead = AESGCM(AESGCM.generate_key(bit_length=256))
    nonce = bytes(12)
    if aead.decrypt(nonce, aead.encrypt(nonce, b"proof", None), None) != b"proof":
        raise SystemExit("AES-GCM round trip failed")

    signer = ed25519.Ed25519PrivateKey.generate()
    signer.public_key().verify(signer.sign(b"proof"), b"proof")

    alice, bob = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    if alice.exchange(bob.public_key()) != bob.exchange(alice.public_key()):
        raise SystemExit("X25519 exchange failed")

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_key.public_key().verify(
        rsa_key.sign(b"proof", padding.PKCS1v15(), hashes.SHA256()),
        b"proof",
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    serialization.load_pem_public_key(
        rsa_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

    print(f"proof ok: cryptography {installed} on {openssl_text} ({sys.platform})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
