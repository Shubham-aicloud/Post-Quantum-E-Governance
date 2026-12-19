"""Shared helpers used by BOTH the signing authority and the standalone verifier.

Kept tiny on purpose: the verifier imports only this file, so it never
needs access to anything that touches the private key.
"""
import hashlib
import oqs


def pick_algorithm():
    """liboqs renamed Dilithium3 -> ML-DSA-65; support both versions."""
    enabled = oqs.get_enabled_sig_mechanisms()
    for name in ("ML-DSA-65", "Dilithium3"):
        if name in enabled:
            return name
    raise RuntimeError("Neither ML-DSA-65 nor Dilithium3 is enabled in liboqs")


ALGORITHM = pick_algorithm()


def sha3_256_file(path):
    """Return the SHA3-256 digest (32 bytes) of a file, read in chunks."""
    h = hashlib.sha3_256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.digest()
