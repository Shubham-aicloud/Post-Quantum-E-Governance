"""Step 3 - Hybrid combiner: X25519 secret || ML-KEM secret -> HKDF-SHA256 -> session key.

Security argument ("secure if EITHER algorithm holds"):
HKDF behaves like a random function of its whole input. If an attacker breaks
only one of the two secrets, the other still gives the input enough
unpredictability, so the derived key stays unpredictable.
"""
import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_LABEL = b"PQ-eGov hybrid X25519+ML-KEM-768 v1"


def transcript_hash(*public_values):
    """Hash every public value exchanged (public keys, ciphertext).

    Mixing this into the KDF binds the session key to this exact handshake,
    so tampering with any public value makes the two sides derive different keys.
    """
    h = hashlib.sha256()
    for value in public_values:
        h.update(len(value).to_bytes(4, "big"))  # length prefix avoids ambiguity
        h.update(value)
    return h.digest()


def combine(secret_classical, secret_pq, transcript):
    """Concatenate both secrets and derive one 32-byte AES-256 key."""
    input_key_material = secret_classical + secret_pq
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,                       # 32 bytes = AES-256
        salt=None,
        info=PROTOCOL_LABEL + transcript,
    )
    return hkdf.derive(input_key_material)
