"""Classical half of the dual signature: ECDSA (curve P-256) over a SHA3-256 digest.

Mirrors authority.py: the private key lives in keys/private/, the public key in keys/public/.
"""
import os
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

PRIVATE_KEY_PATH = Path("keys/private/ecdsa_private.pem")
PUBLIC_KEY_PATH = Path("keys/public/ecdsa_public.pem")

# We already hashed the PDF ourselves, so tell ECDSA the input is a finished SHA3-256 digest.
_ALGORITHM = ec.ECDSA(Prehashed(hashes.SHA3_256()))


def generate_ecdsa_keys():
    """Create a P-256 key pair and write both halves to separate folders."""
    PRIVATE_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)

    private_key = ec.generate_private_key(ec.SECP256R1())
    PRIVATE_KEY_PATH.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    os.chmod(PRIVATE_KEY_PATH, 0o600)          # only the owner may read it
    PUBLIC_KEY_PATH.write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return PUBLIC_KEY_PATH


def sign_digest(digest):
    """Sign a 32-byte document hash with the ECDSA private key."""
    private_key = serialization.load_pem_private_key(
        PRIVATE_KEY_PATH.read_bytes(), password=None
    )
    return private_key.sign(digest, _ALGORITHM)


def verify_digest(digest, signature, public_key_path):
    """Return True if the ECDSA signature is valid, False otherwise."""
    public_key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
    try:
        public_key.verify(signature, digest, _ALGORITHM)
        return True
    except InvalidSignature:
        return False


if __name__ == "__main__":
    print("ECDSA public key written to", generate_ecdsa_keys())
