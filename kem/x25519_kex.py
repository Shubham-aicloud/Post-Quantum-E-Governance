"""Step 1 - Classical X25519 key exchange (elliptic-curve Diffie-Hellman).

Role in the hybrid: this is the 'classical half'. It is fast and trusted today,
but a large quantum computer running Shor's algorithm could break it.
"""
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def generate_keypair():
    """Return (private_key_object, public_key_bytes[32])."""
    private_key = X25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    return private_key, public_bytes


def derive_shared_secret(private_key, peer_public_bytes):
    """Combine our private key with the peer's public key -> 32-byte secret."""
    peer_public = X25519PublicKey.from_public_bytes(peer_public_bytes)
    return private_key.exchange(peer_public)


if __name__ == "__main__":  # standalone check for roadmap step 1
    a_priv, a_pub = generate_keypair()
    b_priv, b_pub = generate_keypair()
    s_a = derive_shared_secret(a_priv, b_pub)
    s_b = derive_shared_secret(b_priv, a_pub)
    print("X25519 secrets match:", s_a == s_b)
