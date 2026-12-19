"""Step 4 - AES-256-GCM authenticated encryption with the derived session key."""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12  # standard 96-bit GCM nonce


def encrypt(key, plaintext, associated_data=b""):
    """Return nonce || ciphertext+tag. A fresh random nonce per message."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, associated_data)


def decrypt(key, blob, associated_data=b""):
    """Raises cryptography.exceptions.InvalidTag if anything was modified."""
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
