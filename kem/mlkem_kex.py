"""Step 2 - Post-quantum key exchange with ML-KEM-768 (via liboqs-python).

A KEM is different from Diffie-Hellman:
  server: keygen -> publishes public key
  client: encapsulate(public key) -> (ciphertext, secret); sends ciphertext
  server: decapsulate(ciphertext) -> same secret
Role in the hybrid: this is the 'post-quantum half'.
"""
import oqs


def _pick_algorithm():
    """liboqs renamed Kyber768 -> ML-KEM-768; support both versions."""
    enabled = oqs.get_enabled_kem_mechanisms()
    for name in ("ML-KEM-768", "Kyber768"):
        if name in enabled:
            return name
    raise RuntimeError("Neither ML-KEM-768 nor Kyber768 is enabled in liboqs")


ALGORITHM = _pick_algorithm()


def server_keygen():
    """Return (kem_object, public_key_bytes). Keep kem_object: it holds the secret key."""
    kem = oqs.KeyEncapsulation(ALGORITHM)
    public_key = kem.generate_keypair()
    return kem, public_key


def client_encapsulate(server_public_key):
    """Return (ciphertext, shared_secret). Ciphertext goes to the server."""
    with oqs.KeyEncapsulation(ALGORITHM) as client_kem:
        ciphertext, shared_secret = client_kem.encap_secret(server_public_key)
    return ciphertext, shared_secret


def server_decapsulate(kem, ciphertext):
    """Recover the shared secret from the client's ciphertext."""
    return kem.decap_secret(ciphertext)


if __name__ == "__main__":  # standalone check for roadmap step 2
    kem, pub = server_keygen()
    ct, s_client = client_encapsulate(pub)
    s_server = server_decapsulate(kem, ct)
    print(f"{ALGORITHM} secrets match:", s_client == s_server)
