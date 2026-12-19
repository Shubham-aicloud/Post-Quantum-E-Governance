"""Offline self-test (no sockets): proves the whole phase works and tampering is caught."""
from cryptography.exceptions import InvalidTag
import x25519_kex, mlkem_kex, hybrid_combiner, aead

x_priv_s, x_pub_s = x25519_kex.generate_keypair()
kem, kem_pub = mlkem_kex.server_keygen()
x_priv_c, x_pub_c = x25519_kex.generate_keypair()
ct, s_pq_c = mlkem_kex.client_encapsulate(kem_pub)

t = hybrid_combiner.transcript_hash(x_pub_s, kem_pub, x_pub_c, ct)
key_c = hybrid_combiner.combine(x25519_kex.derive_shared_secret(x_priv_c, x_pub_s), s_pq_c, t)
key_s = hybrid_combiner.combine(x25519_kex.derive_shared_secret(x_priv_s, x_pub_c),
                                mlkem_kex.server_decapsulate(kem, ct), t)
print("Session keys match:", key_c == key_s)

blob = aead.encrypt(key_c, b"test message")
print("Decrypts correctly:", aead.decrypt(key_s, blob) == b"test message")

tampered = blob[:-1] + bytes([blob[-1] ^ 1])
try:
    aead.decrypt(key_s, tampered)
    print("Tamper test: FAILED (should have raised)")
except InvalidTag:
    print("Tamper test: modified ciphertext rejected")
