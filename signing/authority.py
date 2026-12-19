
"""Step 1 + 4 - The signing authority.

* Generates the ML-DSA key pair.
* Stores the PRIVATE key in keys/private/ (owner-only permissions) -
  nothing else in the project reads from that folder except signing.
* Stores the PUBLIC key in keys/public/ - this is the file you "publish"
  (later, the web portal simply serves it for download).
* Validates that the stored public and private keys belong together.
"""

import os
from pathlib import Path

import oqs

from common import ALGORITHM


PRIVATE_KEY_PATH = Path("keys/private/authority_private.key")
PUBLIC_KEY_PATH = Path("keys/public/authority_public.key")


def generate_authority_keys():
    """Create a fresh key pair and write both halves to separate folders."""

    PRIVATE_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)

    with oqs.Signature(ALGORITHM) as signer:
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()

    PRIVATE_KEY_PATH.write_bytes(secret_key)
    os.chmod(PRIVATE_KEY_PATH, 0o600)

    PUBLIC_KEY_PATH.write_bytes(public_key)

    return PUBLIC_KEY_PATH


def validate_authority_keys():
    """Check whether the stored public and private keys match."""

    if not PRIVATE_KEY_PATH.is_file():
        raise FileNotFoundError(
            f"Authority private key not found: {PRIVATE_KEY_PATH}"
        )

    if not PUBLIC_KEY_PATH.is_file():
        raise FileNotFoundError(
            f"Authority public key not found: {PUBLIC_KEY_PATH}"
        )

    secret_key = PRIVATE_KEY_PATH.read_bytes()
    public_key = PUBLIC_KEY_PATH.read_bytes()

    if not secret_key or not public_key:
        raise ValueError("Authority key file is empty.")

    challenge = (
        b"Post-Quantum E-Governance Authority Key Pair Validation"
    )

    try:
        with oqs.Signature(
            ALGORITHM,
            secret_key=secret_key
        ) as signer:
            test_signature = signer.sign(challenge)

        with oqs.Signature(ALGORITHM) as verifier:
            valid = verifier.verify(
                challenge,
                test_signature,
                public_key
            )

    except Exception as exc:
        raise RuntimeError(
            "Could not validate the authority key pair."
        ) from exc

    if not valid:
        raise ValueError(
            "Authority public and private keys do not match."
        )

    return True


def sign_digest(digest):
    """Sign a document hash with the authority's private key."""

    secret_key = PRIVATE_KEY_PATH.read_bytes()

    with oqs.Signature(
        ALGORITHM,
        secret_key=secret_key
    ) as signer:
        return signer.sign(digest)


if __name__ == "__main__":
    path = generate_authority_keys()

    print(f"Algorithm   : {ALGORITHM}")
    print(f"Private key : {PRIVATE_KEY_PATH}  (keep secret, never commit)")
    print(f"Public key  : {path}  (publish this)")
