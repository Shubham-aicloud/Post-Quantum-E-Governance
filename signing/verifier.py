"""Step 5 - Standalone verifier (CLI). Needs only the PDF, signature and PUBLIC key.

Usage:
  python verifier.py samples/income_certificate.pdf \
                     samples/income_certificate.sig \
                     keys/public/authority_public.key
Prints "Authentic" or "Tampered".
"""
import sys
from pathlib import Path
import oqs
from common import ALGORITHM, sha3_256_file


def verify_document(pdf_path, sig_path, public_key_path):
    """Return True if the signature matches this exact PDF and this public key."""
    digest = sha3_256_file(pdf_path)           # re-hash the PDF as received
    signature = Path(sig_path).read_bytes()
    public_key = Path(public_key_path).read_bytes()
    with oqs.Signature(ALGORITHM) as verifier:
        return verifier.verify(digest, signature, public_key)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: python verifier.py <file.pdf> <file.sig> <public.key>")
    ok = verify_document(*sys.argv[1:4])
    print("Authentic" if ok else "Tampered")
    sys.exit(0 if ok else 1)
