"""Dual verifier: a document is "Authentic" only if BOTH signatures are valid.

Usage:
  python dual_verify.py samples/income_certificate.pdf \
      samples/income_certificate.sig samples/income_certificate.ecdsa.sig \
      keys/public/authority_public.key keys/public/ecdsa_public.pem
"""
import sys
from pathlib import Path
from common import sha3_256_file
import verifier
import ecdsa_sig


def verify_dual(pdf_path, mldsa_sig, ecdsa_sig_path, mldsa_pub, ecdsa_pub):
    """Return (mldsa_ok, ecdsa_ok). Both must be True to accept the document."""
    try:
        mldsa_ok = verifier.verify_document(pdf_path, mldsa_sig, mldsa_pub)
    except Exception:                      # malformed signature counts as invalid
        mldsa_ok = False

    digest = sha3_256_file(pdf_path)
    try:
        ecdsa_ok = ecdsa_sig.verify_digest(digest, Path(ecdsa_sig_path).read_bytes(), ecdsa_pub)
    except Exception:
        ecdsa_ok = False
    return mldsa_ok, ecdsa_ok


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit("Usage: python dual_verify.py <pdf> <mldsa.sig> <ecdsa.sig> <mldsa.pub> <ecdsa.pub>")
    mldsa_ok, ecdsa_ok = verify_dual(*sys.argv[1:6])
    print("ML-DSA signature :", "valid" if mldsa_ok else "INVALID")
    print("ECDSA signature  :", "valid" if ecdsa_ok else "INVALID")
    ok = mldsa_ok and ecdsa_ok             # AND, never OR: forging needs breaking both
    print("Authentic" if ok else "Tampered")
    sys.exit(0 if ok else 1)
