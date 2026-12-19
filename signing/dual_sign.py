"""Stretch goal - Dual signature: ML-DSA (post-quantum) + ECDSA (classical) on the SAME hash.

Usage:  python dual_sign.py samples/income_certificate.pdf
Output: samples/income_certificate.sig         (ML-DSA)
        samples/income_certificate.ecdsa.sig   (ECDSA)
"""
import sys
from pathlib import Path
from common import sha3_256_file
import authority
import ecdsa_sig


def dual_sign_pdf(pdf_path):
    pdf_path = Path(pdf_path)
    digest = sha3_256_file(pdf_path)                    # one hash, two signatures

    mldsa_path = pdf_path.with_suffix(".sig")
    ecdsa_path = pdf_path.with_suffix(".ecdsa.sig")
    mldsa_path.write_bytes(authority.sign_digest(digest))
    ecdsa_path.write_bytes(ecdsa_sig.sign_digest(digest))
    return mldsa_path, ecdsa_path


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python dual_sign.py <file.pdf>")
    for p in dual_sign_pdf(sys.argv[1]):
        print("Signature written to", p)
