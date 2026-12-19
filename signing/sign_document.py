"""Step 3 - Signing flow:  PDF -> SHA3-256 hash -> ML-DSA signature -> .sig file.

Usage:  python sign_document.py samples/income_certificate.pdf
Output: samples/income_certificate.sig  (next to the PDF)
"""
import sys
from pathlib import Path
from common import sha3_256_file
from authority import sign_digest


def sign_pdf(pdf_path):
    pdf_path = Path(pdf_path)
    digest = sha3_256_file(pdf_path)           # hash the whole file
    signature = sign_digest(digest)            # sign the 32-byte hash
    sig_path = pdf_path.with_suffix(".sig")
    sig_path.write_bytes(signature)
    return sig_path


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python sign_document.py <file.pdf>")
    print("Signature written to", sign_pdf(sys.argv[1]))
