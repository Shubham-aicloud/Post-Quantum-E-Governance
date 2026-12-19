"""Done-when check: a signed PDF verifies, and changing ONE byte makes it fail."""
import os, tempfile
from pathlib import Path
import authority, sign_document, verifier

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)                                  # keep test keys out of your project
    authority.generate_authority_keys()

    pdf = Path("test_certificate.pdf")
    pdf.write_bytes(b"%PDF-1.4 demo income certificate, amount 450000")
    sig = sign_document.sign_pdf(pdf)
    pub = authority.PUBLIC_KEY_PATH

    print("Original verifies :", verifier.verify_document(pdf, sig, pub))

    data = bytearray(pdf.read_bytes())
    data[-1] ^= 1                                  # flip a single bit
    pdf.write_bytes(bytes(data))
    print("Tampered rejected :", not verifier.verify_document(pdf, sig, pub))
