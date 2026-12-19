"""Dual-signature checks: valid -> Authentic; tampered PDF or ANY tampered signature -> Tampered."""
import os, tempfile
from pathlib import Path
import authority, ecdsa_sig, dual_sign, dual_verify

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)                                  # keep test keys out of your project
    authority.generate_authority_keys()
    ecdsa_sig.generate_ecdsa_keys()

    pdf = Path("doc.pdf")
    pdf.write_bytes(b"%PDF-1.4 demo land record, plot 112/B")
    mldsa_sig, ecdsa_sig_file = dual_sign.dual_sign_pdf(pdf)
    keys = (authority.PUBLIC_KEY_PATH, ecdsa_sig.PUBLIC_KEY_PATH)

    def check():
        return dual_verify.verify_dual(pdf, mldsa_sig, ecdsa_sig_file, *keys)

    def flip_last_bit(path):
        data = bytearray(path.read_bytes())
        data[-1] ^= 1
        path.write_bytes(bytes(data))

    print("Both valid              :", check() == (True, True))

    flip_last_bit(ecdsa_sig_file)
    print("ECDSA sig tampered      :", check() == (True, False))
    flip_last_bit(ecdsa_sig_file)                  # restore

    flip_last_bit(mldsa_sig)
    print("ML-DSA sig tampered     :", check() == (False, True))
    flip_last_bit(mldsa_sig)                       # restore

    flip_last_bit(pdf)
    print("PDF tampered (both fail):", check() == (False, False))
