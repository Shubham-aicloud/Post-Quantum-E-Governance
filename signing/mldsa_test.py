
import oqs

algorithm = "ML-DSA-65"

print("========== ML-DSA-65 TEST ==========")

# Original government certificate
message = b"Government Residence Certificate"

# Generate signing keys
with oqs.Signature(algorithm) as signer:

    public_key = signer.generate_keypair()

    print("Public and private keys generated")

    # Sign the original certificate
    signature = signer.sign(message)

    print("Certificate signed successfully")

    # Verify original message
    valid = signer.verify(
        message,
        signature,
        public_key
    )

    print("\nOriginal certificate valid:", valid)

    # Modify the certificate
    modified_message = b"Fake Government Residence Certificate"

    # Verify modified message
    invalid = signer.verify(
        modified_message,
        signature,
        public_key
    )

    print("Modified certificate valid:", invalid)

print("\nML-DSA-65 test completed.")
