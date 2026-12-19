
import oqs

algorithm = "ML-KEM-768"

print("========== ML-KEM-768 TEST ==========")

# Bob generates public and private keys
with oqs.KeyEncapsulation(algorithm) as bob:

    public_key = bob.generate_keypair()

    print("Bob's key pair generated successfully")

    # Alice encapsulates using Bob's public key
    with oqs.KeyEncapsulation(algorithm) as alice:

        ciphertext, alice_secret = alice.encap_secret(public_key)

        print("Alice generated ciphertext and shared secret")

        # Bob decapsulates the ciphertext
        bob_secret = bob.decap_secret(ciphertext)

        print("Bob recovered the shared secret")

        # Compare both secrets
        if alice_secret == bob_secret:
            print("\nSUCCESS: Shared secrets match!")
        else:
            print("\nFAILURE: Shared secrets do not match!")

        print("Alice secret length:", len(alice_secret), "bytes")
        print("Bob secret length:", len(bob_secret), "bytes")

print("\nML-KEM-768 test completed.")
