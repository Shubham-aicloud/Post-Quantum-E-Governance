# DigiSeva Security Test Report

## Environment

- Date: 19 December 2026, 13:35
- Python 3.14.4 on Linux (liboqs 0.16.0, liboqs-python 0.16.0.2)
- Key exchange: X25519 + ML-KEM-768
- Digital signature: ML-DSA-65
- Hashing: SHA3-256
- Channel encryption: AES-256-GCM
- Handshake authentication: ML-DSA
- Database: Isolated temporary SQLite database
- Authority keys: Temporary test keys
- Administrator approval: Enabled

## Summary

9 passed, 0 failed.

| ID | Test | Expected result | Actual result | Status |
|---|---|---|---|---|
| T1 | Modify one byte of the PDF | Modified PDF rejected | 43/43 modified copies rejected | PASS |
| T2 | Swap signatures between documents | Swapped signatures rejected | signatures rejected when exchanged between documents | PASS |
| T3 | Verify with the wrong public key | Wrong authority key rejected | signature rejected under all tested incorrect keys | PASS |
| T4 | Replay and stale-request protection | Replay and stale requests rejected | fresh request accepted and replay/stale requests rejected | PASS |
| T5 | Hybrid key agreement and input sensitivity | Matching session keys and correct input binding | hybrid key agreement and input sensitivity verified | PASS |
| T6 | Modify encrypted request in transit | AES-GCM rejects modified ciphertext | modified encrypted request rejected | PASS |
| T7 | Malformed and garbage signatures | Malformed signatures rejected | 5/5 malformed signature variants rejected | PASS |
| T8 | Private-key isolation | Expected imports and private key permissions | 6/6 isolation checks passed | PASS |
| T9 | Authenticated handshake | Incorrect authority and altered handshake rejected | valid server authenticated, incorrect signatures and altered handshakes rejected | PASS |

## Detailed Results

### T1. Modify one byte of the PDF

Expected: Modified PDF rejected  
Result: **PASS**

- Untouched PDF verifies: True
- Single-bit modifications tried: 43
- Accepted modifications: 0
- Appended byte accepted: False
- Truncated PDF accepted: False

### T2. Swap signatures between documents

Expected: Swapped signatures rejected  
Result: **PASS**

- Document A own signature valid: True
- Document B own signature valid: True
- Document A with B signature accepted: False
- Document B with A signature accepted: False

### T3. Verify with the wrong public key

Expected: Wrong authority key rejected  
Result: **PASS**

- Correct authority key accepted: True
- Different authority key accepted: False
- Random public key accepted: False
- Modified public key accepted: False

### T4. Replay and stale-request protection

Expected: Replay and stale requests rejected  
Result: **PASS**

- Fresh request in a new session: served
- Previous session replay result: closed
- Same nonce in two valid sessions: first=served, second=rejected: Request rejected: replayed request (nonce already used)
- Timestamp 120 seconds old: rejected: Request rejected: stale request (timestamp outside the allowed window)
- Timestamp 120 seconds ahead: rejected: Request rejected: stale request (timestamp outside the allowed window)
- Request without nonce: rejected: Request rejected: missing or malformed timestamp/nonce

### T5. Hybrid key agreement and input sensitivity

Expected: Matching session keys and correct input binding  
Result: **PASS**

- X25519 shared secrets match: True
- ML-KEM shared secrets match: True
- Hybrid session keys match: True
- AES-GCM round trip successful: True
- Classical input sensitivity: True
- Post-quantum input sensitivity: True
- This is a functional correctness test and does not constitute a formal security proof.

### T6. Modify encrypted request in transit

Expected: AES-GCM rejects modified ciphertext  
Result: **PASS**

- Untouched encrypted request: served
- Modified encrypted request: closed
- AES-GCM authentication should reject modified ciphertext.

### T7. Malformed and garbage signatures

Expected: Malformed signatures rejected  
Result: **PASS**

- Empty signature: accepted=False
- First half only: accepted=False
- Extra bytes appended: accepted=False
- Random bytes of correct length: accepted=False
- All-zero signature: accepted=False

### T8. Private-key isolation

Expected: Expected imports and private key permissions  
Result: **PASS**

- portal/app.py does not import authority.py: PASS
- portal/signing_client.py does not import authority.py: PASS
- signing/verifier.py does not import authority.py: PASS
- signing_service.py imports authority.py: PASS
- Private key permissions are 0o600 (expected 0o600): PASS
- Public and private keys are stored in separate folders: PASS

### T9. Authenticated handshake

Expected: Incorrect authority and altered handshake rejected  
Result: **PASS**

- Live signing service handshake signature verified: True
- Unrelated authority rejected: True
- Modified transcript rejected: True

## Known Limitations

- **Key revocation.** A production deployment requires a mechanism for managing and revoking compromised authority keys.
- **Key storage.** Private keys are stored in files. Production systems should use appropriate protected key management.
- **Certificate authority trust.** The demonstration trusts its locally configured authority public key.
- **Browser-to-portal transport.** Local development uses HTTP. Production requires HTTPS.
- **Authentication and access control.** The signing service trusts the local portal to supply citizen identity. Mutual authentication remains pending.
- **Replay protection scope.** The nonce store is held in memory and resets when the signing service restarts.
- **Document signature format.** Signatures are detached and retained internally by the portal.
- **Hybrid protocol review.** The custom protocol requires independent security review before production deployment.
- **Test coverage.** These tests check selected security properties and do not constitute a formal security audit.

## How to Reproduce

```bash
cd ~/Post-Quantum-E-Governance
source pqc-env/bin/activate
python security_tests/run_security_tests.py
```
