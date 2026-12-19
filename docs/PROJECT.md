# DigiSeva technical documentation

## Objective

Demonstrate how a public-service portal can protect document issuance, detect modified PDFs and communicate withdrawal of an authentic certificate. The prototype separates application review, cryptographic signing and current validity checks. It does not establish a citizen’s real identity or independently validate submitted facts.

## Architecture

```mermaid
flowchart TD
    C[Citizen browser] --> F[Flask portal]
    A[Administrator browser] --> F
    F -->|Applications, audit events and artifacts| D[(SQLite)]
    F <-->|Hybrid encrypted local TCP channel| S[Signing service]
    S -->|Read eligible record| D
    S --> P[ReportLab PDF builder]
    S --> K[Authority private key]
    F --> V[Signature verifier]
    V --> U[Authority public key]
```

| Location | Responsibility |
| --- | --- |
| portal/app.py | Sessions, CSRF, login limits, authorization, review, download and verification |
| portal/db.py | SQLite transactions, status view, reviews, revocations and audit records |
| portal/forms.py and portal/id_photo.py | Validate form data and prepare portrait images |
| portal/pdf_builder.py | Render the PDF, portrait, sample watermark and QR code |
| portal/signing_client.py and portal/signing_service.py | Exchange protected signing requests and responses |
| kem/ and signing/ | Key agreement, channel protection, signatures and verification |
| portal/templates/ and portal/static/ | Role-specific screens, styling and dashboard controls |

## Issuance and revocation

```mermaid
stateDiagram-v2
    [*] --> Pending: Citizen submits
    Pending --> Rejected: Administrator gives reason
    Pending --> Approved: Administrator approves
    Approved --> Approved: Signing unavailable
    Approved --> Issued: Signed PDF stored
    Issued --> Revoked: Administrator confirms and records reason
    Rejected --> [*]
    Revoked --> [*]
```

A new application creates a separate record. The administrator can retry an approved application if signing fails. Revocation preserves the original PDF and signature. The owner’s direct download returns HTTP 410. A citizen requesting another citizen’s record receives HTTP 404.

## Storage model

Citizens own documents. Administrators record decisions and revocations. The application_status view brings the lifecycle state and relevant timestamps together.

```mermaid
erDiagram
    CITIZENS ||--o{ DOCUMENTS : submits
    DOCUMENTS ||--o| APPLICATION_REVIEWS : receives
    ADMINS ||--o{ APPLICATION_REVIEWS : decides
    DOCUMENTS ||--o| PENDING_ID_PHOTOS : holds
    DOCUMENTS ||--o| DOCUMENT_ARTIFACTS : produces
    DOCUMENT_ARTIFACTS ||--o| DOCUMENT_REVOCATIONS : retains
    ADMINS ||--o{ DOCUMENT_REVOCATIONS : authorizes
```

This is a logical model. The audit_log table records actions and actor metadata. The login_limits table stores keyed identifiers, failure timestamps and expiry times. It is created on demand.

## Cryptographic workflow

1. The signing service and portal establish ephemeral X25519 and ML-KEM-768 shared secrets. The combiner binds the exchange transcript and derives a session key through HKDF-SHA256.
2. The service signs a domain-separated SHA3-256 digest of the handshake transcript using ML-DSA-65. The client verifies the service before sending the signing request.
3. AES-256-GCM protects the request and response using separate direction labels. The service checks the request timestamp and nonce. The observed implementation uses a 60-second freshness window and an in-memory replay cache.
4. The service checks eligibility and ownership, renders the PDF and signs its SHA3-256 digest with ML-DSA-65. The portal stores the exact PDF and detached signature.
5. Verification uses the authority public key and checks the document’s current status. A valid signature alone cannot establish that the certificate is still active.

The hybrid channel covers portal-to-service traffic. Browser connections require their own HTTPS configuration. The application signs a digest using its own convention. No embedded PDF signature or independent PDF-reader validation is claimed.

## Demonstration procedure

1. Use fictional data to apply for an income certificate. Confirm that download is unavailable while pending.
2. Approve the application as an administrator. Download the original PDF as its owner.
3. Upload the original through Verify Document. Repeat after renaming the file. Both should match.
4. Edit a disposable copy. Citizen verification against the selected record should fail. Automatic administrator matching may instead report no unique match because identification precedes signature verification.
5. Revoke the original with a test reason. Verify the unchanged download again. The portal should display Revoked, even if the signature remains authentic.
6. Check the audit event and confirm that the owner can no longer download the document.

The QR link opens the owner’s protected record. It does not compare a paper copy or uploaded file with the signed bytes. A loopback URL points to the scanning device itself. Use a reachable HTTPS portal URL before issuing PDFs for cross-device demos.

## Evidence from the 19 December 2026 WSL run

| Check | Observed result |
| --- | --- |
| Portal suite | 6 of 6 methods passed in 1.354 seconds |
| Revocation | R1–R12 passed within the end-to-end method, including direct and upload checks for both roles |
| T1 PDF changes | 43 of 43 modified copies rejected |
| T2 and T3 | Swapped signatures and tested incorrect public keys rejected |
| T4 | Fresh request accepted, replayed and stale requests rejected |
| T5 | Hybrid key agreement and input sensitivity passed |
| T6 | Modified encrypted request rejected |
| T7 | 5 of 5 malformed signature variants rejected |
| T8 | 6 of 6 private-key isolation checks passed |
| T9 | Valid service authenticated, incorrect signatures and altered handshakes rejected |

T5 checks functional behavior. It does not establish security after compromise of a component. The suite duration includes test setup and application work and is unsuitable as a cryptographic benchmark.

## Benchmark interpretation

The earlier development benchmark compared X25519, RSA-2048 OAEP, ML-KEM-768 and hybrid establishment, alongside ECDSA P-256, RSA-PSS, ML-DSA-65 and dual signatures. It used 10 warm-ups and 500 measurements per operation, except 100 RSA key-generation measurements. Report median latency and byte sizes separately. Consult the original benchmark outputs for measured values. The final regression run did not repeat the performance experiments.

## Operational limits and next checks

- The login warning was observed manually. Test the five-failure account/IP threshold, 30-failure IP threshold, successful reset, 15-minute expiry and restart persistence separately. Configure trusted proxy handling before using forwarded addresses.
- The ID card layout was visually reviewed. Check long fields, all other layouts, QR scanning and mobile dashboard behavior on target devices.
- The development server is local only. For deployment use a production WSGI server, HTTPS, secure cookies and private service networking. Enforce private-key access with separate operating-system identities and permissions.
- Confirm client authorization at the signing-service boundary. Server authentication alone does not identify callers. Plan durable replay controls, protected backups and key versioning before multi-instance use.
- Preserve old verification keys during rotation. Rebuilding an old PDF changes the signed bytes. Keep the original artifact for verification.

## Standards and references

- [NIST FIPS 203 — ML-KEM](https://doi.org/10.6028/NIST.FIPS.203)
- [NIST FIPS 204 — ML-DSA](https://doi.org/10.6028/NIST.FIPS.204)
- [Open Quantum Safe liboqs](https://github.com/open-quantum-safe/liboqs)
- [Flask deployment guidance](https://flask.palletsprojects.com/en/stable/deploying/)

These references describe algorithms and engineering practices. The prototype has no government accreditation or independent certification.
