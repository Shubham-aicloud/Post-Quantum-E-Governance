"""DigiSeva - Post-Quantum Signing Service.

This service is responsible for:

- Authority key management
- Authenticated hybrid key exchange
- Replay protection
- Administrator approval validation
- Document ownership validation
- PDF generation
- ML-DSA-65 digital signing
- Encrypted response transmission

The Flask portal communicates with this service through a
hybrid-encrypted connection.

Only approved document applications are eligible for signing.
"""

import hashlib
import json
import socket
import struct
import threading
import time

import config
import authority
import x25519_kex
import mlkem_kex
import hybrid_combiner
import aead

from net_utils import send_msg, recv_msg

import pdf_builder
import db


# --------------------------------------------------
# AUTHORITY KEY CONFIGURATION
# --------------------------------------------------

authority.PRIVATE_KEY_PATH = config.PRIVATE_KEY_PATH

authority.PUBLIC_KEY_PATH = config.PUBLIC_KEY_PATH


# --------------------------------------------------
# RESPONSE STATUS CONSTANTS
# --------------------------------------------------

STATUS_OK = b"\x00"

STATUS_ERROR = b"\x01"


# --------------------------------------------------
# HANDSHAKE AUTHENTICATION
# --------------------------------------------------

AUTH_CONTEXT = (
    b"PQ-eGov signing-service handshake authentication v1"
)


# --------------------------------------------------
# REPLAY PROTECTION CONFIGURATION
# --------------------------------------------------

REPLAY_WINDOW_SECONDS = 60

_seen_nonces = {}

_seen_lock = threading.Lock()


# --------------------------------------------------
# HANDSHAKE AUTHENTICATION DIGEST
# --------------------------------------------------

def handshake_auth_digest(transcript):

    """Create the domain-separated digest authenticated by ML-DSA."""

    return hashlib.sha3_256(
        AUTH_CONTEXT + transcript
    ).digest()


# --------------------------------------------------
# REQUEST FRESHNESS AND REPLAY PROTECTION
# --------------------------------------------------

def check_freshness(request, now=None):

    """Reject malformed, stale or previously used requests."""

    if not isinstance(request, dict):

        return "malformed request"

    now = time.time() if now is None else now

    timestamp = request.get("timestamp")

    nonce = request.get("nonce")

    # Validate timestamp and nonce.

    if (
        not isinstance(timestamp, (int, float))
        or isinstance(timestamp, bool)
        or not isinstance(nonce, str)
        or len(nonce) < 16
    ):

        return "missing or malformed timestamp/nonce"

    # Reject stale requests.

    if abs(now - timestamp) > REPLAY_WINDOW_SECONDS:

        return "stale request (timestamp outside the allowed window)"

    # Protect nonce storage during concurrent requests.

    with _seen_lock:

        expired = [

            old_nonce

            for old_nonce, expires in _seen_nonces.items()

            if expires < now

        ]

        # Remove expired nonce records.

        for old_nonce in expired:

            del _seen_nonces[old_nonce]

        # Reject previously used nonces.

        if nonce in _seen_nonces:

            return "replayed request (nonce already used)"

        # Store accepted nonce.

        _seen_nonces[nonce] = (
            timestamp + REPLAY_WINDOW_SECONDS
        )

    return None


# --------------------------------------------------
# AUTHORITY KEY INITIALIZATION AND VALIDATION
# --------------------------------------------------

def ensure_keys():

    """Safely initialize and validate authority keys."""

    private_exists = (
        config.PRIVATE_KEY_PATH.exists()
    )

    public_exists = (
        config.PUBLIC_KEY_PATH.exists()
    )

    # Generate keys only when both keys are absent.

    if not private_exists and not public_exists:

        print(
            "[service] No authority keys found - "
            "generating a new ML-DSA key pair"
        )

        authority.generate_authority_keys()

        if not (
            config.PRIVATE_KEY_PATH.exists()
            and config.PUBLIC_KEY_PATH.exists()
        ):

            raise RuntimeError(
                "Authority key generation failed: "
                "key pair is incomplete."
            )

        print(
            "[service] Authority key pair generated successfully."
        )

    # Prevent accidental replacement of an incomplete key pair.

    elif private_exists != public_exists:

        missing_key = (
            "public key"
            if private_exists
            else "private key"
        )

        raise RuntimeError(
            f"Authority key pair is incomplete: "
            f"{missing_key} is missing. "
            "Restore the matching key from a secure backup "
            "before starting the signing service. "
            "Existing keys were not modified."
        )

    # Validate that the authority keys match.

    authority.validate_authority_keys()

    print(
        "[service] Authority key pair validated successfully."
    )


# --------------------------------------------------
# SESSION KEY FINGERPRINT
# --------------------------------------------------

def key_fingerprint(session_key):

    """Return a short session check value.

    Never return or log the actual session key.
    """

    return hashlib.sha256(
        session_key
    ).hexdigest()[:12]


# --------------------------------------------------
# DOCUMENT AUTHORIZATION AND DIGITAL SIGNING
# --------------------------------------------------

def build_response(request):

    """Generate and sign an approved document application.

    The signing service independently checks:

    1. Request structure.
    2. Document ID validity.
    3. Citizen ID validity.
    4. Document ownership.
    5. Administrator approval.
    6. Whether the document has already been issued.
    7. Photograph availability for Citizen ID Cards.
    """

    # Validate request structure.

    if not isinstance(request, dict):

        return (
            STATUS_ERROR
            + b"Invalid request"
        )

    document_id = request.get("document_id")

    citizen_id = request.get("citizen_id")

    # --------------------------------------------------
    # VALIDATE DOCUMENT AND CITIZEN IDENTIFIERS
    # --------------------------------------------------

    for value in (document_id, citizen_id):

        if (
            type(value) is not int
            or not 1 <= value <= 2**63 - 1
        ):

            return (
                STATUS_ERROR
                + b"Invalid document or citizen ID"
            )

    try:

        # --------------------------------------------------
        # ADMINISTRATOR APPROVAL VALIDATION
        # --------------------------------------------------

        # Read the actual application status from SQLite.
        #
        # The Flask client cannot authorize signing by
        # supplying an approval status in its request.
        #
        # get_document_for_signing() checks ownership,
        # approval status and required photograph availability.

        document = db.get_document_for_signing(
            document_id,
            citizen_id
        )

        # Reject missing, unauthorized, pending,
        # rejected or previously issued applications.

        if document is None:

            return (
                STATUS_ERROR
                + b"Document unavailable for signing"
            )

        # --------------------------------------------------
        # GENERATE PDF DOCUMENT
        # --------------------------------------------------

        # PDF generation occurs only after approval.

        pdf = pdf_builder.build_pdf(
            document
        )

        # --------------------------------------------------
        # CALCULATE SHA3-256 DOCUMENT DIGEST
        # --------------------------------------------------

        digest = hashlib.sha3_256(
            pdf
        ).digest()

        # --------------------------------------------------
        # ML-DSA-65 DIGITAL SIGNATURE
        # --------------------------------------------------

        signature = authority.sign_digest(
            digest
        )

        # --------------------------------------------------
        # BUILD SUCCESSFUL RESPONSE
        # --------------------------------------------------

        # Response structure:
        #
        # 1 byte  - status
        # 4 bytes - PDF length
        # N bytes - PDF document
        # Remaining bytes - ML-DSA signature

        return (

            STATUS_OK

            + struct.pack(
                ">I",
                len(pdf)
            )

            + pdf

            + signature

        )

    except Exception as exc:

        print(
            f"[service] document signing failed: {exc!r}"
        )

        return (
            STATUS_ERROR
            + b"Document generation or signing failed"
        )


# --------------------------------------------------
# CLIENT CONNECTION HANDLER
# --------------------------------------------------

def handle_client(conn):

    """Handle one authenticated hybrid connection."""

    kem = None

    try:

        # Prevent indefinitely blocked connections.

        conn.settimeout(15)

        with conn:

            # ------------------------------------------
            # STEP 1: GENERATE HYBRID KEY MATERIAL
            # ------------------------------------------

            x_priv, x_pub = (
                x25519_kex.generate_keypair()
            )

            kem, kem_pub = (
                mlkem_kex.server_keygen()
            )

            # ------------------------------------------
            # STEP 2: SEND SERVER PUBLIC VALUES
            # ------------------------------------------

            send_msg(
                conn,
                x_pub
            )

            send_msg(
                conn,
                kem_pub
            )

            # ------------------------------------------
            # STEP 3: RECEIVE CLIENT PUBLIC VALUES
            # ------------------------------------------

            client_x_pub = recv_msg(
                conn
            )

            kem_ct = recv_msg(
                conn
            )

            # ------------------------------------------
            # STEP 4: CLASSICAL KEY EXCHANGE
            # ------------------------------------------

            s_classical = (
                x25519_kex.derive_shared_secret(
                    x_priv,
                    client_x_pub
                )
            )

            # ------------------------------------------
            # STEP 5: POST-QUANTUM DECAPSULATION
            # ------------------------------------------

            s_pq = mlkem_kex.server_decapsulate(
                kem,
                kem_ct
            )

            # ------------------------------------------
            # STEP 6: COMPUTE HANDSHAKE TRANSCRIPT
            # ------------------------------------------

            transcript = (
                hybrid_combiner.transcript_hash(
                    x_pub,
                    kem_pub,
                    client_x_pub,
                    kem_ct
                )
            )

            # ------------------------------------------
            # STEP 7: DERIVE HYBRID SESSION KEY
            # ------------------------------------------

            session_key = (
                hybrid_combiner.combine(
                    s_classical,
                    s_pq,
                    transcript
                )
            )

            # ------------------------------------------
            # STEP 8: AUTHENTICATE HANDSHAKE
            # ------------------------------------------

            auth_digest = handshake_auth_digest(
                transcript
            )

            handshake_signature = (
                authority.sign_digest(
                    auth_digest
                )
            )

            # The client must verify the handshake
            # signature before sending its request.

            send_msg(
                conn,
                handshake_signature
            )

            # ------------------------------------------
            # STEP 9: RECEIVE ENCRYPTED REQUEST
            # ------------------------------------------

            encrypted_request = recv_msg(
                conn
            )

            # ------------------------------------------
            # STEP 10: DECRYPT APPLICATION REQUEST
            # ------------------------------------------

            request = json.loads(

                aead.decrypt(
                    session_key,
                    encrypted_request,
                    b"request"
                )

            )

            # ------------------------------------------
            # STEP 11: REPLAY AND FRESHNESS CHECK
            # ------------------------------------------

            problem = check_freshness(
                request
            )

            if problem:

                print(
                    f"[service] Request rejected: {problem}"
                )

                response = (

                    STATUS_ERROR

                    + f"Request rejected: {problem}".encode()

                )

            else:

                # --------------------------------------
                # STEP 12: APPROVAL CHECK AND SIGNING
                # --------------------------------------

                response = build_response(
                    request
                )

            # ------------------------------------------
            # STEP 13: ENCRYPT SIGNING RESPONSE
            # ------------------------------------------

            encrypted_response = aead.encrypt(
                session_key,
                response,
                b"response"
            )

            # ------------------------------------------
            # STEP 14: SEND ENCRYPTED RESPONSE
            # ------------------------------------------

            send_msg(
                conn,
                encrypted_response
            )

    except Exception as exc:

        print(
            f"[service] connection failed: {exc!r}"
        )

    finally:

        # Release ML-KEM cryptographic resources.

        if kem is not None:

            try:

                kem.free()

            except Exception:

                pass


# --------------------------------------------------
# SIGNING SERVICE SERVER
# --------------------------------------------------

def serve_forever(
    host=config.SERVICE_HOST,
    port=config.SERVICE_PORT,
    ready=None
):

    """Accept signing requests continuously."""

    # Initialize database tables and views.

    db.init_db()

    # Initialize and validate authority keys.

    ensure_keys()

    # Create TCP listening socket.

    with socket.socket() as listener:

        listener.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        listener.bind(
            (host, port)
        )

        listener.listen(5)

        print(
            f"[service] signing service listening on "
            f"{host}:{port}"
        )

        # Notify automated tests when ready.

        if ready is not None:

            ready.set()

        while True:

            conn, _ = listener.accept()

            threading.Thread(
                target=handle_client,
                args=(conn,),
                daemon=True
            ).start()


# --------------------------------------------------
# START SIGNING SERVICE
# --------------------------------------------------

if __name__ == "__main__":

    try:

        serve_forever()

    except KeyboardInterrupt:

        print("\n[service] stopped")