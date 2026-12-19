
"""Client used by the Flask portal to request a signed database document.

Uses an authenticated hybrid handshake:
X25519 + ML-KEM-768 -> HKDF/session key -> AES-256-GCM.

The signing service authenticates its handshake using ML-DSA.
"""

import hashlib
import json
import secrets
import socket
import struct
import time

from dataclasses import dataclass

import oqs

import config
import x25519_kex
import mlkem_kex
import hybrid_combiner
import aead

from common import ALGORITHM
from net_utils import send_msg, recv_msg


class SigningServiceError(Exception):
    """Error safe to display to the citizen."""


@dataclass
class SignedDocument:
    pdf: bytes
    signature: bytes
    channel: str


AUTH_CONTEXT = b"PQ-eGov signing-service handshake authentication v1"


def handshake_auth_digest(transcript):
    """Create the same domain-separated digest as the signing service."""
    return hashlib.sha3_256(AUTH_CONTEXT + transcript).digest()


def verify_service_handshake(transcript, signature):
    """Authenticate the service using the locally trusted authority key."""

    try:
        if not config.PUBLIC_KEY_PATH.is_file():
            raise SigningServiceError(
                "The trusted authority public key is missing."
            )

        public_key = config.PUBLIC_KEY_PATH.read_bytes()

        if not public_key:
            raise SigningServiceError(
                "The trusted authority public key is empty."
            )

        digest = handshake_auth_digest(transcript)

        with oqs.Signature(ALGORITHM) as verifier:
            valid = verifier.verify(
                digest,
                signature,
                public_key
            )

        if not valid:
            raise SigningServiceError(
                "Signing service authentication failed. "
                "The handshake signature is invalid."
            )

    except SigningServiceError:
        raise

    except Exception as exc:
        raise SigningServiceError(
            "Could not verify the signing service identity."
        ) from exc


def fetch_signed_document(citizen_id, document_id):
    """
    Request a signed document using its database ID.

    The signing service independently checks that the document belongs
    to the supplied citizen ID.
    """

    try:
        with socket.create_connection(
            (config.SERVICE_HOST, config.SERVICE_PORT),
            timeout=15
        ) as sock:

            sock.settimeout(15)

            # 1. Receive server handshake values.
            server_x_pub = recv_msg(sock)
            server_kem_pub = recv_msg(sock)

            # 2. Generate client-side hybrid key material.
            x_priv, x_pub = x25519_kex.generate_keypair()

            kem_ct, s_pq = mlkem_kex.client_encapsulate(
                server_kem_pub
            )

            s_classical = x25519_kex.derive_shared_secret(
                x_priv,
                server_x_pub
            )

            # 3. Send client handshake values.
            send_msg(sock, x_pub)
            send_msg(sock, kem_ct)

            # 4. Derive the same session key.
            transcript = hybrid_combiner.transcript_hash(
                server_x_pub,
                server_kem_pub,
                x_pub,
                kem_ct
            )

            session_key = hybrid_combiner.combine(
                s_classical,
                s_pq,
                transcript
            )

            # 5. Receive and verify the service authentication signature.
            handshake_signature = recv_msg(sock)

            verify_service_handshake(
                transcript,
                handshake_signature
            )

            # 6. Build the database document request.
            request = json.dumps({
                "citizen_id": int(citizen_id),
                "document_id": int(document_id),
                "timestamp": int(time.time()),
                "nonce": secrets.token_hex(16)
            }).encode()

            # 7. Encrypt and send the request only after authentication.
            encrypted_request = aead.encrypt(
                session_key,
                request,
                b"request"
            )

            send_msg(sock, encrypted_request)

            # 8. Receive and decrypt the response.
            encrypted_response = recv_msg(sock)

            plaintext = aead.decrypt(
                session_key,
                encrypted_response,
                b"response"
            )

    except SigningServiceError:
        raise

    except ConnectionRefusedError:
        raise SigningServiceError(
            "The signing service is not running. "
            "Start it with: python signing_service.py"
        )

    except (OSError, ConnectionError, TimeoutError):
        raise SigningServiceError(
            "Could not reach the signing service."
        )

    except Exception as exc:
        raise SigningServiceError(
            "The secure signing request could not be completed."
        ) from exc

    # 9. Check service response status.
    if len(plaintext) < 1:
        raise SigningServiceError(
            "The signing service returned an empty response."
        )

    if plaintext[:1] != b"\x00":
        raise SigningServiceError(
            plaintext[1:].decode(errors="replace")
        )

    # 10. Extract PDF and signature.
    if len(plaintext) < 5:
        raise SigningServiceError(
            "The signing service returned an invalid response."
        )

    pdf_len = struct.unpack(">I", plaintext[1:5])[0]

    if pdf_len <= 0 or len(plaintext) <= 5 + pdf_len:
        raise SigningServiceError(
            "The signed document response is incomplete."
        )

    pdf = plaintext[5:5 + pdf_len]
    signature = plaintext[5 + pdf_len:]

    channel = hashlib.sha256(
        session_key
    ).hexdigest()[:12]

    return SignedDocument(
        pdf=pdf,
        signature=signature,
        channel=channel
    )
