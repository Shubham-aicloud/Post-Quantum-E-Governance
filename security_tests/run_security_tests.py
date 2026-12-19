"""DigiSeva - Security Testing Framework

Post-Quantum Secure E-Governance Portal

Uses temporary authority keys and an isolated SQLite database.

Run from the project root:

    python security_tests/run_security_tests.py

Generated report:

    docs/security_test_report.md
"""

import ast
import hashlib
import io
import json
import os
import platform
import random
import secrets
import socket
import sys
import tempfile
import threading
import time

from datetime import datetime
from pathlib import Path


# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(
    0,
    str(ROOT / "portal")
)

os.environ["PQC_SERVICE_PORT"] = "9299"

TMP = tempfile.TemporaryDirectory(
    prefix="digiseva_security_tests_"
)

TEMP_ROOT = Path(TMP.name)

os.environ["PQC_DB_PATH"] = str(
    TEMP_ROOT / "security_test.db"
)


# --------------------------------------------------
# PROJECT IMPORTS
# --------------------------------------------------

import config

config.DB_PATH = (
    TEMP_ROOT / "security_test.db"
)

import oqs

from cryptography.exceptions import InvalidTag

import db
import authority
import verifier
import signing_client
import x25519_kex
import mlkem_kex
import hybrid_combiner
import aead
import pdf_builder
import records
import signing_service
import forms

from net_utils import send_msg, recv_msg


# --------------------------------------------------
# OUTPUT MANAGEMENT
# --------------------------------------------------

OUT = sys.stdout


def say(message=""):

    print(
        message,
        file=OUT,
        flush=True
    )


# --------------------------------------------------
# VERIFY ISOLATED TEST ENVIRONMENT
# --------------------------------------------------

if Path(config.DB_PATH).resolve() != (
    TEMP_ROOT / "security_test.db"
).resolve():

    raise RuntimeError(
        "Expected an isolated security test database."
    )


if config.SERVICE_PORT != 9299:

    raise RuntimeError(
        "Security tests must use isolated port 9299."
    )


# --------------------------------------------------
# TEMPORARY AUTHORITY KEYS
# --------------------------------------------------

def use_key_dir(base):

    base = Path(base)

    config.PRIVATE_KEY_PATH = (
        base
        / "keys"
        / "private"
        / "authority_private.key"
    )

    config.PUBLIC_KEY_PATH = (
        base
        / "keys"
        / "public"
        / "authority_public.key"
    )

    authority.PRIVATE_KEY_PATH = (
        config.PRIVATE_KEY_PATH
    )

    authority.PUBLIC_KEY_PATH = (
        config.PUBLIC_KEY_PATH
    )


# Generate an independent test authority.

use_key_dir(
    TEMP_ROOT / "other"
)

authority.generate_authority_keys()

OTHER_PUB = config.PUBLIC_KEY_PATH

OTHER_PRIV = config.PRIVATE_KEY_PATH


# Generate the main test authority.

use_key_dir(
    TEMP_ROOT / "main"
)

authority.generate_authority_keys()

MAIN_PUB = config.PUBLIC_KEY_PATH

MAIN_PRIV = config.PRIVATE_KEY_PATH


# --------------------------------------------------
# TEMPORARY DATABASE INITIALIZATION
# --------------------------------------------------

db.init_db()


# --------------------------------------------------
# CREATE TEST CITIZENS
# --------------------------------------------------

CITIZEN_ID = db.create_citizen(
    "security_test_citizen",
    "Security Test Citizen",
    "test-password-hash",
)


SECOND_CITIZEN_ID = db.create_citizen(
    "security_test_citizen_2",
    "Second Security Test Citizen",
    "test-password-hash",
)


if CITIZEN_ID is None or SECOND_CITIZEN_ID is None:

    raise RuntimeError(
        "Could not create temporary test citizens."
    )


# --------------------------------------------------
# CREATE TEST ADMINISTRATOR
# --------------------------------------------------

TEST_ADMIN_ID = db.create_admin(
    "security_test_reviewer",
    "Security Test Reviewer",
    "test-password-hash",
)


if TEST_ADMIN_ID is None:

    raise RuntimeError(
        "Could not create temporary administrator."
    )


# --------------------------------------------------
# TEST APPLICATION DATA
# --------------------------------------------------

TEST_DATA = {

    "father": "Test Father",

    "address": "Demonstration Test Address",

    "occupation": "Student",

    "income": "250000",

    "purpose": "Security testing",

}


# --------------------------------------------------
# CREATE TEST DOCUMENTS
# --------------------------------------------------

DOCUMENT_ID = db.create_document(
    CITIZEN_ID,
    "income_certificate",
    "INC",
    TEST_DATA,
)


SECOND_DOCUMENT_ID = db.create_document(
    SECOND_CITIZEN_ID,
    "income_certificate",
    "INC",
    TEST_DATA,
)


# --------------------------------------------------
# ADMINISTRATOR APPROVAL VALIDATION
# --------------------------------------------------

# A newly submitted application should be pending.

pending_document = db.get_document_by_id(
    DOCUMENT_ID
)

if not pending_document:

    raise RuntimeError(
        "Test application was not created."
    )


if pending_document["status"] != "pending":

    raise RuntimeError(
        "New application should initially be pending."
    )


# Pending applications must not be eligible for signing.

if db.get_document_for_signing(
    DOCUMENT_ID,
    CITIZEN_ID
) is not None:

    raise RuntimeError(
        "Pending application was eligible for signing."
    )


# Approve the primary test application.
# T4 and T6 require a legitimate signable document.

db.review_document(
    DOCUMENT_ID,
    TEST_ADMIN_ID,
    "approved"
)


# Confirm approval was recorded.

approved_document = db.get_document_by_id(
    DOCUMENT_ID
)


if approved_document["status"] != "approved":

    raise RuntimeError(
        "Administrator approval was not recorded."
    )


# Confirm that an approved application can be signed.

if db.get_document_for_signing(
    DOCUMENT_ID,
    CITIZEN_ID
) is None:

    raise RuntimeError(
        "Approved signing control is unavailable."
    )


# Confirm ownership protection.

if db.get_document_for_signing(
    DOCUMENT_ID,
    SECOND_CITIZEN_ID
) is not None:

    raise RuntimeError(
        "Signing lookup accepted the wrong citizen."
    )


# Confirm the signing service rejects pending applications
# and incorrectly owned applications.

for check_doc, check_owner in (

    (
        SECOND_DOCUMENT_ID,
        SECOND_CITIZEN_ID
    ),

    (
        DOCUMENT_ID,
        SECOND_CITIZEN_ID
    ),

):

    denied = signing_service.build_response({

        "document_id": check_doc,

        "citizen_id": check_owner,

    })

    if not denied.startswith(
        signing_service.STATUS_ERROR
    ):

        raise RuntimeError(
            "Signing service failed approval or ownership checks."
        )


say("PASS     Temporary database initialized")

say("PASS     Temporary administrator created")

say("PASS     Administrator approval recorded")

say("PASS     Pending application signing blocked")

say("PASS     Incorrect document ownership blocked")


# --------------------------------------------------
# RETRIEVE TEST DOCUMENTS
# --------------------------------------------------

def get_test_document(document_id):

    document = db.get_document_by_id(
        document_id
    )

    if not document:

        raise RuntimeError(
            f"Could not retrieve test document {document_id}"
        )

    if "holder_name" not in document:

        document["holder_name"] = document.get(
            "full_name",
            "Security Test Citizen"
        )

    return document


TEST_DOCUMENT = get_test_document(
    DOCUMENT_ID
)

SECOND_DOCUMENT = get_test_document(
    SECOND_DOCUMENT_ID
)


# Build independent PDF samples for signature tests.

TEST_PDF = pdf_builder.build_pdf(
    TEST_DOCUMENT
)

SECOND_PDF = pdf_builder.build_pdf(
    SECOND_DOCUMENT
)


# --------------------------------------------------
# START REAL SIGNING SERVICE
# --------------------------------------------------

SERVICE_LOG = io.StringIO()

_ready = threading.Event()


_service_thread = threading.Thread(

    target=signing_service.serve_forever,

    kwargs={
        "ready": _ready
    },

    daemon=True,

)


_service_thread.start()


if not _ready.wait(15):

    raise RuntimeError(
        "Signing service did not become ready."
    )


sys.stdout = SERVICE_LOG


# --------------------------------------------------
# HANDSHAKE AUTHENTICATION
# --------------------------------------------------

AUTH_CONTEXT = (
    b"PQ-eGov signing-service handshake authentication v1"
)


def handshake_auth_digest(transcript):

    return hashlib.sha3_256(
        AUTH_CONTEXT + transcript
    ).digest()


# --------------------------------------------------
# PDF SIGNATURE HELPERS
# --------------------------------------------------

def sign_bytes(pdf):

    digest = hashlib.sha3_256(
        pdf
    ).digest()

    return authority.sign_digest(
        digest
    )


def verify_bytes(
    pdf,
    signature,
    public_key_path
):

    """Verify PDF and detached signature."""

    with tempfile.TemporaryDirectory() as directory:

        pdf_path = (
            Path(directory) / "document.pdf"
        )

        sig_path = (
            Path(directory) / "document.sig"
        )

        pdf_path.write_bytes(pdf)

        sig_path.write_bytes(signature)

        try:

            result = verifier.verify_document(
                pdf_path,
                sig_path,
                public_key_path
            )

            return bool(result), None

        except Exception as exc:

            return False, type(exc).__name__


# --------------------------------------------------
# AUTHENTICATED HYBRID SESSION
# --------------------------------------------------

def open_session():

    """Establish an authenticated hybrid test session."""

    sock = socket.create_connection(

        (
            config.SERVICE_HOST,
            config.SERVICE_PORT
        ),

        timeout=10

    )

    sock.settimeout(10)

    try:

        server_x_pub = recv_msg(sock)

        server_kem_pub = recv_msg(sock)

        x_priv, x_pub = (
            x25519_kex.generate_keypair()
        )

        kem_ct, ss_pq = (
            mlkem_kex.client_encapsulate(
                server_kem_pub
            )
        )

        ss_classical = (
            x25519_kex.derive_shared_secret(
                x_priv,
                server_x_pub
            )
        )

        send_msg(
            sock,
            x_pub
        )

        send_msg(
            sock,
            kem_ct
        )

        transcript = hybrid_combiner.transcript_hash(

            server_x_pub,

            server_kem_pub,

            x_pub,

            kem_ct,

        )

        key = hybrid_combiner.combine(

            ss_classical,

            ss_pq,

            transcript,

        )

        handshake_signature = recv_msg(
            sock
        )

        signing_client.verify_service_handshake(

            transcript,

            handshake_signature,

        )

        return (

            sock,

            key,

            x_pub,

            kem_ct,

            transcript,

            handshake_signature,

        )

    except Exception:

        sock.close()

        raise


# --------------------------------------------------
# GENERATE FRESH TEST REQUEST
# --------------------------------------------------

def fresh_request(**overrides):

    request = {

        "citizen_id": CITIZEN_ID,

        "document_id": DOCUMENT_ID,

        "timestamp": int(time.time()),

        "nonce": secrets.token_hex(16),

    }

    request.update(overrides)

    return request


# --------------------------------------------------
# ENCRYPTED REQUEST EXCHANGE
# --------------------------------------------------

def exchange(request, flip_bit=False):

    """Send one authenticated session request."""

    sock, key, x_pub, kem_ct, _, _ = open_session()

    with sock:

        encrypted = aead.encrypt(

            key,

            json.dumps(request).encode(),

            b"request",

        )

        sent = encrypted

        if flip_bit:

            sent = (

                encrypted[:-1]

                + bytes([encrypted[-1] ^ 1])

            )

        frames = (
            x_pub,
            kem_ct,
            sent
        )

        send_msg(
            sock,
            sent
        )

        try:

            response = aead.decrypt(

                key,

                recv_msg(sock),

                b"response",

            )

        except socket.timeout:

            return "timeout", frames

        except ConnectionError:

            return "closed", frames

        except OSError as exc:

            return f"socket error: {exc}", frames

        except InvalidTag:

            return "invalid response tag", frames


    if response[:1] == signing_service.STATUS_OK:

        return "served", frames


    return (

        "rejected: "
        + response[1:].decode(errors="replace"),

        frames,

    )


# --------------------------------------------------
# LOCAL SESSION REPLAY REGRESSION CHECK
# --------------------------------------------------

def replay_frames(frames):

    """Check rejection of old frames by the local test service."""

    x_pub, kem_ct, encrypted = frames

    with socket.create_connection(

        (
            config.SERVICE_HOST,
            config.SERVICE_PORT
        ),

        timeout=10,

    ) as sock:

        sock.settimeout(10)

        recv_msg(sock)

        recv_msg(sock)

        send_msg(sock, x_pub)

        send_msg(sock, kem_ct)

        recv_msg(sock)

        send_msg(sock, encrypted)

        try:

            recv_msg(sock)

            return "server answered"

        except socket.timeout:

            return "timeout"

        except ConnectionError:

            return "closed"


# --------------------------------------------------
# IMPORT ANALYSIS FOR PRIVATE KEY ISOLATION
# --------------------------------------------------

def imports_of(path):

    tree = ast.parse(
        Path(path).read_text()
    )

    names = set()

    for node in ast.walk(tree):

        if isinstance(node, ast.Import):

            names.update(

                alias.name.split(".")[0]

                for alias in node.names

            )

        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
        ):

            names.add(
                node.module.split(".")[0]
            )

    return names


# ==================================================
# T1 - PDF MODIFICATION DETECTION
# ==================================================

def t1_modify_one_byte():

    pdf = TEST_PDF

    signature = sign_bytes(pdf)

    control, _ = verify_bytes(
        pdf,
        signature,
        MAIN_PUB
    )

    rng = random.Random(1337)

    positions = sorted(

        {
            0,
            len(pdf) // 2,
            len(pdf) - 1
        }

        | {

            rng.randrange(len(pdf))

            for _ in range(40)

        }

    )

    accepted = 0

    for position in positions:

        tampered = bytearray(pdf)

        tampered[position] ^= 0x01

        accepted += verify_bytes(

            bytes(tampered),

            signature,

            MAIN_PUB,

        )[0]


    appended = verify_bytes(

        pdf + b"\n",

        signature,

        MAIN_PUB,

    )[0]


    truncated = verify_bytes(

        pdf[:-1],

        signature,

        MAIN_PUB,

    )[0]


    evidence = [

        f"Untouched PDF verifies: {control}",

        f"Single-bit modifications tried: {len(positions)}",

        f"Accepted modifications: {accepted}",

        f"Appended byte accepted: {appended}",

        f"Truncated PDF accepted: {truncated}",

    ]


    passed = (

        control

        and accepted == 0

        and not appended

        and not truncated

    )


    return (

        passed,

        f"{len(positions) - accepted}/{len(positions)} "
        "modified copies rejected",

        evidence,

    )


# ==================================================
# T2 - SIGNATURE SWAPPING
# ==================================================

def t2_swap_signature():

    pdf_a = TEST_PDF

    pdf_b = SECOND_PDF

    sig_a = sign_bytes(pdf_a)

    sig_b = sign_bytes(pdf_b)

    control_a = verify_bytes(
        pdf_a,
        sig_a,
        MAIN_PUB
    )[0]

    control_b = verify_bytes(
        pdf_b,
        sig_b,
        MAIN_PUB
    )[0]

    swapped_a = verify_bytes(
        pdf_a,
        sig_b,
        MAIN_PUB
    )[0]

    swapped_b = verify_bytes(
        pdf_b,
        sig_a,
        MAIN_PUB
    )[0]


    evidence = [

        f"Document A own signature valid: {control_a}",

        f"Document B own signature valid: {control_b}",

        f"Document A with B signature accepted: {swapped_a}",

        f"Document B with A signature accepted: {swapped_b}",

    ]


    passed = (

        control_a

        and control_b

        and not swapped_a

        and not swapped_b

    )


    return (

        passed,

        (
            "signatures rejected when exchanged between documents"

            if passed

            else "signature swapping check failed"
        ),

        evidence,

    )


# ==================================================
# T3 - INCORRECT PUBLIC KEY
# ==================================================

def t3_wrong_public_key():

    pdf = TEST_PDF

    signature = sign_bytes(pdf)

    correct = verify_bytes(
        pdf,
        signature,
        MAIN_PUB
    )[0]

    other = verify_bytes(
        pdf,
        signature,
        OTHER_PUB
    )[0]

    real_key = MAIN_PUB.read_bytes()

    flipped = bytearray(real_key)

    flipped[len(flipped) // 2] ^= 0x01


    variants = {

        "Random public key":
            os.urandom(len(real_key)),

        "Modified public key":
            bytes(flipped),

    }


    results = {}


    with tempfile.TemporaryDirectory() as directory:

        for name, key in variants.items():

            path = (
                Path(directory)
                / "wrong_public.key"
            )

            path.write_bytes(key)

            results[name] = verify_bytes(

                pdf,

                signature,

                path,

            )[0]


    evidence = [

        f"Correct authority key accepted: {correct}",

        f"Different authority key accepted: {other}",

    ]


    evidence.extend(

        f"{name} accepted: {result}"

        for name, result in results.items()

    )


    passed = (

        correct

        and not other

        and not any(results.values())

    )


    return (

        passed,

        (
            "signature rejected under all tested incorrect keys"

            if passed

            else "public key verification check failed"
        ),

        evidence,

    )


# ==================================================
# T4 - REPLAY AND STALE REQUEST PROTECTION
# ==================================================

def t4_replay():

    evidence = []

    ok = True


    # Fresh legitimate request.

    outcome, frames = exchange(
        fresh_request()
    )

    evidence.append(
        f"Fresh request in a new session: {outcome}"
    )

    ok &= outcome == "served"


    # Previous session replay.

    replay_result = replay_frames(
        frames
    )

    evidence.append(

        f"Previous session replay result: {replay_result}"

    )

    ok &= replay_result == "closed"


    # Duplicate nonce.

    nonce = secrets.token_hex(16)

    first, _ = exchange(
        fresh_request(nonce=nonce)
    )

    second, _ = exchange(
        fresh_request(nonce=nonce)
    )

    evidence.append(

        f"Same nonce in two valid sessions: "
        f"first={first}, second={second}"

    )

    ok &= (

        first == "served"

        and "replayed" in second.lower()

    )


    # Stale timestamp.

    stale, _ = exchange(

        fresh_request(
            timestamp=int(time.time()) - 120
        )

    )

    evidence.append(
        f"Timestamp 120 seconds old: {stale}"
    )

    ok &= "stale" in stale.lower()


    # Future timestamp.

    future, _ = exchange(

        fresh_request(
            timestamp=int(time.time()) + 120
        )

    )

    evidence.append(
        f"Timestamp 120 seconds ahead: {future}"
    )

    ok &= "stale" in future.lower()


    # Missing nonce.

    missing = fresh_request()

    del missing["nonce"]

    missing_result, _ = exchange(
        missing
    )

    evidence.append(
        f"Request without nonce: {missing_result}"
    )

    ok &= "malformed" in missing_result.lower()


    return (

        ok,

        (

            "fresh request accepted and replay/stale requests rejected"

            if ok

            else (

                f"Fresh={outcome}, "

                f"first nonce={first}, "

                f"repeated nonce={second}, "

                f"captured replay={replay_result}, "

                f"stale={stale}, "

                f"future={future}, "

                f"missing={missing_result}"

            )

        ),

        evidence,

    )


# ==================================================
# T5 - HYBRID KEY AGREEMENT AND INPUT SENSITIVITY
# ==================================================

def t5_hybrid_key_agreement():

    server_private, server_public = (
        x25519_kex.generate_keypair()
    )

    client_private, client_public = (
        x25519_kex.generate_keypair()
    )

    kem, kem_public = (
        mlkem_kex.server_keygen()
    )

    try:

        kem_ciphertext, client_pq_secret = (
            mlkem_kex.client_encapsulate(
                kem_public
            )
        )

        server_pq_secret = (
            mlkem_kex.server_decapsulate(
                kem,
                kem_ciphertext
            )
        )

        client_classical = (
            x25519_kex.derive_shared_secret(
                client_private,
                server_public
            )
        )

        server_classical = (
            x25519_kex.derive_shared_secret(
                server_private,
                client_public
            )
        )

        transcript = hybrid_combiner.transcript_hash(

            server_public,

            kem_public,

            client_public,

            kem_ciphertext,

        )

        client_key = hybrid_combiner.combine(

            client_classical,

            client_pq_secret,

            transcript,

        )

        server_key = hybrid_combiner.combine(

            server_classical,

            server_pq_secret,

            transcript,

        )

        classical_match = (
            client_classical == server_classical
        )

        pq_match = (
            client_pq_secret == server_pq_secret
        )

        hybrid_match = (
            client_key == server_key
        )

        message = b"DigiSeva hybrid communication test"

        ciphertext = aead.encrypt(

            client_key,

            message,

            b"response",

        )

        recovered = aead.decrypt(

            server_key,

            ciphertext,

            b"response",

        )

        round_trip = (
            recovered == message
        )


        def flip_first_bit(value):

            return (
                bytes([value[0] ^ 1])
                + value[1:]
            )


        classical_changed = (

            hybrid_combiner.combine(

                flip_first_bit(client_classical),

                client_pq_secret,

                transcript,

            )

            != client_key

        )


        pq_changed = (

            hybrid_combiner.combine(

                client_classical,

                flip_first_bit(client_pq_secret),

                transcript,

            )

            != client_key

        )


        evidence = [

            f"X25519 shared secrets match: {classical_match}",

            f"ML-KEM shared secrets match: {pq_match}",

            f"Hybrid session keys match: {hybrid_match}",

            f"AES-GCM round trip successful: {round_trip}",

            f"Classical input sensitivity: {classical_changed}",

            f"Post-quantum input sensitivity: {pq_changed}",

            "This is a functional correctness test and does "
            "not constitute a formal security proof.",

        ]


        passed = all([

            classical_match,

            pq_match,

            hybrid_match,

            round_trip,

            classical_changed,

            pq_changed,

        ])


        return (

            passed,

            (

                "hybrid key agreement and input sensitivity verified"

                if passed

                else "hybrid key agreement check failed"

            ),

            evidence,

        )

    finally:

        kem.free()


# ==================================================
# T6 - ENCRYPTED REQUEST TAMPERING
# ==================================================

def t6_tampered_ciphertext():

    control, _ = exchange(
        fresh_request()
    )

    tampered, _ = exchange(

        fresh_request(),

        flip_bit=True

    )


    evidence = [

        f"Untouched encrypted request: {control}",

        f"Modified encrypted request: {tampered}",

        "AES-GCM authentication should reject modified ciphertext.",

    ]


    passed = (

        control == "served"

        and tampered == "closed"

    )


    return (

        passed,

        (

            "modified encrypted request rejected"

            if passed

            else (

                f"Untouched request={control}, "

                f"modified request={tampered}"

            )

        ),

        evidence,

    )


# ==================================================
# T7 - MALFORMED SIGNATURE REJECTION
# ==================================================

def t7_garbage_signatures():

    pdf = TEST_PDF

    signature = sign_bytes(pdf)


    variants = {

        "Empty signature":
            b"",

        "First half only":
            signature[:len(signature) // 2],

        "Extra bytes appended":
            signature + b"\x00" * 8,

        "Random bytes of correct length":
            os.urandom(len(signature)),

        "All-zero signature":
            b"\x00" * len(signature),

    }


    outcomes = {

        name: verify_bytes(
            pdf,
            value,
            MAIN_PUB
        )

        for name, value in variants.items()

    }


    evidence = [

        f"{name}: accepted={accepted}"

        + (

            f", error={error}"

            if error

            else ""

        )

        for name, (accepted, error) in outcomes.items()

    ]


    rejected = sum(

        not accepted

        for accepted, _ in outcomes.values()

    )


    passed = (
        rejected == len(variants)
    )


    return (

        passed,

        f"{rejected}/{len(variants)} malformed "
        "signature variants rejected",

        evidence,

    )


# ==================================================
# T8 - PRIVATE KEY ISOLATION
# ==================================================

def t8_private_key_isolation():

    checks = []


    for label, path in (

        (
            "portal/app.py",
            ROOT / "portal" / "app.py"
        ),

        (
            "portal/signing_client.py",
            ROOT / "portal" / "signing_client.py"
        ),

        (
            "signing/verifier.py",
            ROOT / "signing" / "verifier.py"
        ),

    ):

        checks.append((

            f"{label} does not import authority.py",

            "authority" not in imports_of(path),

        ))


    checks.append((

        "signing_service.py imports authority.py",

        "authority" in imports_of(

            ROOT / "portal" / "signing_service.py"

        ),

    ))


    mode = (
        MAIN_PRIV.stat().st_mode & 0o777
    )


    checks.append((

        f"Private key permissions are {oct(mode)} "
        "(expected 0o600)",

        mode == 0o600,

    ))


    checks.append((

        "Public and private keys are stored in separate folders",

        MAIN_PUB.parent != MAIN_PRIV.parent,

    ))


    evidence = [

        f"{description}: {'PASS' if passed else 'FAIL'}"

        for description, passed in checks

    ]


    passed = all(

        passed

        for _, passed in checks

    )


    count = sum(

        passed

        for _, passed in checks

    )


    return (

        passed,

        f"{count}/{len(checks)} isolation checks passed",

        evidence,

    )


# ==================================================
# T9 - AUTHENTICATED HANDSHAKE
# ==================================================

def t9_authenticated_handshake():

    """Validate signing-service handshake authentication."""

    sock, _, _, _, transcript, signature = (
        open_session()
    )

    sock.close()


    # Verify the legitimate service signature.

    signing_client.verify_service_handshake(

        transcript,

        signature,

    )


    wrong_authority_rejected = False

    altered_transcript_rejected = False


    # Generate an independent temporary authority.

    digest = handshake_auth_digest(
        transcript
    )


    with oqs.Signature(
        authority.ALGORITHM
    ) as signer:

        signer.generate_keypair()

        unrelated_signature = signer.sign(
            digest
        )


    # The unrelated authority must be rejected.

    try:

        signing_client.verify_service_handshake(

            transcript,

            unrelated_signature,

        )

    except Exception:

        wrong_authority_rejected = True


    # A modified transcript must also be rejected.

    altered = bytearray(transcript)

    altered[0] ^= 0x01


    try:

        signing_client.verify_service_handshake(

            bytes(altered),

            signature,

        )

    except Exception:

        altered_transcript_rejected = True


    evidence = [

        "Live signing service handshake signature verified: True",

        f"Unrelated authority rejected: {wrong_authority_rejected}",

        f"Modified transcript rejected: {altered_transcript_rejected}",

    ]


    passed = (

        wrong_authority_rejected

        and altered_transcript_rejected

    )


    return (

        passed,

        (

            "valid server authenticated, incorrect signatures "
            "and altered handshakes rejected"

            if passed

            else "handshake authentication check failed"

        ),

        evidence,

    )


# ==================================================
# TEST DEFINITIONS
# ==================================================

TESTS = [

    (
        "T1",
        "Modify one byte of the PDF",
        "Modified PDF rejected",
        t1_modify_one_byte
    ),

    (
        "T2",
        "Swap signatures between documents",
        "Swapped signatures rejected",
        t2_swap_signature
    ),

    (
        "T3",
        "Verify with the wrong public key",
        "Wrong authority key rejected",
        t3_wrong_public_key
    ),

    (
        "T4",
        "Replay and stale-request protection",
        "Replay and stale requests rejected",
        t4_replay
    ),

    (
        "T5",
        "Hybrid key agreement and input sensitivity",
        "Matching session keys and correct input binding",
        t5_hybrid_key_agreement
    ),

    (
        "T6",
        "Modify encrypted request in transit",
        "AES-GCM rejects modified ciphertext",
        t6_tampered_ciphertext
    ),

    (
        "T7",
        "Malformed and garbage signatures",
        "Malformed signatures rejected",
        t7_garbage_signatures
    ),

    (
        "T8",
        "Private-key isolation",
        "Expected imports and private key permissions",
        t8_private_key_isolation
    ),

    (
        "T9",
        "Authenticated handshake",
        "Incorrect authority and altered handshake rejected",
        t9_authenticated_handshake
    ),

]


# ==================================================
# KNOWN LIMITATIONS
# ==================================================

LIMITATIONS = [

    (
        "Key revocation",
        "A production deployment requires a mechanism "
        "for managing and revoking compromised authority keys."
    ),

    (
        "Key storage",
        "Private keys are stored in files. Production systems "
        "should use appropriate protected key management."
    ),

    (
        "Certificate authority trust",
        "The demonstration trusts its locally configured "
        "authority public key."
    ),

    (
        "Browser-to-portal transport",
        "Local development uses HTTP. Production requires HTTPS."
    ),

    (
        "Authentication and access control",
        "The signing service trusts the local portal to supply "
        "citizen identity. Mutual authentication remains pending."
    ),

    (
        "Replay protection scope",
        "The nonce store is held in memory and resets when "
        "the signing service restarts."
    ),

    (
        "Document signature format",
        "Signatures are detached and retained internally "
        "by the portal."
    ),

    (
        "Hybrid protocol review",
        "The custom protocol requires independent security "
        "review before production deployment."
    ),

    (
        "Test coverage",
        "These tests check selected security properties "
        "and do not constitute a formal security audit."
    ),

]


# ==================================================
# ENVIRONMENT INFORMATION
# ==================================================

def environment_lines():

    try:

        library = (

            f"liboqs {oqs.oqs_version()}, "

            f"liboqs-python {oqs.oqs_python_version()}"

        )

    except Exception:

        library = "version not available"


    return [

        f"Date: {datetime.now().strftime('%d %B %Y, %H:%M')}",

        (
            f"Python {platform.python_version()} "
            f"on {platform.system()} ({library})"
        ),

        (
            f"Key exchange: X25519 + {mlkem_kex.ALGORITHM}"
        ),

        (
            f"Digital signature: {authority.ALGORITHM}"
        ),

        "Hashing: SHA3-256",

        "Channel encryption: AES-256-GCM",

        "Handshake authentication: ML-DSA",

        "Database: Isolated temporary SQLite database",

        "Authority keys: Temporary test keys",

        "Administrator approval: Enabled",

    ]


# ==================================================
# MARKDOWN REPORT GENERATION
# ==================================================

def write_report(results):

    passed = sum(

        result["status"] == "PASS"

        for result in results

    )


    failed = sum(

        result["status"] == "FAIL"

        for result in results

    )


    lines = [

        "# DigiSeva Security Test Report",

        "",

        "## Environment",

        "",

    ]


    lines += [

        f"- {line}"

        for line in environment_lines()

    ]


    lines += [

        "",

        "## Summary",

        "",

        f"{passed} passed, {failed} failed.",

        "",

        "| ID | Test | Expected result | Actual result | Status |",

        "|---|---|---|---|---|",

    ]


    lines += [

        (

            f"| {result['id']} | {result['name']} | "

            f"{result['expected']} | {result['actual']} | "

            f"{result['status']} |"

        )

        for result in results

    ]


    lines += [

        "",

        "## Detailed Results",

        "",

    ]


    for result in results:

        lines += [

            f"### {result['id']}. {result['name']}",

            "",

            f"Expected: {result['expected']}  ",

            f"Result: **{result['status']}**",

            "",

        ]


        lines += [

            f"- {item}"

            for item in result["evidence"]

        ]


        lines.append("")


    lines += [

        "## Known Limitations",

        "",

    ]


    lines += [

        f"- **{title}.** {description}"

        for title, description in LIMITATIONS

    ]


    lines += [

        "",

        "## How to Reproduce",

        "",

        "```bash",

        "cd ~/Post-Quantum-E-Governance",

        "source pqc-env/bin/activate",

        "python security_tests/run_security_tests.py",

        "```",

        "",

    ]


    path = (

        ROOT

        / "docs"

        / "security_test_report.md"

    )


    path.parent.mkdir(
        exist_ok=True
    )


    path.write_text(

        "\n".join(lines),

        encoding="utf-8"

    )


    return path


# ==================================================
# RUN ALL SECURITY TESTS
# ==================================================

results = []


say("\nRunning security tests...\n")


for test_id, name, expected, function in TESTS:

    try:

        passed, actual, evidence = function()

        status = (
            "PASS"
            if passed
            else "FAIL"
        )

    except Exception as exc:

        status = "FAIL"

        actual = f"Test crashed: {exc!r}"

        evidence = []


    results.append({

        "id": test_id,

        "name": name,

        "expected": expected,

        "actual": actual,

        "status": status,

        "evidence": evidence,

    })


    say(
        f"{status:<8} {test_id}  {name}"
    )

    say(
        f"         -> {actual}"
    )


# --------------------------------------------------
# RESTORE STANDARD OUTPUT
# --------------------------------------------------

sys.stdout = OUT


# --------------------------------------------------
# GENERATE FINAL REPORT
# --------------------------------------------------

report_path = write_report(
    results
)


failures = sum(

    result["status"] == "FAIL"

    for result in results

)


say()


if failures:

    say(
        f"{failures} test(s) FAILED."
    )

else:

    say(
        f"All {len(results)} security tests PASSED."
    )


say(
    f"Report written to: {report_path}"
)


# --------------------------------------------------
# CLEAN TEMPORARY TEST DATA
# --------------------------------------------------

TMP.cleanup()


sys.exit(
    1 if failures else 0
)