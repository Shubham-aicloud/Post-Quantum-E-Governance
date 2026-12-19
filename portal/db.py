"""DigiSeva - SQLite database management.

Supports:
- Citizen accounts
- Administrator accounts
- Document applications
- Administrator approval and rejection
- Application status tracking
- Photograph storage
- Digitally signed PDF artifacts
- Automatic PDF identification
- Document revocation
- Revocation history
- Audit logging
"""

import json
import sqlite3

from contextlib import closing
from datetime import datetime

import config


# ==================================================
# DATABASE SCHEMA
# ==================================================

SCHEMA = """

CREATE TABLE IF NOT EXISTS citizens (

    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL UNIQUE,
    full_name      TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    created_at     TEXT NOT NULL

);


CREATE TABLE IF NOT EXISTS admins (

    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL UNIQUE,
    full_name      TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    created_at     TEXT NOT NULL

);


CREATE TABLE IF NOT EXISTS documents (

    id          INTEGER PRIMARY KEY AUTOINCREMENT,

    citizen_id  INTEGER NOT NULL
                REFERENCES citizens(id),

    doc_type    TEXT NOT NULL,

    number      TEXT NOT NULL DEFAULT '',

    data        TEXT NOT NULL,

    issued_at   TEXT NOT NULL

);


CREATE TABLE IF NOT EXISTS pending_id_photos (

    document_id INTEGER PRIMARY KEY
                REFERENCES documents(id)
                ON DELETE CASCADE,

    jpeg        BLOB NOT NULL

);


CREATE TABLE IF NOT EXISTS document_artifacts (

    document_id INTEGER PRIMARY KEY
                REFERENCES documents(id),

    pdf         BLOB NOT NULL,

    signature   BLOB NOT NULL,

    signed_at   TEXT NOT NULL,

    channel     TEXT NOT NULL DEFAULT ''

);


CREATE TABLE IF NOT EXISTS audit_log (

    id          INTEGER PRIMARY KEY AUTOINCREMENT,

    actor_type  TEXT NOT NULL,

    actor_id    INTEGER,

    actor_name  TEXT NOT NULL,

    action      TEXT NOT NULL,

    details     TEXT NOT NULL DEFAULT '{}',

    created_at  TEXT NOT NULL

);


-- ------------------------------------------------
-- ADMINISTRATOR APPROVAL AND REJECTION
-- ------------------------------------------------

CREATE TABLE IF NOT EXISTS application_reviews (

    document_id INTEGER PRIMARY KEY
                REFERENCES documents(id),

    admin_id    INTEGER NOT NULL
                REFERENCES admins(id),

    decision    TEXT NOT NULL
                CHECK(
                    decision IN (
                        'approved',
                        'rejected'
                    )
                ),

    reason      TEXT NOT NULL DEFAULT '',

    reviewed_at TEXT NOT NULL,

    CHECK(

        (
            decision = 'approved'
            AND reason = ''
        )

        OR

        (
            decision = 'rejected'
            AND length(trim(reason)) BETWEEN 1 AND 500
        )

    )

);


-- ------------------------------------------------
-- DOCUMENT REVOCATION
-- ------------------------------------------------

CREATE TABLE IF NOT EXISTS document_revocations (

    document_id INTEGER PRIMARY KEY
                REFERENCES document_artifacts(document_id),

    admin_id    INTEGER NOT NULL
                REFERENCES admins(id),

    reason      TEXT NOT NULL
                CHECK(
                    length(trim(reason)) BETWEEN 1 AND 500
                ),

    revoked_at  TEXT NOT NULL

);


-- ------------------------------------------------
-- APPLICATION STATUS VIEW
-- ------------------------------------------------

-- Recreate the view to support revocation.
-- Existing document tables and records are preserved.

DROP VIEW IF EXISTS application_status;


CREATE VIEW application_status AS

SELECT

    d.*,

    d.issued_at AS submitted_at,

    c.username,

    c.full_name AS holder_name,

    r.admin_id AS reviewed_by,

    r.reviewed_at,

    r.reason AS rejection_reason,

    a.signed_at,

    v.revoked_at,

    v.admin_id AS revoked_by,

    v.reason AS revocation_reason,

    CASE

        WHEN v.document_id IS NOT NULL
        THEN 'revoked'

        WHEN a.document_id IS NOT NULL
        THEN 'issued'

        ELSE COALESCE(
            r.decision,
            'pending'
        )

    END AS status

FROM documents d

JOIN citizens c
    ON c.id = d.citizen_id

LEFT JOIN application_reviews r
    ON r.document_id = d.id

LEFT JOIN document_artifacts a
    ON a.document_id = d.id

LEFT JOIN document_revocations v
    ON v.document_id = d.id;

"""


# ==================================================
# DATE AND TIME
# ==================================================

def _now():

    return datetime.now().isoformat(
        timespec="seconds"
    )


# ==================================================
# DATABASE CONNECTION
# ==================================================

def connect():

    config.DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = sqlite3.connect(
        config.DB_PATH,
        timeout=10
    )

    conn.row_factory = sqlite3.Row

    conn.execute(
        "PRAGMA foreign_keys = ON"
    )

    return conn


# ==================================================
# DATABASE INITIALIZATION AND MIGRATION
# ==================================================

def init_db():

    """Initialize database tables and views.

    Existing accounts, applications, approval records,
    PDFs and digital signatures are preserved.
    """

    with closing(connect()) as conn, conn:

        conn.executescript(

            "BEGIN IMMEDIATE;\n"

            + SCHEMA

            + "\nCOMMIT;"

        )


# ==================================================
# DATABASE QUERY HELPERS
# ==================================================

def _one(sql, args):

    with closing(connect()) as conn:

        row = conn.execute(
            sql,
            args
        ).fetchone()

        return dict(row) if row else None


def _many(sql, args=()):

    with closing(connect()) as conn:

        return [

            dict(row)

            for row in conn.execute(
                sql,
                args
            )

        ]


# ==================================================
# ACCOUNT CREATION
# ==================================================

def _create(
    table,
    username,
    name,
    password_hash
):

    if table not in (
        "citizens",
        "admins"
    ):

        raise ValueError(
            "Invalid account type"
        )

    with closing(connect()) as conn, conn:

        cur = conn.execute(

            f"""
            INSERT INTO {table}

            (
                username,
                full_name,
                password_hash,
                created_at
            )

            VALUES (?, ?, ?, ?)

            ON CONFLICT(username) DO NOTHING
            """,

            (
                username,
                name,
                password_hash,
                _now()
            )

        )

        return (
            cur.lastrowid
            if cur.rowcount
            else None
        )


# ==================================================
# CITIZEN MANAGEMENT
# ==================================================

def create_citizen(
    username,
    full_name,
    password_hash
):

    """Create a new citizen account."""

    return _create(

        "citizens",

        username,

        full_name,

        password_hash

    )


def get_citizen_by_username(username):

    return _one(

        """
        SELECT *

        FROM citizens

        WHERE username = ?
        """,

        (username,)

    )


def get_citizen(citizen_id):

    return _one(

        """
        SELECT *

        FROM citizens

        WHERE id = ?
        """,

        (citizen_id,)

    )


def list_citizens_with_counts():

    """Return registered citizens and application counts."""

    return _many(

        """
        SELECT

            c.id,

            c.username,

            c.full_name,

            c.created_at,

            COUNT(d.id) AS documents

        FROM citizens c

        LEFT JOIN documents d
            ON d.citizen_id = c.id

        GROUP BY c.id

        ORDER BY c.id
        """

    )


# ==================================================
# ADMINISTRATOR MANAGEMENT
# ==================================================

def create_admin(
    username,
    full_name,
    password_hash
):

    """Create an administrator account."""

    return _create(

        "admins",

        username,

        full_name,

        password_hash

    )


def get_admin_by_username(username):

    return _one(

        """
        SELECT *

        FROM admins

        WHERE username = ?
        """,

        (username,)

    )


# ==================================================
# DOCUMENT APPLICATION CREATION
# ==================================================

def create_document(
    citizen_id,
    doc_type,
    prefix,
    data,
    *,
    photo=None
):

    """Create a new pending document application."""

    # Citizen ID Card requires a photograph.

    if doc_type == "gov_id_card" and not photo:

        raise ValueError(
            "ID card requires a photograph"
        )

    # Other document types cannot contain photographs.

    if (
        photo is not None
        and doc_type != "gov_id_card"
    ):

        raise ValueError(
            "Only ID cards accept photographs"
        )

    with closing(connect()) as conn, conn:

        stamp = _now()

        cur = conn.execute(

            """
            INSERT INTO documents

            (
                citizen_id,
                doc_type,
                data,
                issued_at
            )

            VALUES (?, ?, ?, ?)
            """,

            (
                citizen_id,
                doc_type,
                json.dumps(data),
                stamp
            )

        )

        doc_id = cur.lastrowid

        # Generate application number.

        number = (
            f"{prefix}-{stamp[:4]}-{doc_id:06d}"
        )

        conn.execute(

            """
            UPDATE documents

            SET number = ?

            WHERE id = ?
            """,

            (
                number,
                doc_id
            )

        )

        # Store photograph for pending ID applications.

        if photo:

            conn.execute(

                """
                INSERT INTO pending_id_photos

                (
                    document_id,
                    jpeg
                )

                VALUES (?, ?)
                """,

                (
                    doc_id,
                    photo
                )

            )

        return doc_id


# ==================================================
# DOCUMENT DATA PROCESSING
# ==================================================

def _document(row):

    """Convert stored document information into a dictionary."""

    if row:

        row["data"] = json.loads(
            row["data"]
        )

        photo = row.pop(
            "jpeg",
            None
        )

        if photo:

            row["photo"] = photo

    return row


# ==================================================
# DOCUMENT LOOKUP QUERY
# ==================================================

LOOKUP = """

SELECT

    s.*,

    p.jpeg

FROM application_status s

LEFT JOIN pending_id_photos p
    ON p.document_id = s.id

WHERE s.id = ?

"""


# ==================================================
# CITIZEN DOCUMENT LOOKUP
# ==================================================

def get_document(
    doc_id,
    citizen_id
):

    """Return a document only for its registered owner."""

    return _document(

        _one(

            LOOKUP + " AND s.citizen_id = ?",

            (
                doc_id,
                citizen_id
            )

        )

    )


# ==================================================
# ADMINISTRATOR DOCUMENT LOOKUP
# ==================================================

def get_document_by_id(doc_id):

    """Retrieve a document for administrator operations."""

    return _document(

        _one(

            LOOKUP,

            (doc_id,)

        )

    )


# ==================================================
# DOCUMENT SIGNING ELIGIBILITY
# ==================================================

def get_document_for_signing(
    doc_id,
    citizen_id
):

    """Return only approved and unissued applications.

    Pending, rejected, issued and revoked documents
    cannot be signed through this function.
    """

    document = get_document(
        doc_id,
        citizen_id
    )

    if not document:

        return None

    if document["status"] != "approved":

        return None

    # ID card photograph validation.

    if (

        document["doc_type"] == "gov_id_card"

        and not document.get("photo")

    ):

        return None

    return document


# ==================================================
# CITIZEN APPLICATION HISTORY
# ==================================================

def list_documents(citizen_id):

    """Return all applications belonging to a citizen."""

    rows = _many(

        """
        SELECT *

        FROM application_status

        WHERE citizen_id = ?

        ORDER BY id DESC
        """,

        (citizen_id,)

    )

    return [

        _document(row)

        for row in rows

    ]


# ==================================================
# RECENT DOCUMENTS
# ==================================================

def list_recent_documents(limit=20):

    """Return recent applications for the admin dashboard."""

    rows = _many(

        """
        SELECT *

        FROM application_status

        ORDER BY id DESC

        LIMIT ?
        """,

        (limit,)

    )

    return [

        _document(row)

        for row in rows

    ]


# ==================================================
# PENDING DOCUMENTS
# ==================================================

def list_pending_documents():

    """Return applications awaiting administrator approval."""

    rows = _many(

        """
        SELECT *

        FROM application_status

        WHERE status = 'pending'

        ORDER BY id
        """

    )

    return [

        _document(row)

        for row in rows

    ]


# ==================================================
# APPROVED DOCUMENTS AWAITING SIGNATURE
# ==================================================

def list_awaiting_signature():

    """Return approved applications awaiting digital signing."""

    return _many(

        """
        SELECT

            id,

            number,

            doc_type,

            holder_name,

            submitted_at,

            status

        FROM application_status

        WHERE status = 'approved'

        ORDER BY reviewed_at, id
        """

    )


# ==================================================
# AUDIT LOG INTERNAL HELPER
# ==================================================

def _audit(
    conn,
    actor_type,
    actor_id,
    actor_name,
    action,
    details
):

    conn.execute(

        """
        INSERT INTO audit_log

        (
            actor_type,
            actor_id,
            actor_name,
            action,
            details,
            created_at
        )

        VALUES (?, ?, ?, ?, ?, ?)
        """,

        (
            actor_type,

            actor_id,

            actor_name,

            action,

            json.dumps(details or {}),

            _now()
        )

    )


# ==================================================
# PUBLIC AUDIT LOG FUNCTION
# ==================================================

def add_audit_event(
    actor_type,
    actor_id,
    actor_name,
    action,
    details=None
):

    """Record non-sensitive application activity."""

    with closing(connect()) as conn, conn:

        _audit(

            conn,

            actor_type,

            actor_id,

            actor_name,

            action,

            details

        )


# ==================================================
# LIST AUDIT EVENTS
# ==================================================

def list_audit_events(limit=100):

    events = _many(

        """
        SELECT *

        FROM audit_log

        ORDER BY id DESC

        LIMIT ?
        """,

        (limit,)

    )

    for event in events:

        event["details"] = json.loads(
            event["details"]
        )

    return events


# ==================================================
# ADMINISTRATOR APPROVAL AND REJECTION
# ==================================================

def review_document(
    doc_id,
    admin_id,
    decision,
    reason=""
):

    """Approve or reject a pending application.

    The Flask route must obtain admin_id from the
    authenticated administrator session.
    """

    reason = reason.strip()

    # Validate decision.

    if decision not in (

        "approved",

        "rejected"

    ):

        raise ValueError(
            "Invalid decision"
        )

    # Validate rejection reason.

    if decision == "rejected":

        if not 1 <= len(reason) <= 500:

            raise ValueError(
                "Enter a rejection reason of 1–500 characters"
            )

    # Approval cannot include a rejection reason.

    if decision == "approved" and reason:

        raise ValueError(
            "Approval cannot include a rejection reason"
        )

    with closing(connect()) as conn, conn:

        # Prevent conflicting administrator decisions.

        conn.execute(
            "BEGIN IMMEDIATE"
        )

        # Verify administrator exists.

        admin = conn.execute(

            """
            SELECT full_name

            FROM admins

            WHERE id = ?
            """,

            (admin_id,)

        ).fetchone()

        if not admin:

            raise PermissionError(
                "Unknown administrator"
            )

        # Retrieve application.

        document = conn.execute(

            LOOKUP,

            (doc_id,)

        ).fetchone()

        if not document:

            raise ValueError(
                "Application not found"
            )

        # Only pending applications can be reviewed.

        if document["status"] != "pending":

            raise ValueError(
                "Application is not pending"
            )

        # Prevent ID approval without a photograph.

        if (

            decision == "approved"

            and document["doc_type"] == "gov_id_card"

            and not document["jpeg"]

        ):

            raise ValueError(
                "Missing photograph. Request a new application."
            )

        # Save administrative decision.

        conn.execute(

            """
            INSERT INTO application_reviews

            (
                document_id,
                admin_id,
                decision,
                reason,
                reviewed_at
            )

            VALUES (?, ?, ?, ?, ?)
            """,

            (
                doc_id,

                admin_id,

                decision,

                reason,

                _now()
            )

        )

        # Remove temporary photograph after rejection.

        if decision == "rejected":

            conn.execute(

                """
                DELETE FROM pending_id_photos

                WHERE document_id = ?
                """,

                (doc_id,)

            )

        # Record approval or rejection.

        _audit(

            conn,

            "admin",

            admin_id,

            admin["full_name"],

            "application_" + decision,

            {

                "document_id": doc_id

            }

        )


# ==================================================
# SAVE DIGITALLY SIGNED DOCUMENT
# ==================================================

def save_document_artifact(
    document_id,
    pdf,
    signature,
    channel=""
):

    """Store the original PDF and detached signature.

    Only approved applications can become issued.

    Existing signed or revoked documents cannot
    be overwritten through this function.
    """

    if not pdf or not signature:

        raise ValueError(
            "Missing PDF or signature"
        )

    with closing(connect()) as conn, conn:

        conn.execute(
            "BEGIN IMMEDIATE"
        )

        cur = conn.execute(

            """
            INSERT INTO document_artifacts

            (
                document_id,
                pdf,
                signature,
                signed_at,
                channel
            )

            SELECT

                id,

                ?,

                ?,

                ?,

                ?

            FROM application_status

            WHERE id = ?

            AND status = 'approved'
            """,

            (
                pdf,

                signature,

                _now(),

                channel,

                document_id
            )

        )

        if cur.rowcount != 1:

            raise ValueError(
                "Only approved, unissued documents can be issued"
            )

        # Remove temporary photograph after issuance.

        conn.execute(

            """
            DELETE FROM pending_id_photos

            WHERE document_id = ?
            """,

            (document_id,)

        )


# ==================================================
# AUTOMATIC PDF IDENTIFICATION
# ==================================================

def find_exact_pdf(pdf_bytes):

    """Identify a registered PDF using its exact contents.

    Revoked documents remain identifiable so that
    the portal can display their revocation status.

    Cryptographic verification is performed separately.
    """

    rows = _many(

        """
        SELECT document_id

        FROM document_artifacts

        WHERE pdf = ?

        LIMIT 2
        """,

        (
            sqlite3.Binary(pdf_bytes),
        )

    )

    if len(rows) == 1:

        return rows[0]["document_id"]

    return None


# ==================================================
# RETRIEVE SIGNED DOCUMENT ARTIFACT
# ==================================================

def get_document_artifact(document_id):

    """Retrieve the exact stored PDF and signature.

    Revoked artifacts remain available internally
    for verification and auditing purposes.
    """

    return _one(

        """
        SELECT *

        FROM document_artifacts

        WHERE document_id = ?
        """,

        (document_id,)

    )


# ==================================================
# DOCUMENT REVOCATION
# ==================================================

def revoke_document(
    doc_id,
    admin_id,
    reason
):

    """Revoke a previously issued document.

    Requirements:

    - Administrator must exist.
    - Document must exist.
    - Document must currently be issued.
    - A revocation reason is mandatory.
    - Duplicate revocation is prohibited.
    - Original PDF and signature are preserved.
    - Revocation is recorded in the audit log.

    The Flask route must obtain admin_id from the
    authenticated administrator session.
    """

    # Validate revocation reason.

    if (

        not isinstance(reason, str)

        or not 1 <= len(reason.strip()) <= 500

        or "\x00" in reason

    ):

        raise ValueError(
            "Enter a revocation reason of 1–500 characters"
        )

    reason = reason.strip()

    # Validate administrator identifier.

    if (
        type(admin_id) is not int
        or admin_id <= 0
    ):

        raise PermissionError(
            "Invalid administrator"
        )

    # Validate document identifier.

    if (
        type(doc_id) is not int
        or doc_id <= 0
    ):

        raise ValueError(
            "Invalid document ID"
        )

    with closing(connect()) as conn, conn:

        # Prevent conflicting revocation operations.

        conn.execute(
            "BEGIN IMMEDIATE"
        )

        # Verify administrator identity.

        admin = conn.execute(

            """
            SELECT full_name

            FROM admins

            WHERE id = ?
            """,

            (admin_id,)

        ).fetchone()

        if not admin:

            raise PermissionError(
                "Unknown administrator"
            )

        # Retrieve current document status.

        document = conn.execute(

            """
            SELECT status

            FROM application_status

            WHERE id = ?
            """,

            (doc_id,)

        ).fetchone()

        # Only issued documents can be revoked.

        if (
            not document
            or document["status"] != "issued"
        ):

            raise ValueError(
                "Only an active issued document can be revoked"
            )

        # Store revocation information.

        conn.execute(

            """
            INSERT INTO document_revocations

            (
                document_id,

                admin_id,

                reason,

                revoked_at
            )

            VALUES (?, ?, ?, ?)
            """,

            (
                doc_id,

                admin_id,

                reason,

                _now()
            )

        )

        # Record the revocation in the same transaction.
        # Keep the reason in the dedicated revocation table.

        _audit(

            conn,

            "admin",

            admin_id,

            admin["full_name"],

            "document_revoked",

            {

                "document_id": doc_id

            }

        )


# ==================================================
# RETRIEVE REVOCATION INFORMATION
# ==================================================

def get_revocation(doc_id):

    """Retrieve the revocation record of a document."""

    return _one(

        """
        SELECT *

        FROM document_revocations

        WHERE document_id = ?
        """,

        (doc_id,)

    )


# ==================================================
# LIST REVOKED DOCUMENTS
# ==================================================

def list_revoked_documents(limit=100):

    """Return revoked documents for administrator review."""

    rows = _many(

        """
        SELECT *

        FROM application_status

        WHERE status = 'revoked'

        ORDER BY revoked_at DESC, id DESC

        LIMIT ?
        """,

        (limit,)

    )

    return [

        _document(row)

        for row in rows

    ]