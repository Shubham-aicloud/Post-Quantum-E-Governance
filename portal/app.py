"""Post-Quantum E-Governance Demo Portal.

DigiSeva provides citizen registration, document applications,
administrator approval, digital signing, document verification,
revocation and persistent login rate limiting.

The separate signing service holds the ML-DSA private key.
The portal uses the authority public key for verification.
"""

import hashlib
import hmac
import io
import json
import os
import re
import tempfile
import time

from contextlib import closing
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

import config
import common
import verifier
import records
import forms
import signing_client
import db

from id_photo import PhotoError, prepare_photo


# --------------------------------------------------
# FLASK APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

portal_secret = os.environ.get("PORTAL_SECRET", "")

if len(portal_secret.encode("utf-8")) < 32:
    raise RuntimeError(
        "PORTAL_SECRET is missing or too short. "
        "Set it to a randomly generated secret of at least 32 bytes."
    )

app.secret_key = portal_secret

https_enabled = os.environ.get(
    "PORTAL_HTTPS", "false"
).strip().lower() in ("1", "true", "yes", "on")

app.config.update(
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=https_enabled,
    SESSION_COOKIE_SAMESITE="Lax",
    WTF_CSRF_ENABLED=True,
    WTF_CSRF_CHECK_DEFAULT=True,
    WTF_CSRF_TIME_LIMIT=3600
)

csrf = CSRFProtect(app)

db.init_db()


# --------------------------------------------------
# LOGIN RATE LIMIT CONFIGURATION
# --------------------------------------------------

LOGIN_WINDOW_SECONDS = 900

ACCOUNT_FAILURE_LIMIT = 5

IP_FAILURE_LIMIT = 30


# --------------------------------------------------
# AUTHENTICATION
# --------------------------------------------------

def login_required(view):

    @wraps(view)
    def wrapper(*args, **kwargs):

        if "citizen" not in session or "admin" in session:

            flash("Please log in as a citizen.", "error")

            return redirect(
                url_for("login", role="citizen")
            )

        return view(*args, **kwargs)

    return wrapper


def admin_required(view):

    @wraps(view)
    def wrapper(*args, **kwargs):

        if "admin" not in session or "citizen" in session:

            flash(
                "Please log in as an administrator.",
                "error"
            )

            return redirect(
                url_for("login", role="admin")
            )

        return view(*args, **kwargs)

    return wrapper


def current_citizen():

    username = session.get("citizen")

    return (
        db.get_citizen_by_username(username)
        if username else None
    )


def current_admin():

    username = session.get("admin")

    return (
        db.get_admin_by_username(username)
        if username else None
    )


@app.context_processor
def inject_user():

    citizen = current_citizen()
    admin = current_admin()

    return {
        "current_name": citizen["full_name"] if citizen else None,
        "admin_name": admin["full_name"] if admin else None
    }


# --------------------------------------------------
# PUBLIC KEY FINGERPRINT
# --------------------------------------------------

def public_key_fingerprint():

    if config.PUBLIC_KEY_PATH.exists():

        return hashlib.sha3_256(
            config.PUBLIC_KEY_PATH.read_bytes()
        ).hexdigest()

    return None


# --------------------------------------------------
# AUDIT LOGGING
# --------------------------------------------------

def record_event(actor_type, actor, action, details=None):

    db.add_audit_event(
        actor_type,
        actor["id"],
        actor["full_name"],
        action,
        details
    )


# --------------------------------------------------
# PERSISTENT LOGIN RATE LIMITING
# --------------------------------------------------

def login_limit(role, username, ip, success=None):
    """
    Check and update persistent login restrictions.

    success=None:
        Check existing restrictions.

    success=False:
        Record an unsuccessful login.

    success=True:
        Clear failures for the account-IP combination.

    Returns the remaining restriction time in seconds.
    """

    def key(*parts):

        return hmac.new(
            current_app.secret_key.encode(),
            json.dumps(parts).encode(),
            hashlib.sha256
        ).hexdigest()

    scopes = [
        (
            key(ip),
            IP_FAILURE_LIMIT,
            "ip"
        ),
        (
            key(ip, role, username),
            ACCOUNT_FAILURE_LIMIT,
            "account_ip"
        )
    ]

    with closing(db.connect()) as conn, conn:

        # Serialize rate-limit database updates.
        conn.execute("BEGIN IMMEDIATE")

        # Automatically initialize persistent storage.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_limits (
                k TEXT PRIMARY KEY,
                failures TEXT NOT NULL,
                expires INTEGER NOT NULL
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS login_expiry
            ON login_limits(expires)
        """)

        now = int(time.time())

        # Remove expired restrictions.
        conn.execute(
            "DELETE FROM login_limits WHERE expires <= ?",
            (now,)
        )

        states = []

        wait = 0

        for k, limit, name in scopes:

            row = conn.execute(
                """
                SELECT failures, expires
                FROM login_limits
                WHERE k = ?
                """,
                (k,)
            ).fetchone()

            hits = json.loads(row[0]) if row else []

            # Existing temporary restriction.
            if len(hits) >= limit:

                wait = max(
                    wait,
                    row[1] - now
                )

            # Retain failures within the tracking window.
            recent_hits = [
                timestamp
                for timestamp in hits
                if timestamp > now - LOGIN_WINDOW_SECONDS
            ]

            states.append(
                (k, limit, name, recent_hits)
            )

        # Check-only request or active restriction.
        if wait or success is None:
            return wait

        # Successful login clears account-IP failures.
        # Preserve IP-wide failure history.
        if success:

            conn.execute(
                "DELETE FROM login_limits WHERE k = ?",
                (scopes[1][0],)
            )

            return 0

        # Record unsuccessful login.
        for k, limit, name, hits in states:

            hits.append(now)

            conn.execute(
                """
                INSERT OR REPLACE INTO login_limits
                (k, failures, expires)
                VALUES (?, ?, ?)
                """,
                (
                    k,
                    json.dumps(hits),
                    now + LOGIN_WINDOW_SECONDS
                )
            )

            # Apply temporary restriction.
            if len(hits) >= limit:

                wait = LOGIN_WINDOW_SECONDS

                # Record the restriction in the audit log.
                # Passwords and raw IP addresses are excluded.
                db._audit(
                    conn,
                    "system",
                    None,
                    "DigiSeva",
                    "login_rate_limited",
                    {
                        "scope": name,
                        "role": role,
                        "source": scopes[0][0][:16]
                    }
                )

        return wait


# --------------------------------------------------
# RATE LIMIT RESPONSE
# --------------------------------------------------

def limited_response(role, seconds):
    """Return HTTP 429 with the remaining retry time."""

    minutes = (seconds + 59) // 60

    unit = "minute" if minutes == 1 else "minutes"

    flash(
        "Too many unsuccessful login attempts. "
        f"Please try again in {minutes} {unit}.",
        "error"
    )

    return (
        render_template(
            "login.html",
            role=role
        ),
        429,
        {
            "Retry-After": str(seconds),
            "Cache-Control": "no-store"
        }
    )


# --------------------------------------------------
# DOCUMENT SIGNING
# --------------------------------------------------

def ensure_signed_artifact(document_id, citizen_id):
    """Sign an eligible document if no artifact exists."""

    existing = db.get_document_artifact(document_id)

    if existing:
        return existing

    if not db.get_document_for_signing(
        document_id,
        citizen_id
    ):
        raise PermissionError(
            "Application is not eligible for signing"
        )

    signed = signing_client.fetch_signed_document(
        citizen_id,
        document_id
    )

    db.save_document_artifact(
        document_id,
        signed.pdf,
        signed.signature,
        signed.channel
    )

    return db.get_document_artifact(document_id)


# --------------------------------------------------
# DIGITAL SIGNATURE VERIFICATION
# --------------------------------------------------

def verify_stored_artifact(artifact):
    """Verify the exact PDF and signature stored in SQLite."""

    if not config.PUBLIC_KEY_PATH.exists():

        raise FileNotFoundError(
            "Authority public key is not available."
        )

    with tempfile.TemporaryDirectory() as tmp:

        pdf_path = Path(tmp, "document.pdf")

        sig_path = Path(tmp, "document.sig")

        pdf_path.write_bytes(artifact["pdf"])

        sig_path.write_bytes(artifact["signature"])

        return verifier.verify_document(
            pdf_path,
            sig_path,
            config.PUBLIC_KEY_PATH
        )


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.route("/")
def home():

    return render_template("home.html")


# --------------------------------------------------
# CITIZEN REGISTRATION
# --------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip().lower()

        full_name = request.form.get(
            "full_name", ""
        ).strip()

        password = request.form.get("password", "")

        confirm = request.form.get(
            "confirm_password", ""
        )

        if not username or not full_name or not password:

            flash(
                "Please complete all required fields.",
                "error"
            )

        elif not re.fullmatch(r"[a-z0-9_]{3,30}", username):

            flash(
                "Username must contain 3–30 letters, "
                "numbers or underscores.",
                "error"
            )

        elif len(full_name) > 100:

            flash("Full name is too long.", "error")

        elif len(password) < 8:

            flash(
                "Password must contain at least 8 characters.",
                "error"
            )

        elif password != confirm:

            flash("Passwords do not match.", "error")

        else:

            citizen_id = db.create_citizen(
                username,
                full_name,
                generate_password_hash(password)
            )

            if citizen_id is None:

                flash(
                    "That username is already registered.",
                    "error"
                )

            else:

                db.add_audit_event(
                    "citizen",
                    citizen_id,
                    full_name,
                    "registration"
                )

                flash(
                    "Registration successful. Please log in.",
                    "success"
                )

                return redirect(
                    url_for("login", role="citizen")
                )

    return render_template("register.html")


# --------------------------------------------------
# LOGIN WITH RATE LIMITING
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    role = request.values.get("role", "citizen")

    if role not in ("citizen", "admin"):
        role = "citizen"

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get("password", "")

        # Use the connecting IP address.
        ip = request.remote_addr or "unknown"

        # Check restrictions before verifying passwords.
        wait = login_limit(
            role,
            username,
            ip
        )

        if wait > 0:
            return limited_response(role, wait)

        # Retrieve account.
        account = (
            db.get_admin_by_username(username)
            if role == "admin"
            else db.get_citizen_by_username(username)
        )

        # Verify password.
        authenticated = bool(
            account
            and check_password_hash(
                account["password_hash"],
                password
            )
        )

        # Record authentication result and recheck limit.
        wait = login_limit(
            role,
            username,
            ip,
            success=authenticated
        )

        if wait > 0:
            return limited_response(role, wait)

        # Successful authentication.
        if authenticated:

            session.clear()

            if role == "admin":

                session["admin"] = username

                record_event(
                    "admin",
                    account,
                    "login"
                )

                flash(
                    "Administrator login successful.",
                    "success"
                )

                return redirect(
                    url_for("admin_dashboard")
                )

            session["citizen"] = username

            record_event(
                "citizen",
                account,
                "login"
            )

            flash(
                "Citizen login successful.",
                "success"
            )

            return redirect(
                url_for("documents")
            )

        # Generic error for unsuccessful authentication.
        flash(
            "Invalid username or password.",
            "error"
        )

    return render_template(
        "login.html",
        role=role
    )


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
def logout():
    """End the current CSRF-protected session."""

    session.clear()

    flash(
        "You have been logged out.",
        "info"
    )

    return redirect(url_for("home"))


# --------------------------------------------------
# CITIZEN DOCUMENT DASHBOARD
# --------------------------------------------------

@app.route("/documents")
@login_required
def documents():

    citizen = current_citizen()

    if not citizen:

        session.clear()

        return redirect(
            url_for("login", role="citizen")
        )

    stored_docs = db.list_documents(citizen["id"])

    docs = []

    for document in stored_docs:

        metadata = records.DOCUMENT_TYPES.get(
            document["doc_type"]
        )

        if not metadata:
            continue

        artifact = db.get_document_artifact(
            document["id"]
        )

        docs.append({
            **document,
            "title": metadata["title"],
            "blurb": metadata["blurb"],
            "authority": metadata["authority"],
            "issued": document["issued_at"],
            "signed": artifact is not None,
            "channel": artifact["channel"] if artifact else ""
        })

    return render_template(
        "documents.html",
        docs=docs,
        document_types=records.DOCUMENT_TYPES
    )


# --------------------------------------------------
# APPLY FOR A DOCUMENT
# --------------------------------------------------

@app.route("/apply/<doc_type>", methods=["GET", "POST"])
@login_required
def apply_document(doc_type):

    if doc_type not in records.DOCUMENT_TYPES:
        abort(404)

    citizen = current_citizen()

    if not citizen:

        session.clear()

        return redirect(
            url_for("login", role="citizen")
        )

    schema = forms.FORM_SCHEMAS[doc_type]

    errors = {}

    if request.method == "POST":

        clean, errors = forms.validate(
            doc_type,
            request.form
        )

        photo = None

        # Citizen ID Card photograph processing.
        if doc_type == "gov_id_card":

            try:

                photo = prepare_photo(
                    request.files.getlist("photo")
                )

            except PhotoError as exc:

                errors["photo"] = str(exc)

            if errors and photo is not None:

                errors["photo"] = (
                    "Please select your photograph again "
                    "after correcting the form."
                )

        if not errors:

            data = forms.finalize(
                doc_type,
                clean
            )

            metadata = records.DOCUMENT_TYPES[doc_type]

            document_id = db.create_document(
                citizen["id"],
                doc_type,
                metadata["prefix"],
                data,
                photo=photo
            )

            record_event(
                "citizen",
                citizen,
                "document_application_submitted",
                {
                    "document_id": document_id,
                    "doc_type": doc_type
                }
            )

            flash(
                "Application submitted for administrator review.",
                "success"
            )

            return redirect(
                url_for("documents")
            )

    return render_template(
        "apply.html",
        doc_type=doc_type,
        metadata=records.DOCUMENT_TYPES[doc_type],
        schema=schema,
        errors=errors
    )


# --------------------------------------------------
# RETRY DIGITAL SIGNING
# --------------------------------------------------

@app.route("/sign/<int:doc_id>", methods=["POST"])
@login_required
def retry_signing(doc_id):

    citizen = current_citizen()

    if not citizen:
        abort(403)

    document = db.get_document(
        doc_id,
        citizen["id"]
    )

    if not document:
        abort(404)

    if db.get_document_artifact(doc_id):

        flash(
            "This document has already been signed.",
            "info"
        )

        return redirect(url_for("documents"))

    if document["status"] != "approved":
        abort(403)

    try:

        ensure_signed_artifact(
            doc_id,
            citizen["id"]
        )

        record_event(
            "citizen",
            citizen,
            "document_signing_retry_success",
            {
                "document_id": doc_id
            }
        )

        flash(
            "Document signed successfully.",
            "success"
        )

    except Exception:

        app.logger.exception(
            "Signing retry failed for document %s",
            doc_id
        )

        flash(
            "Signing is still unavailable. "
            "Please try again later.",
            "error"
        )

    return redirect(url_for("documents"))


# --------------------------------------------------
# DOWNLOAD PDF
# --------------------------------------------------

@app.route("/download/<int:doc_id>")
@login_required
def download_document(doc_id):
    """Download only the PDF and retain the signature internally."""

    citizen = current_citizen()

    if not citizen:
        abort(403)

    document = db.get_document(
        doc_id,
        citizen["id"]
    )

    if not document:
        abort(404)

    artifact = db.get_document_artifact(doc_id)

    if not artifact:

        flash(
            "This document has not been signed yet.",
            "warning"
        )

        return redirect(url_for("documents"))

    # Prevent downloads of revoked certificates.
    if db.get_revocation(doc_id):

        abort(
            410,
            description="This document has been revoked."
        )

    record_event(
        "citizen",
        citizen,
        "document_download",
        {
            "document_id": doc_id
        }
    )

    pdf_file = io.BytesIO(artifact["pdf"])

    pdf_file.seek(0)

    return send_file(
        pdf_file,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{document['number']}.pdf"
    )


# --------------------------------------------------
# DOCUMENT VERIFICATION HUB
# --------------------------------------------------

@app.route("/verify", methods=["GET", "POST"])
def verify():

    citizen = (
        current_citizen()
        if "admin" not in session else None
    )

    admin = (
        current_admin()
        if "citizen" not in session else None
    )

    if request.method == "POST":

        if not citizen and not admin:

            flash(
                "Please log in to verify a document.",
                "error"
            )

            return redirect(url_for("login"))

        pdf = request.files.get("pdf")

        if not pdf or not pdf.filename:

            flash(
                "Choose a PDF file to verify.",
                "error"
            )

            return redirect(url_for("verify"))

        # Administrator automatic PDF identification.
        if admin:

            uploaded = pdf.read()

            doc_id = db.find_exact_pdf(uploaded)

            if doc_id is None:

                record_event(
                    "admin",
                    admin,
                    "admin_pdf_upload_unmatched",
                    {
                        "reason": "no_unique_match"
                    }
                )

                return render_template(
                    "verify.html",
                    is_hub=True,
                    guest_view=False,
                    admin_view=True,
                    signed_docs=[],
                    document=None,
                    artifact_ready=False,
                    result={
                        "ok": False,
                        "unmatched": True,
                        "filename": pdf.filename
                    }
                )

            document = db.get_document_by_id(doc_id)

        else:

            # Citizens may verify only their own documents.
            doc_id = request.form.get(
                "doc_id",
                type=int
            )

            if not doc_id or not 0 < doc_id <= 9223372036854775807:

                flash(
                    "Please select a registered document.",
                    "error"
                )

                return redirect(url_for("verify"))

            document = db.get_document(
                doc_id,
                citizen["id"]
            )

        if not document:
            abort(404)

        artifact = db.get_document_artifact(doc_id)

        if not artifact:

            flash(
                "No stored signature is available "
                "for that document yet.",
                "warning"
            )

            return redirect(url_for("verify"))

        if not config.PUBLIC_KEY_PATH.exists():

            flash(
                "Authority public key is not available.",
                "error"
            )

            return redirect(url_for("verify"))

        with tempfile.TemporaryDirectory() as tmp:

            pdf_path = Path(tmp, "uploaded.pdf")

            sig_path = Path(tmp, "document.sig")

            if admin:

                pdf_path.write_bytes(uploaded)

            else:

                pdf.save(pdf_path)

            sig_path.write_bytes(
                artifact["signature"]
            )

            try:

                ok = verifier.verify_document(
                    pdf_path,
                    sig_path,
                    config.PUBLIC_KEY_PATH
                )

            except Exception:

                app.logger.exception(
                    "Uploaded PDF verification error "
                    "for document %s",
                    doc_id
                )

                ok = False

            digest = hashlib.sha3_256(
                pdf_path.read_bytes()
            ).hexdigest()

        valid = (
            bool(ok)
            and document["status"] == "issued"
        )

        if admin:

            record_event(
                "admin",
                admin,
                "admin_pdf_upload_verification",
                {
                    "document_id": doc_id,
                    "signature_valid": bool(ok),
                    "valid": valid
                }
            )

        else:

            record_event(
                "citizen",
                citizen,
                "document_pdf_upload_verification",
                {
                    "document_id": doc_id,
                    "signature_valid": bool(ok),
                    "valid": valid
                }
            )

        result = {
            "ok": valid,
            "signature_valid": bool(ok),
            "revoked": document["status"] == "revoked",
            "filename": pdf.filename,
            "digest": digest,
            "key_source": "Portal authority public key"
        }

        signed_docs = []

        if citizen:

            for d in db.list_documents(citizen["id"]):

                metadata = records.DOCUMENT_TYPES.get(
                    d["doc_type"]
                )

                if metadata and db.get_document_artifact(d["id"]):

                    signed_docs.append({
                        **d,
                        "title": metadata["title"]
                    })

        return render_template(
            "verify.html",
            is_hub=True,
            guest_view=False,
            admin_view=bool(admin),
            signed_docs=signed_docs,
            result=result,
            document=document,
            artifact_ready=True,
            fingerprint=public_key_fingerprint()
        )

    signed_docs = []

    if citizen:

        for d in db.list_documents(citizen["id"]):

            metadata = records.DOCUMENT_TYPES.get(
                d["doc_type"]
            )

            if metadata and db.get_document_artifact(d["id"]):

                signed_docs.append({
                    **d,
                    "title": metadata["title"]
                })

    return render_template(
        "verify.html",
        is_hub=True,
        guest_view=(not citizen and not admin),
        admin_view=bool(admin),
        signed_docs=signed_docs,
        result=None,
        document=None,
        artifact_ready=False,
        fingerprint=public_key_fingerprint()
    )


# --------------------------------------------------
# CITIZEN DOCUMENT VERIFICATION
# --------------------------------------------------

@app.route("/verify/<int:doc_id>")
@login_required
def verify_citizen_document(doc_id):

    citizen = current_citizen()

    if not citizen:
        abort(403)

    document = db.get_document(
        doc_id,
        citizen["id"]
    )

    if not document:
        abort(404)

    artifact = db.get_document_artifact(doc_id)

    result = None

    if artifact:

        try:

            ok = verify_stored_artifact(artifact)

        except Exception:

            app.logger.exception(
                "Verification error for document %s",
                doc_id
            )

            ok = False

        valid = (
            bool(ok)
            and document["status"] == "issued"
        )

        result = {
            "ok": valid,
            "signature_valid": bool(ok),
            "revoked": document["status"] == "revoked",
            "filename": document["number"] + ".pdf",
            "digest": hashlib.sha3_256(
                artifact["pdf"]
            ).hexdigest(),
            "key_source": "Portal authority public key"
        }

        record_event(
            "citizen",
            citizen,
            "document_verification",
            {
                "document_id": doc_id,
                "signature_valid": bool(ok),
                "valid": valid
            }
        )

    return render_template(
        "verify.html",
        result=result,
        document=document,
        artifact_ready=artifact is not None,
        fingerprint=public_key_fingerprint(),
        admin_view=False
    )


# --------------------------------------------------
# ADMINISTRATOR DOCUMENT VERIFICATION
# --------------------------------------------------

@app.route("/admin/verify/<int:doc_id>")
@admin_required
def verify_admin_document(doc_id):

    admin = current_admin()

    if not admin:
        abort(403)

    document = db.get_document_by_id(doc_id)

    if not document:
        abort(404)

    artifact = db.get_document_artifact(doc_id)

    result = None

    if artifact:

        try:

            ok = verify_stored_artifact(artifact)

        except Exception:

            app.logger.exception(
                "Admin verification error for document %s",
                doc_id
            )

            ok = False

        valid = (
            bool(ok)
            and document["status"] == "issued"
        )

        result = {
            "ok": valid,
            "signature_valid": bool(ok),
            "revoked": document["status"] == "revoked",
            "filename": document["number"] + ".pdf",
            "digest": hashlib.sha3_256(
                artifact["pdf"]
            ).hexdigest(),
            "key_source": "Portal authority public key"
        }

        record_event(
            "admin",
            admin,
            "admin_document_verification",
            {
                "document_id": doc_id,
                "signature_valid": bool(ok),
                "valid": valid
            }
        )

    return render_template(
        "verify.html",
        result=result,
        document=document,
        artifact_ready=artifact is not None,
        fingerprint=public_key_fingerprint(),
        admin_view=True
    )


# --------------------------------------------------
# APPLICATION REVIEW HELPERS
# --------------------------------------------------

def _review_record(doc_id):

    admin = current_admin()

    if not admin:
        abort(403)

    document = db.get_document_by_id(doc_id)

    if (
        not document
        or document["doc_type"] not in records.DOCUMENT_TYPES
    ):
        abort(404)

    return admin, document


def _issue_approved(admin, document):

    doc_id = document["id"]

    try:

        ensure_signed_artifact(
            doc_id,
            document["citizen_id"]
        )

    except Exception:

        app.logger.exception(
            "Could not issue approved application %s",
            doc_id
        )

        flash(
            "Approved. Signing is pending. "
            "You can retry signing.",
            "warning"
        )

        return redirect(
            url_for("review_application", doc_id=doc_id)
        )

    record_event(
        "admin",
        admin,
        "document_signed",
        {
            "document_id": doc_id
        }
    )

    flash(
        "Document issued successfully.",
        "success"
    )

    return redirect(url_for("admin_dashboard"))


# --------------------------------------------------
# ADMINISTRATOR APPLICATION REVIEW
# --------------------------------------------------

@app.route(
    "/admin/review/<int:doc_id>",
    methods=["GET", "POST"]
)
@admin_required
def review_application(doc_id):

    admin, document = _review_record(doc_id)

    if request.method == "POST":

        decision = request.form.get(
            "decision",
            ""
        )

        try:

            db.review_document(
                doc_id,
                admin["id"],
                decision,
                request.form.get("reason", "")
            )

        except ValueError as exc:

            flash(
                str(exc),
                "error"
            )

            return redirect(
                url_for(
                    "review_application",
                    doc_id=doc_id
                )
            )

        if decision == "approved":

            return _issue_approved(
                admin,
                document
            )

        flash(
            "Application rejected. "
            "The citizen can submit a new application.",
            "info"
        )

        return redirect(
            url_for("admin_dashboard")
        )

    kind = document["doc_type"]

    rows = forms.document_rows(
        kind,
        document["holder_name"],
        document["data"]
    )

    response = app.make_response(
        render_template(
            "review.html",
            document=document,
            rows=rows,
            metadata=records.DOCUMENT_TYPES[kind]
        )
    )

    response.headers["Cache-Control"] = "private, no-store"

    return response


# --------------------------------------------------
# ADMINISTRATOR SIGNING RETRY
# --------------------------------------------------

@app.post("/admin/review/<int:doc_id>/retry")
@admin_required
def retry_admin_signing(doc_id):

    admin, document = _review_record(doc_id)

    if document["status"] != "approved":
        abort(409)

    return _issue_approved(
        admin,
        document
    )


# --------------------------------------------------
# ADMINISTRATOR PHOTO REVIEW
# --------------------------------------------------

@app.get("/admin/review/<int:doc_id>/photo")
@admin_required
def review_photo(doc_id):

    _, document = _review_record(doc_id)

    if not document.get("photo"):
        abort(404)

    response = app.response_class(
        document["photo"],
        mimetype="image/jpeg"
    )

    response.headers["Cache-Control"] = "private, no-store"

    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


# --------------------------------------------------
# DOCUMENT REVOCATION
# --------------------------------------------------

@app.post("/admin/revoke/<int:doc_id>")
@admin_required
def revoke_document(doc_id):

    admin = current_admin()

    if not admin:
        abort(403)

    # Require explicit administrator confirmation.
    if request.form.get("confirm") != "yes":

        abort(
            400,
            description="Revocation confirmation required."
        )

    if not 1 <= doc_id <= 2**63 - 1:
        abort(404)

    reason = request.form.get(
        "reason",
        ""
    )

    try:

        db.revoke_document(
            doc_id,
            admin["id"],
            reason
        )

    except ValueError as exc:

        flash(
            str(exc),
            "error"
        )

    except PermissionError:

        abort(403)

    else:

        flash(
            "Document revoked successfully. "
            "The original signed document has been retained.",
            "success"
        )

    return redirect(
        url_for("admin_dashboard")
    )


# --------------------------------------------------
# ADMINISTRATOR DASHBOARD
# --------------------------------------------------

@app.route("/admin")
@admin_required
def admin_dashboard():

    if not current_admin():
        abort(403)

    citizens = db.list_citizens_with_counts()

    recent_documents = db.list_recent_documents(20)

    for citizen in citizens:

        citizen["document_count"] = citizen["documents"]

    for document in recent_documents:

        metadata = records.DOCUMENT_TYPES.get(
            document["doc_type"],
            {}
        )

        artifact = db.get_document_artifact(
            document["id"]
        )

        document["title"] = metadata.get(
            "title",
            document["doc_type"]
        )

        document["signed"] = artifact is not None

    return render_template(
        "admin.html",

        citizens=citizens,

        issued_docs=db._many(
            """
            SELECT
                id,
                number,
                holder_name
            FROM application_status
            WHERE status = 'issued'
            ORDER BY id DESC
            """
        ),

        revoked_docs=db.list_revoked_documents(),

        pending_documents=db.list_pending_documents(),

        awaiting_signature=db.list_awaiting_signature(),

        document_types=records.DOCUMENT_TYPES,

        log=db.list_audit_events(50),

        recent_documents=recent_documents,

        fingerprint=public_key_fingerprint(),

        algorithm=common.ALGORITHM,

        key_ready=config.PUBLIC_KEY_PATH.exists()
    )


# --------------------------------------------------
# AUTHORITY PUBLIC KEY DOWNLOAD
# --------------------------------------------------

@app.route("/public-key")
def public_key():

    if not config.PUBLIC_KEY_PATH.exists():

        return (
            "No public key published yet. "
            "Start the signing service once to create it.",
            404
        )

    return send_file(
        config.PUBLIC_KEY_PATH,
        as_attachment=True,
        download_name="authority_public.key"
    )


# --------------------------------------------------
# START DIGISEVA
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host=config.WEB_HOST,
        port=config.WEB_PORT,
        debug=False
    )