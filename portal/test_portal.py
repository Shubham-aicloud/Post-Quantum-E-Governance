"""End-to-end and CSRF tests for the Post-Quantum E-Governance portal.

Uses:
- An isolated temporary SQLite database.
- The real Flask application.
- The real hybrid signing service.
- The real ML-DSA-65 signature verifier.

The existing portal database is not modified.
"""

import io
import re
import os
import tempfile
import threading
import unittest
from pathlib import Path

from PIL import Image

# Configure isolated database and test service BEFORE importing app/config.
_test_directory = tempfile.TemporaryDirectory(prefix="pqc_portal_tests_")

os.environ["PQC_DB_PATH"] = str(
    Path(_test_directory.name) / "test_portal.db"
)
os.environ["PQC_SERVICE_PORT"] = "9199"

# Test-only Flask secret. Never use this value in deployment.
os.environ["PORTAL_SECRET"] = (
    "pqc-test-only-secret-do-not-use-in-production-2026"
)

import config
if Path(config.DB_PATH).resolve() != Path(os.environ["PQC_DB_PATH"]).resolve():
    raise RuntimeError("Refusing to run outside the temporary test database.")
if config.SERVICE_PORT != 9199:
    raise RuntimeError("Expected isolated signing port 9199.")
import db
import signing_service
from app import app, verify_stored_artifact
from werkzeug.security import generate_password_hash


# --------------------------------------------------
# TEST DATA
# --------------------------------------------------

CITIZEN_ONE = {
    "username": "rahul",
    "full_name": "Rahul Sharma",
    "password": "demo12345",
}

CITIZEN_TWO = {
    "username": "priya",
    "full_name": "Priya Sharma",
    "password": "demo12345",
}

ADMIN = {
    "username": "admin",
    "full_name": "Test Administrator",
    "password": "admin12345",
}


APPLICATIONS = {
    "income_certificate": {
        "father": "Ramesh Sharma",
        "address": "12 Park Street, Kolkata",
        "occupation": "Teacher",
        "income": "500000",
        "purpose": "Education or scholarship",
    },

    "land_record": {
        "plot": "P-102",
        "mouza": "Kolkata",
        "area": "2.5",
        "land_class": "Residential",
        "address": "12 Park Street, Kolkata",
    },

    "birth_certificate": {
        "dob": "2004-05-15",
        "gender": "Male",
        "birth_place": "Kolkata",
        "father": "Ramesh Sharma",
        "mother": "Sunita Sharma",
    },

    "gov_id_card": {
        "dob": "2004-05-15",
        "gender": "Male",
        "address": "12 Park Street, Kolkata",
    },
}


# --------------------------------------------------
# START REAL SIGNING SERVICE
# --------------------------------------------------

service_ready = threading.Event()

service_thread = threading.Thread(
    target=signing_service.serve_forever,
    kwargs={"ready": service_ready},
    daemon=True,
)

service_thread.start()

if not service_ready.wait(15):
    _test_directory.cleanup()
    raise RuntimeError("Signing service did not start within 15 seconds.")


# --------------------------------------------------
# SHARED TEST SETUP
# --------------------------------------------------

class PortalTestBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        app.config["TESTING"] = True
        db.init_db()

    def setUp(self):
        self.citizen_client = app.test_client()
        self.second_client = app.test_client()
        self.admin_client = app.test_client()

        self.document_ids = {}

    def token(self, client, path):
        page = client.get(path)
        self.assertEqual(page.status_code, 200, path)
        match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', page.data)
        self.assertIsNotNone(match, f"Missing CSRF input on {path}")
        return match.group(1).decode()

    def register_citizen(self, client, account):
        return client.post(
            "/register",
            data={
                "csrf_token": self.token(client, "/register"),
                "username": account["username"],
                "full_name": account["full_name"],
                "password": account["password"],
                "confirm_password": account["password"],
            },
            follow_redirects=True,
        )

    def login(self, client, account, role="citizen"):
        return client.post(
            "/login",
            data={
                "csrf_token": self.token(client, f"/login?role={role}"),
                "role": role,
                "username": account["username"],
                "password": account["password"],
            },
        )

    def apply_for_document(self, client, doc_type):
        data = APPLICATIONS[doc_type].copy()
        data["csrf_token"] = self.token(client, f"/apply/{doc_type}")
        if doc_type == "gov_id_card":
            # Werkzeug closes upload streams after each request.
            portrait = io.BytesIO()
            Image.new("RGB", (400, 500), "#395579").save(portrait, format="JPEG")
            portrait.seek(0)
            data["photo"] = (portrait, "test-portrait.jpg", "image/jpeg")

        # Flask automatically uses multipart/form-data for the file tuple.
        return client.post(f"/apply/{doc_type}", data=data)

    def get_artifact(self, document_id):
        return db.get_document_artifact(document_id)


# --------------------------------------------------
# COMPLETE END-TO-END TEST
# --------------------------------------------------

class PortalEndToEndTests(PortalTestBase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()

        app.config["WTF_CSRF_ENABLED"] = True

        # Create the test administrator only for workflow tests.
        admin_id = db.create_admin(
            ADMIN["username"],
            ADMIN["full_name"],
            generate_password_hash(ADMIN["password"]),
        )

        if admin_id is None:
            raise RuntimeError("Could not create test administrator.")

    def test_complete_portal_workflow(self):

        response = self.citizen_client.get("/documents")
        self.assertEqual(response.status_code, 302)
        print("PASS  Documents page requires citizen login")

        response = self.register_citizen(
            self.citizen_client, CITIZEN_ONE
        )
        self.assertIn(b"Registration successful", response.data)
        print("PASS  First citizen registration")

        response = self.register_citizen(
            self.second_client, CITIZEN_TWO
        )
        self.assertIn(b"Registration successful", response.data)
        print("PASS  Second citizen registration")

        response = self.login(
            self.citizen_client,
            {**CITIZEN_ONE, "password": "wrongpassword"},
        )
        self.assertIn(b"Invalid username or password", response.data)
        print("PASS  Incorrect password rejected")

        response = self.login(self.citizen_client, CITIZEN_ONE)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/documents")
        print("PASS  Citizen login")

        response = self.login(self.second_client, CITIZEN_TWO)
        self.assertEqual(response.status_code, 302)
        print("PASS  Second citizen login")

        citizen = db.get_citizen_by_username(CITIZEN_ONE["username"])
        before = db.list_documents(citizen["id"])
        missing = self.citizen_client.post(
            "/apply/gov_id_card",
            data={**APPLICATIONS["gov_id_card"], "csrf_token": self.token(self.citizen_client, "/apply/gov_id_card")},
            content_type="multipart/form-data",
        )
        self.assertEqual(missing.status_code, 200)
        self.assertIn(b"Select one photograph for your Citizen ID Card.", missing.data)
        self.assertEqual(db.list_documents(citizen["id"]), before)
        print("PASS  Citizen ID Card without a photograph rejected")

        response = self.login(
            self.admin_client, ADMIN, role="admin"
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/admin")
        print("PASS  Administrator login")

        admin = db.get_admin_by_username(ADMIN["username"])
        citizen_token = self.token(self.citizen_client, "/apply/income_certificate")
        citizen = db.get_citizen_by_username(CITIZEN_ONE["username"])

        def decision_events(doc_id):
            return [e for e in db.list_audit_events(500)
                    if e["action"] in ("application_approved", "application_rejected")
                    and e["details"].get("document_id") == doc_id]

        def check_blocked(doc_id, status):
            self.assertEqual(db.get_document_by_id(doc_id)["status"], status)
            self.assertIsNone(db.get_document_for_signing(doc_id, citizen["id"]))
            self.assertIsNone(self.get_artifact(doc_id))
            download = self.citizen_client.get(f"/download/{doc_id}")
            self.assertEqual(download.status_code, 302)
            self.assertEqual(download.location, "/documents")
            retry = self.citizen_client.post(f"/sign/{doc_id}", data={"csrf_token": citizen_token})
            self.assertEqual(retry.status_code, 403)
            self.assertIsNone(self.get_artifact(doc_id))

        for doc_type in APPLICATIONS:
            response = self.apply_for_document(
                self.citizen_client, doc_type
            )
            self.assertEqual(
                response.status_code, 302,
                f"{doc_type}: expected a redirect after application submission. "
                "Check the form fields and upload validation.",
            )
            self.assertEqual(response.location, "/documents")
            documents = db.list_documents(citizen["id"])

            matching = [
                document for document in documents
                if document["doc_type"] == doc_type
            ]

            self.assertEqual(len(matching), 1, f"{doc_type}: expected one saved application")
            document_id = matching[-1]["id"]
            self.document_ids[doc_type] = document_id

            check_blocked(document_id, "pending")
            review = f"/admin/review/{document_id}"
            for decision in ("approved", "rejected"):
                denied = self.citizen_client.post(review, data={
                    "csrf_token": citizen_token, "decision": decision, "reason": "Test" if decision == "rejected" else ""
                })
                self.assertEqual(denied.status_code, 302)
                self.assertTrue(denied.location.startswith("/login"))
                self.assertEqual(db.get_document_by_id(document_id)["status"], "pending")
            token = self.token(self.admin_client, review)
            self.assertEqual(self.admin_client.post(review, data={"decision":"approved"}).status_code, 400)
            self.assertEqual(decision_events(document_id), [])
            approved = self.admin_client.post(review, data={"csrf_token":token, "decision":"approved"})
            self.assertEqual(approved.status_code, 302)
            issued = db.get_document_by_id(document_id)
            self.assertEqual(issued["status"], "issued", f"{doc_type}: check signing service log")
            self.assertEqual(issued["reviewed_by"], admin["id"])
            self.assertIsNone(db.get_document_for_signing(document_id, citizen["id"]))
            original = self.get_artifact(document_id)
            duplicate = self.admin_client.post(review, data={"csrf_token":token, "decision":"approved"})
            self.assertEqual(duplicate.status_code, 302)
            self.assertEqual(self.get_artifact(document_id), original)
            self.assertEqual([e["action"] for e in decision_events(document_id)], ["application_approved"])
            artifact = self.get_artifact(document_id)
            self.assertIsNotNone(artifact)
            self.assertTrue(artifact["pdf"].startswith(b"%PDF"))
            self.assertGreater(len(artifact["signature"]), 0)

            if doc_type == "gov_id_card":
                self.assertRegex(artifact["pdf"], rb"/Subtype\s*/Image\b",
                                 "ID card PDF should contain an embedded image")
            print(f"PASS  {doc_type}: application submitted and signed")

        response = self.citizen_client.get("/documents")
        self.assertEqual(response.status_code, 200)

        for title in [
            b"Income Certificate",
            b"Land Record (Record of Rights)",
            b"Birth Certificate",
            b"Citizen ID Card",
        ]:
            self.assertIn(title, response.data)

        print("PASS  Dashboard lists all four applications")

        for doc_type, document_id in self.document_ids.items():
            response = self.citizen_client.get(
                f"/download/{document_id}"
            )

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, "application/pdf")
            self.assertTrue(response.data.startswith(b"%PDF"))

            content_disposition = response.headers.get(
                "Content-Disposition", ""
            )
            self.assertIn(".pdf", content_disposition)
            self.assertNotIn(".zip", content_disposition)

            stored = self.get_artifact(document_id)
            self.assertEqual(response.data, stored["pdf"])
            self.assertGreater(len(stored["signature"]), 0)

            print(
                f"PASS  {doc_type}: PDF-only download; signature remains internal"
            )

        for doc_type, document_id in self.document_ids.items():
            response = self.citizen_client.get(
                f"/verify/{document_id}"
            )

            self.assertEqual(response.status_code, 200)
            self.assertIn(b'data-result="authentic"', response.data)

            print(f"PASS  {doc_type}: ML-DSA-65 signature authentic")

        # Reject a separate application so the four issued records stay intact.
        self.assertEqual(self.apply_for_document(self.citizen_client, "income_certificate").status_code, 302)
        rid = db.list_documents(citizen["id"])[0]["id"]
        review = f"/admin/review/{rid}"
        token = self.token(self.admin_client, review)
        for reason in ("", "  ", "x"*501):
            response = self.admin_client.post(review, data={
                "csrf_token":token, "decision":"rejected", "reason":reason})
            self.assertEqual(response.status_code, 302)
            self.assertEqual(db.get_document_by_id(rid)["status"], "pending")
            self.assertEqual(decision_events(rid), [])
        reason = "Please correct the address."
        response = self.admin_client.post(review, data={
            "csrf_token":token, "decision":"rejected", "reason":reason})
        self.assertEqual(response.status_code, 302)
        check_blocked(rid, "rejected")
        self.assertEqual(db.get_document_by_id(rid)["rejection_reason"], reason)
        self.assertIn(reason.encode(), self.citizen_client.get("/documents").data)
        self.assertEqual([e["action"] for e in decision_events(rid)], ["application_rejected"])
        print("PASS  Rejection, reason validation, access restrictions and audit events")

        first_id = self.document_ids["income_certificate"]
        stored = self.get_artifact(first_id)

        tampered_pdf = bytearray(stored["pdf"])
        tampered_pdf[-1] ^= 1

        for payload, expected in [(stored["pdf"], b"authentic"), (bytes(tampered_pdf), b"unmatched")]:
            uploaded = self.admin_client.post("/verify", data={
                "csrf_token":self.token(self.admin_client, "/verify"),
                "pdf":(io.BytesIO(payload), "renamed.pdf", "application/pdf")})
            self.assertEqual(uploaded.status_code, 200)
            self.assertIn(b'data-result="' + expected + b'"', uploaded.data)
        print("PASS  Admin PDF identification and unmatched upload")

        altered_artifact = {
            "pdf": bytes(tampered_pdf),
            "signature": stored["signature"],
        }

        self.assertFalse(verify_stored_artifact(altered_artifact))
        print("PASS  Modified PDF fails signature verification")

        incorrect_artifact = {
            "pdf": stored["pdf"],
            "signature": b"x" * len(stored["signature"]),
        }

        self.assertFalse(verify_stored_artifact(incorrect_artifact))
        print("PASS  Incorrect signature fails verification")

        second_citizen = db.get_citizen_by_username(
            CITIZEN_TWO["username"]
        )

        second_doc_id = db.create_document(
            second_citizen["id"],
            "income_certificate",
            "INC",
            APPLICATIONS["income_certificate"],
        )

        response = self.citizen_client.get(
            f"/verify/{second_doc_id}"
        )
        self.assertEqual(response.status_code, 404)
        print("PASS  Citizen cannot verify another citizen's document")

        response = self.citizen_client.get(
            f"/download/{second_doc_id}"
        )
        self.assertEqual(response.status_code, 404)
        print("PASS  Citizen cannot download another citizen's document")

        response = self.citizen_client.post(
            f"/sign/{second_doc_id}", data={"csrf_token": citizen_token}
        )
        self.assertEqual(response.status_code, 404)
        print("PASS  Citizen cannot sign another citizen's document")

        response = self.citizen_client.get(
            f"/admin/verify/{first_id}"
        )
        self.assertEqual(response.status_code, 302)
        print("PASS  Citizen cannot access admin verification")

        response = self.admin_client.get("/admin")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Rahul Sharma", response.data)
        self.assertIn(b"Priya Sharma", response.data)
        print("PASS  Administrator dashboard displays citizens")

        response = self.admin_client.get(
            f"/admin/verify/{first_id}"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'data-result="authentic"', response.data)
        print("PASS  Administrator can verify citizen document")

        response = self.admin_client.get("/documents")
        self.assertEqual(response.status_code, 302)
        print("PASS  Administrator cannot access citizen dashboard")

        response = self.citizen_client.get("/public-key")
        self.addCleanup(response.close)
        self.assertEqual(response.status_code, 200)
        self.assertGreater(len(response.data), 0)
        print("PASS  Authority public key downloadable")

        # ==================================================
        # DOCUMENT REVOCATION TESTS
        # ==================================================

        print("\n========== REVOCATION TESTS ==========")

        owner = self.citizen_client
        staff = self.admin_client

        url = f"/admin/revoke/{first_id}"

        token = self.token(staff, "/admin")

        form = {
            "confirm": "yes",
            "reason": "Certificate revoked for automated testing",
            "csrf_token": token
        }

        def revocation_events():
            return [
                event
                for event in db.list_audit_events(500)
                if event["action"] == "document_revoked"
                and event["details"].get("document_id") == first_id
            ]

        # --------------------------------------------------
        # R1. Citizen cannot revoke a document
        # --------------------------------------------------

        response = owner.post(
            url,
            data={
                **form,
                "csrf_token": citizen_token
            }
        )

        self.assertIn(
            response.status_code,
            (302, 403)
        )

        self.assertIsNone(
            db.get_revocation(first_id)
        )

        self.assertEqual(
            db.get_document_by_id(first_id)["status"],
            "issued"
        )

        print("PASS  R1 Citizen cannot revoke documents")

        # --------------------------------------------------
        # R2. CSRF protection for revocation
        # --------------------------------------------------

        response = staff.post(
            url,
            data={
                "confirm": "yes",
                "reason": "Automated revocation test"
            }
        )

        self.assertEqual(response.status_code, 400)

        self.assertIsNone(
            db.get_revocation(first_id)
        )

        print("PASS  R2 Revocation without CSRF token rejected")

        # --------------------------------------------------
        # R3. Explicit administrator confirmation required
        # --------------------------------------------------

        response = staff.post(
            url,
            data={
                "csrf_token": token,
                "reason": "Automated revocation test"
            }
        )

        self.assertEqual(response.status_code, 400)

        self.assertIsNone(
            db.get_revocation(first_id)
        )

        print("PASS  R3 Administrator confirmation required")

        # --------------------------------------------------
        # R4. Revocation reason validation
        # --------------------------------------------------

        for invalid_reason in ("", "   ", "x" * 501):

            response = staff.post(
                url,
                data={
                    **form,
                    "reason": invalid_reason
                }
            )

            self.assertEqual(response.status_code, 302)

            self.assertIsNone(
                db.get_revocation(first_id)
            )

            self.assertEqual(
                db.get_document_by_id(first_id)["status"],
                "issued"
            )

        self.assertEqual(revocation_events(), [])

        print("PASS  R4 Invalid revocation reasons rejected")

        # --------------------------------------------------
        # R5. Pending and rejected documents protected
        # --------------------------------------------------

        for did, expected_status in [
            (second_doc_id, "pending"),
            (rid, "rejected")
        ]:

            response = staff.post(
                f"/admin/revoke/{did}",
                data=form
            )

            self.assertEqual(response.status_code, 302)

            self.assertIsNone(
                db.get_revocation(did)
            )

            self.assertEqual(
                db.get_document_by_id(did)["status"],
                expected_status
            )

        print("PASS  R5 Pending and rejected documents cannot be revoked")

        # --------------------------------------------------
        # R6. Administrator successfully revokes document
        # --------------------------------------------------

        response = staff.post(
            url,
            data=form
        )

        self.assertEqual(response.status_code, 302)

        revocation = db.get_revocation(first_id)

        self.assertIsNotNone(
            revocation,
            "Revocation record was not created"
        )

        record = dict(revocation)

        self.assertEqual(
            record["admin_id"],
            admin["id"]
        )

        self.assertEqual(
            record["reason"],
            form["reason"]
        )

        self.assertTrue(
            record["revoked_at"]
        )

        self.assertEqual(
            db.get_document_by_id(first_id)["status"],
            "revoked"
        )

        print("PASS  R6 Administrator successfully revoked document")

        # --------------------------------------------------
        # R7. Revocation audit log
        # --------------------------------------------------

        self.assertEqual(
            len(revocation_events()),
            1,
            "Expected exactly one revocation audit event"
        )

        print("PASS  R7 Revocation audit event recorded")

        # --------------------------------------------------
        # R8. Duplicate revocation prevented
        # --------------------------------------------------

        response = staff.post(
            url,
            data={
                **form,
                "reason": "Duplicate revocation attempt"
            }
        )

        self.assertEqual(response.status_code, 302)

        self.assertEqual(
            dict(db.get_revocation(first_id)),
            record
        )

        self.assertEqual(
            len(revocation_events()),
            1
        )

        print("PASS  R8 Duplicate revocation prevented")

        # --------------------------------------------------
        # R9. Direct download of revoked PDF blocked
        # --------------------------------------------------

        response = owner.get(
            f"/download/{first_id}"
        )

        self.assertEqual(
            response.status_code,
            410,
            "Revoked document download should return HTTP 410"
        )

        print("PASS  R9 Revoked PDF direct download blocked")

        # --------------------------------------------------
        # R10. Revoked document cannot be signed again
        # --------------------------------------------------

        self.assertIsNone(
            db.get_document_for_signing(
                first_id,
                citizen["id"]
            )
        )

        retry = staff.post(
            f"/admin/review/{first_id}/retry",
            data={
                "csrf_token": token
            }
        )

        self.assertEqual(retry.status_code, 409)

        self.assertEqual(
            db.get_document_by_id(first_id)["status"],
            "revoked"
        )

        print("PASS  R10 Revoked document re-signing blocked")

        # --------------------------------------------------
        # R11. Original signed artifact preserved
        # --------------------------------------------------

        original = self.get_artifact(first_id)

        self.assertIsNotNone(
            original,
            "Revocation must preserve the signed artifact"
        )

        self.assertEqual(
            original["pdf"],
            stored["pdf"],
            "Original PDF was unexpectedly modified"
        )

        self.assertEqual(
            original["signature"],
            stored["signature"],
            "Original digital signature was unexpectedly modified"
        )

        self.assertTrue(
            verify_stored_artifact(original),
            "Original ML-DSA-65 signature should remain authentic"
        )

        print("PASS  R11 Original PDF and ML-DSA-65 signature preserved")

        # --------------------------------------------------
        # R12. Citizen and administrator verification
        # --------------------------------------------------

        verification_cases = [
            (
                owner,
                f"/verify/{first_id}",
                {"doc_id": str(first_id)},
                "Citizen"
            ),
            (
                staff,
                f"/admin/verify/{first_id}",
                {},
                "Administrator"
            )
        ]

        for client, verify_path, fields, role in verification_cases:

            # Direct verification of stored document.

            direct = client.get(verify_path)

            self.assertEqual(direct.status_code, 200)

            self.assertIn(
                b'data-result="revoked"',
                direct.data,
                f"{role}: revoked status missing"
            )

            self.assertNotIn(
                b'data-result="authentic"',
                direct.data,
                f"{role}: revoked document incorrectly marked active"
            )

            # Verification of previously downloaded PDF.

            upload = client.post(
                "/verify",
                data={
                    **fields,
                    "csrf_token": self.token(client, "/verify"),
                    "pdf": (
                        io.BytesIO(stored["pdf"]),
                        "original.pdf",
                        "application/pdf"
                    )
                }
            )

            self.assertEqual(upload.status_code, 200)

            self.assertIn(
                b'data-result="revoked"',
                upload.data,
                f"{role}: uploaded revoked PDF not detected"
            )

            self.assertNotIn(
                b'data-result="authentic"',
                upload.data,
                f"{role}: revoked PDF incorrectly marked active"
            )

            print(
                f"PASS  R12 {role} detects revoked document "
                "through direct and PDF upload verification"
            )

        print("======================================")
        print("PASS  All document revocation checks completed")
        print("======================================")



# --------------------------------------------------
# CSRF PROTECTION TESTS
# --------------------------------------------------

class CSRFProtectionTests(PortalTestBase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()

        # Explicitly enable CSRF for this test class.
        app.config["WTF_CSRF_ENABLED"] = True

    def test_post_without_csrf_token_is_rejected(self):

        client = app.test_client()

        response = client.post(
            "/register",
            data={
                "username": "csrfuser",
                "full_name": "CSRF Test User",
                "password": "password123",
                "confirm_password": "password123",
            },
        )

        self.assertEqual(response.status_code, 400)

        self.assertIsNone(
            db.get_citizen_by_username("csrfuser")
        )

        print("PASS  POST without CSRF token is rejected")

    def test_post_with_invalid_csrf_token_is_rejected(self):

        client = app.test_client()

        response = client.post(
            "/register",
            data={
                "csrf_token": "invalid-csrf-token",
                "username": "csrfuser2",
                "full_name": "Invalid CSRF User",
                "password": "password123",
                "confirm_password": "password123",
            },
        )

        self.assertEqual(response.status_code, 400)

        self.assertIsNone(
            db.get_citizen_by_username("csrfuser2")
        )

        print("PASS  POST with invalid CSRF token is rejected")

    def test_get_request_remains_available(self):

        client = app.test_client()
        response = client.get("/register")

        self.assertEqual(response.status_code, 200)

        print("PASS  GET request does not require CSRF token")


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        _test_directory.cleanup()
