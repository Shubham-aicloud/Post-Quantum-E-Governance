"""Paths, ports and shared constants for the portal."""
import os
import sys
from pathlib import Path

PORTAL_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PORTAL_DIR.parent
KEM_DIR = PROJECT_ROOT / "kem"
SIGNING_DIR = PROJECT_ROOT / "signing"

for folder, needed in ((KEM_DIR, "hybrid_combiner.py"), (SIGNING_DIR, "authority.py")):
    if not (folder / needed).exists():
        raise SystemExit(
            f"Cannot find {folder / needed}.\n"
            "Check the kem/ and signing/ folders next to portal/."
        )
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

# Signing service
SERVICE_HOST = "127.0.0.1"
SERVICE_PORT = int(os.environ.get("PQC_SERVICE_PORT", 9100))

# Web app
WEB_HOST = "127.0.0.1"
WEB_PORT = 5000
PORTAL_URL = f"http://{WEB_HOST}:{WEB_PORT}"

# Authority keys
PRIVATE_KEY_PATH = SIGNING_DIR / "keys" / "private" / "authority_private.key"
PUBLIC_KEY_PATH = SIGNING_DIR / "keys" / "public" / "authority_public.key"

# Allows tests to use a separate database.
DB_PATH = Path(
    os.environ.get("PQC_DB_PATH", str(PORTAL_DIR / "portal.db"))
).expanduser().resolve()
