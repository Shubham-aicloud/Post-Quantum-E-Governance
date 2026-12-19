# DigiSeva | Post-Quantum Secure E-Governance Framework

DigiSeva is an academic prototype for issuing, verifying and revoking digital documents. Citizens download a PDF. The portal retains the detached signature and checks the issuing authority’s current decision whenever someone verifies the document.

**Demo only.** Use fictional data. DigiSeva does not issue legally valid certificates.

## What can I try?

| Citizen | Administrator |
| --- | --- |
| Apply for an income certificate, land record, birth certificate or citizen ID card | Review applications, inspect ID photographs and approve or reject with a reason |
| Track an application and download an issued PDF | Retry signing after an interruption and revoke an issued document |
| Check an owned record or upload a downloaded PDF | Identify a registered PDF automatically, verify its signature and inspect the audit log |

The most useful demo is to verify the same PDF before and after revocation. The bytes stay the same. The signature can remain authentic while the certificate loses its validity.

## Run locally on Ubuntu or WSL

The development setup used Python 3.14, SQLite, Flask, Flask-WTF, Werkzeug, Jinja, ReportLab, Pillow, cryptography and liboqs-python with native liboqs. The frontend uses HTML, CSS and vanilla JavaScript.

From the project root, activate the existing environment or create it first with `python3 -m venv pqc-env`.

```bash
source pqc-env/bin/activate
python -c 'import flask, flask_wtf, reportlab, PIL, cryptography, oqs; assert "ML-KEM-768" in oqs.get_enabled_kem_mechanisms(); assert "ML-DSA-65" in oqs.get_enabled_sig_mechanisms()'
```

For a new environment, install the web and PDF packages with `python -m pip install Flask Flask-WTF Werkzeug Jinja2 reportlab Pillow cryptography`. Follow the [Open Quantum Safe Python installation guide](https://github.com/open-quantum-safe/liboqs-python#installation) for the bindings and native library, then repeat the import check. The development environment used liboqs 0.16.0 and liboqs-python 0.16.0.2. This dependency list has not been validated on a clean machine.

The launcher reads a persistent Flask secret outside the repository. Create it once if absent.

```bash
mkdir -p ~/.config/digiseva
chmod 700 ~/.config/digiseva
python - <<'PY'
from pathlib import Path
import os, secrets
path = Path.home() / ".config/digiseva/portal_secret"
if not path.exists():
    with open(path, "x", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(secrets.token_urlsafe(64))
PY
bash portal/start_demo.sh
```

Open [DigiSeva](http://127.0.0.1:5000). Keep this terminal open. Ctrl+C stops both processes. The local signing service listens on port 9100. Keep that port private.

Register a citizen and submit a sample application. A citizen ID card requires a portrait. Approval requires a separately provisioned administrator. No administrator credentials are distributed here. For an automated demo with a temporary administrator, run the portal tests below.

## Run the tests

From the project root with the environment active, run each suite separately.

```bash
python -m unittest discover -s portal -p "test*.py" -v
python security_tests/run_security_tests.py
```

The 19 December 2026 WSL run passed all six unittest methods, including twelve revocation checks inside the workflow, and all nine security scenarios. The security runner writes `docs/security_test_report.md`.

See the [technical documentation](docs/PROJECT.md) for the architecture, status transitions, test evidence and deployment limitations.

## Before sharing the repository

Exclude signing private keys, Flask secrets, environment files, SQLite databases and sidecars, backups, portraits, issued PDFs and the virtual environment. Inspect staged files and Git history for sensitive data. Use synthetic data in screenshots. Keep secure backups of the matching authority key pair outside Git.
