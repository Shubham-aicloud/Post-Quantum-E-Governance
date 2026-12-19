"""Application forms: which fields each document needs, how to check them, and how to print them.

Adding a new document type = one new entry in FORM_SCHEMAS (plus its entry in records.py).
"""
import secrets
from datetime import date, datetime

LATIN_MESSAGE = "Please use English letters only (accented Latin letters are fine); other scripts are not supported in this demo."
GENDERS = ["Male", "Female", "Other"]


def is_latin(text):
    """The PDF uses a standard font, which can only print Latin characters."""
    try:
        text.encode("latin-1")
        return True
    except UnicodeEncodeError:
        return False


def pretty_date(value):
    """'2001-03-14' or '2026-12-15T10:30:00' -> '14 March 2001'."""
    return datetime.fromisoformat(value[:10]).strftime("%d %B %Y")


def _number(v):
    return f"{float(v):,.0f}"


# type: text | textarea | number | date | select
FORM_SCHEMAS = {
    "income_certificate": [
        {"name": "father", "label": "Father's or guardian's name", "type": "text", "max": 60},
        {"name": "address", "label": "Residential address", "type": "textarea", "max": 150},
        {"name": "occupation", "label": "Occupation", "type": "text", "max": 40},
        {"name": "income", "label": "Annual family income (INR)", "type": "number", "min": 0, "max": 100000000, "step": "1", "fmt": _number},
        {"name": "purpose", "label": "Purpose", "type": "select", "choices": ["Education or scholarship", "Bank loan", "Other"]},
    ],
    "land_record": [
        {"name": "plot", "label": "Plot number", "type": "text", "max": 30},
        {"name": "mouza", "label": "Mouza or village", "type": "text", "max": 60},
        {"name": "area", "label": "Area (acres)", "type": "number", "min": 0.01, "max": 100000, "step": "0.01"},
        {"name": "land_class", "label": "Land class", "type": "select", "choices": ["Residential", "Agricultural", "Commercial"]},
        {"name": "address", "label": "Owner's address", "type": "textarea", "max": 150},
    ],
    "birth_certificate": [
        {"name": "dob", "label": "Date of birth", "type": "date", "fmt": pretty_date},
        {"name": "gender", "label": "Gender", "type": "select", "choices": GENDERS},
        {"name": "birth_place", "label": "Place of birth", "type": "text", "max": 80},
        {"name": "father", "label": "Father's name", "type": "text", "max": 60},
        {"name": "mother", "label": "Mother's name", "type": "text", "max": 60},
    ],
    "gov_id_card": [
        {"name": "dob", "label": "Date of birth", "type": "date", "fmt": pretty_date},
        {"name": "gender", "label": "Gender", "type": "select", "choices": GENDERS},
        {"name": "address", "label": "Residential address", "type": "textarea", "max": 150},
    ],
}

HOLDER_LABEL = {"land_record": "Owner"}          # the first row printed on each certificate is the account holder


def validate(doc_type, form):
    """Check a submitted form. Returns (clean_values, errors); errors is {field_name: message}."""
    clean, errors = {}, {}
    for field in FORM_SCHEMAS[doc_type]:
        name, kind = field["name"], field["type"]
        value = " ".join(form.get(name, "").split())        # trim and collapse whitespace and newlines
        if not value:
            errors[name] = "This field is required."
        elif kind in ("text", "textarea"):
            if len(value) > field["max"]:
                errors[name] = f"Please keep this under {field['max']} characters."
            elif not is_latin(value):
                errors[name] = LATIN_MESSAGE
            else:
                clean[name] = value
        elif kind == "number":
            try:
                number = float(value)
            except ValueError:
                errors[name] = "Enter a number."
                continue
            if not (field["min"] <= number <= field["max"]):      # also rejects NaN and infinity
                errors[name] = f"Enter a number between {field['min']} and {field['max']}."
            else:
                clean[name] = str(int(number)) if number.is_integer() else str(number)
        elif kind == "date":
            try:
                chosen = datetime.strptime(value, "%Y-%m-%d").date()
            except ValueError:
                errors[name] = "Enter a valid date."
                continue
            if chosen > date.today() or chosen.year < 1900:
                errors[name] = "Enter a date in the past (not before 1900)."
            else:
                clean[name] = value
        elif kind == "select":
            if value not in field["choices"]:
                errors[name] = "Choose one of the listed options."
            else:
                clean[name] = value
    return clean, errors


def finalize(doc_type, clean):
    """Add values the portal generates itself (the applicant cannot choose them)."""
    data = dict(clean)
    if doc_type == "gov_id_card":
        data["id_number"] = f"9999 {secrets.randbelow(10000):04d} {secrets.randbelow(10000):04d}"   # 9999 marks it as fictional
    return data


def document_rows(doc_type, holder_name, data):
    """The (label, value) rows printed on the certificate, in order."""
    rows = [(HOLDER_LABEL.get(doc_type, "Name"), holder_name)]
    if doc_type == "gov_id_card":
        rows.append(("ID number", data["id_number"]))
    for field in FORM_SCHEMAS[doc_type]:
        value = data.get(field["name"], "")
        rows.append((field["label"], field["fmt"](value) if "fmt" in field else value))
    return rows
