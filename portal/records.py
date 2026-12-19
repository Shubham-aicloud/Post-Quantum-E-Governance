"""Mock citizen database and document definitions. ALL DATA IS FICTIONAL.

In a real system this would be a government database. Here it is a plain
dictionary so the focus stays on the cryptography.
"""

ISSUE_DATE = "01 December 2026"

# What the portal can issue. 'prefix' is used to build the document number.
DOCUMENT_TYPES = {
    "income_certificate": {
        "title": "Income Certificate",
        "authority": "Office of the District Magistrate",
        "prefix": "INC",
        "blurb": "Annual family income proof for loans, scholarships and fee waivers.",
    },
    "land_record": {
        "title": "Land Record (Record of Rights)",
        "authority": "Land and Land Reforms Department",
        "prefix": "LND",
        "blurb": "Ownership and plot details of registered land.",
    },
    "birth_certificate": {
        "title": "Birth Certificate",
        "authority": "Registrar of Births and Deaths",
        "prefix": "BRT",
        "blurb": "Official proof of date and place of birth.",
    },
    "gov_id_card": {
        "title": "Citizen ID Card",
        "authority": "Citizen Identity Authority",
        "prefix": "CID",
        "blurb": "Government-issued photo identity card (demonstration).",
    },
}

# Mock login accounts (plain-text passwords are fine ONLY because this is a demo).
CITIZENS = {
    "rahul": {
        "password": "demo123", "number": "0001", "name": "Rahul Sharma",
        "dob": "14 March 2001", "gender": "Male", "father": "Mohan Sharma",
        "address": "12 Lake View Road, Demo Nagar, Demo District",
        "id_number": "9999 4821 7305", "occupation": "Student",
        "income": "INR 4,50,000 per annum",
        "plot": "Plot 112/B, Mouza Demo Nagar", "area": "0.08 acre", "land_class": "Residential",
        "birth_place": "Demo City Hospital",
    },
    "priya": {
        "password": "demo123", "number": "0002", "name": "Priya Das",
        "dob": "02 August 2003", "gender": "Female", "father": "Subir Das",
        "address": "45 Garden Lane, Sample Colony, Demo District",
        "id_number": "9999 1175 6642", "occupation": "Student",
        "income": "INR 3,20,000 per annum",
        "plot": "Plot 87/A, Mouza Sample Colony", "area": "0.05 acre", "land_class": "Residential",
        "birth_place": "Sample District Hospital",
    },
    "amit": {
        "password": "demo123", "number": "0003", "name": "Amit Roy",
        "dob": "21 November 1998", "gender": "Male", "father": "Kamal Roy",
        "address": "7 Station Road, Test Para, Demo District",
        "id_number": "9999 3308 9051", "occupation": "Farmer",
        "income": "INR 2,10,000 per annum",
        "plot": "Plot 301/C, Mouza Test Para", "area": "1.20 acre", "land_class": "Agricultural",
        "birth_place": "Test Para Health Centre",
    },
}


# Mock administrator account (demo only, like the citizen passwords above).
ADMINS = {
    "admin": {"password": "admin123", "name": "Portal Administrator"},
}


def document_number(citizen_id, doc_type):
    """Unique, readable number such as INC-2026-0001."""
    prefix = DOCUMENT_TYPES[doc_type]["prefix"]
    return f"{prefix}-2026-{CITIZENS[citizen_id]['number']}"


def document_fields(citizen_id, doc_type):
    """Return the (label, value) rows printed on the PDF."""
    c = CITIZENS[citizen_id]
    if doc_type == "income_certificate":
        return [("Name", c["name"]), ("Father's name", c["father"]), ("Address", c["address"]),
                ("Occupation", c["occupation"]), ("Annual family income", c["income"]),
                ("Purpose", "Educational and loan purposes")]
    if doc_type == "land_record":
        return [("Owner", c["name"]), ("Plot", c["plot"]), ("Area", c["area"]),
                ("Land class", c["land_class"]), ("Owner's address", c["address"])]
    if doc_type == "birth_certificate":
        return [("Name", c["name"]), ("Date of birth", c["dob"]), ("Gender", c["gender"]),
                ("Place of birth", c["birth_place"]), ("Father's name", c["father"])]
    if doc_type == "gov_id_card":
        return [("Name", c["name"]), ("ID number", c["id_number"]), ("Date of birth", c["dob"]),
                ("Gender", c["gender"]), ("Address", c["address"])]
    raise KeyError(doc_type)


def list_documents(citizen_id):
    """Documents shown on the My Documents page."""
    return [
        {"doc_type": key, "title": meta["title"], "blurb": meta["blurb"],
         "number": document_number(citizen_id, key), "issued": ISSUE_DATE,
         "authority": meta["authority"]}
        for key, meta in DOCUMENT_TYPES.items()
    ]
