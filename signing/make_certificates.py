"""Step 2 - Generate dummy government certificates as PDFs (all data is fake)."""
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

OUT_DIR = Path("samples")

CERTIFICATES = {
    "income_certificate": (
        "Income Certificate",
        ["Name: Rahul Sharma", "Annual income: INR 4,50,000",
         "Certificate No: INC-2026-000123", "Issued by: District Office (DEMO)"],
    ),
    "degree_certificate": (
        "Degree Certificate",
        ["Name: Priya Das", "Degree: B.Tech, Computer Science",
         "Certificate No: DEG-2026-004567", "Issued by: State University (DEMO)"],
    ),
    "land_record": (
        "Land Record",
        ["Owner: Amit Roy", "Plot No: 112/B, Mouza: Demo Nagar",
         "Record No: LND-2026-007890", "Issued by: Land Registry (DEMO)"],
    ),
}


def make_pdf(filename, title, lines):
    c = canvas.Canvas(str(OUT_DIR / f"{filename}.pdf"), pagesize=A4)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(72, 760, "Government (DEMO) - " + title)
    c.setFont("Helvetica", 13)
    y = 710
    for line in lines:
        c.drawString(72, y, line)
        y -= 28
    c.save()


if __name__ == "__main__":
    OUT_DIR.mkdir(exist_ok=True)
    for name, (title, lines) in CERTIFICATES.items():
        make_pdf(name, title, lines)
        print("created", OUT_DIR / f"{name}.pdf")
