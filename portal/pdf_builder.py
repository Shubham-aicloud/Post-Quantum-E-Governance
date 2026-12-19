"""DigiSeva PDF certificate generator.

Generates A4 academic demonstration certificates.

The completed PDF is digitally signed by the separate
ML-DSA-65 signing service after generation.
"""

import io

from datetime import datetime
from pathlib import Path

from reportlab.pdfgen import canvas

from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.lib.colors import HexColor

from reportlab.graphics import renderPDF
from reportlab.graphics.barcode.qr import QrCodeWidget
from reportlab.graphics.shapes import Drawing

import config
import forms
import records


# --------------------------------------------------
# CERTIFICATE COLOURS
# --------------------------------------------------

NAVY = "#0B2B6B"
BLUE = "#1655AD"
GREY = "#475C73"
DARK = "#142C48"

LIGHT = "#D5E0ED"

PANEL = "#F0F5FB"
VERIFY_PANEL = "#EFF5FC"

WHITE = "#FFFFFF"

SAFFRON = "#FF9933"
GREEN = "#138808"

WATERMARK = "#F0F4FA"


# --------------------------------------------------
# FONT CONFIGURATION
# --------------------------------------------------

BOLD = "Helvetica-Bold"
PLAIN = "Helvetica"
TITLE_FONT = "Times-Bold"


# --------------------------------------------------
# QR CODE GENERATOR
# --------------------------------------------------

def _draw_qr(c, text, x, y, size):

    widget = QrCodeWidget(text)

    x0, y0, x1, y1 = widget.getBounds()

    drawing = Drawing(
        size,
        size,
        transform=[
            size / (x1 - x0),
            0,
            0,
            size / (y1 - y0),
            0,
            0
        ]
    )

    drawing.add(widget)

    renderPDF.draw(
        drawing,
        c,
        x,
        y
    )


# --------------------------------------------------
# DATE FORMATTING
# --------------------------------------------------

def _format_issue_date(value):

    if not value:
        return "Date unavailable"

    try:

        parsed = datetime.fromisoformat(
            str(value)[:10]
        )

        return parsed.strftime("%d %B %Y")

    except (TypeError, ValueError):

        return "Date unavailable"


# --------------------------------------------------
# MAIN PDF GENERATOR
# --------------------------------------------------

def build_pdf(document):

    doc_type = document["doc_type"]

    meta = records.DOCUMENT_TYPES.get(doc_type)

    if meta is None:
        raise ValueError("Unknown document type")

    document_id = document["id"]

    number = document["number"]

    holder_name = document["holder_name"]

    issue_date = _format_issue_date(
        document["issued_at"]
    )

    fields = forms.document_rows(
        doc_type,
        holder_name,
        document["data"]
    )

    has_photo = doc_type == "gov_id_card"

    verification_url = (
        config.PORTAL_URL.rstrip("/")
        + "/verify/"
        + str(document_id)
    )

    buffer = io.BytesIO()

    width, height = A4

    c = canvas.Canvas(
        buffer,
        pagesize=A4,
        invariant=1
    )

    c.setTitle(
        f"{meta['title']} - {number}"
    )

    c.setAuthor(
        "DigiSeva Academic Project"
    )


    # --------------------------------------------------
    # TEXT DRAWING HELPER
    # --------------------------------------------------

    def text(
        x,
        y,
        value,
        size=11,
        color=NAVY,
        font=PLAIN
    ):

        c.setFillColor(
            HexColor(color)
        )

        c.setFont(
            font,
            size
        )

        c.drawString(
            x,
            y,
            str(value)
        )


    # --------------------------------------------------
    # RECTANGLE DRAWING HELPER
    # --------------------------------------------------

    def box(x, y, w, h, color):

        c.setFillColor(
            HexColor(color)
        )

        c.rect(
            x,
            y,
            w,
            h,
            fill=1,
            stroke=0
        )


    # --------------------------------------------------
    # AUTOMATIC TEXT WRAPPING
    # --------------------------------------------------

    def wrap(value, max_width, size, font):

        remaining = (
            " ".join(str(value).split())
            or "-"
        )

        lines = []

        while remaining:

            n = len(remaining)

            while (
                n > 1
                and c.stringWidth(
                    remaining[:n],
                    font,
                    size
                ) > max_width
            ):

                n -= 1

            if n < len(remaining):

                cut = remaining.rfind(
                    " ",
                    0,
                    n + 1
                )

                if cut > 0:
                    n = cut

            lines.append(
                remaining[:n]
            )

            remaining = remaining[n:].lstrip()

        return lines


    # ==================================================
    # OUTER CERTIFICATE BORDER
    # ==================================================

    c.setStrokeColor(
        HexColor(NAVY)
    )

    c.setLineWidth(1)

    c.rect(
        24,
        24,
        width - 48,
        height - 48
    )


    # ==================================================
    # DIGISEVA HEADER
    # ==================================================

    box(
        24,
        height - 110,
        width - 48,
        86,
        NAVY
    )


    # --------------------------------------------------
    # TRICOLOUR STRIP
    # --------------------------------------------------

    strip_width = (width - 48) / 3

    for i, color in enumerate(
        [SAFFRON, WHITE, GREEN]
    ):

        box(
            24 + i * strip_width,
            height - 114,
            strip_width,
            4,
            color
        )


    # --------------------------------------------------
    # PORTAL EMBLEM
    # --------------------------------------------------

    logo = (
        Path(__file__).parent
        / "static"
        / "images"
        / "emblem logo.png"
    )

    brand_x = 48

    if logo.is_file():

        c.drawImage(
            str(logo),
            46,
            height - 93,
            42,
            54,
            preserveAspectRatio=True,
            mask="auto"
        )

        brand_x = 100


    # --------------------------------------------------
    # PORTAL BRANDING
    # --------------------------------------------------

    text(
        brand_x,
        height - 64,
        "DigiSeva",
        24,
        WHITE,
        BOLD
    )

    text(
        brand_x,
        height - 82,
        "Digital Services Portal",
        11,
        "#DAE7FF",
        PLAIN
    )

    text(
        width - 178,
        height - 70,
        "ACADEMIC SAMPLE",
        11,
        WHITE,
        BOLD
    )


    # ==================================================
    # DOCUMENT TITLE
    # ==================================================

    text(
        48,
        683,
        meta["title"],
        25,
        NAVY,
        TITLE_FONT
    )


    # --------------------------------------------------
    # ISSUING AUTHORITY
    # --------------------------------------------------

    authority_lines = wrap(
        meta["authority"],
        495,
        10,
        PLAIN
    )

    for i, authority_line in enumerate(
        authority_lines
    ):

        text(
            48,
            662 - i * 12,
            authority_line,
            10,
            GREY
        )


    # ==================================================
    # DOCUMENT INFORMATION PANEL
    # ==================================================

    box(
        46,
        581,
        width - 92,
        52,
        PANEL
    )

    text(
        58,
        614,
        "DOCUMENT NUMBER",
        8,
        GREY,
        BOLD
    )

    text(
        58,
        594,
        number,
        12,
        NAVY,
        BOLD
    )

    text(
        337,
        614,
        "RECORD DATE",
        8,
        GREY,
        BOLD
    )

    text(
        337,
        594,
        issue_date,
        12,
        NAVY,
        BOLD
    )


    # ==================================================
    # BACKGROUND WATERMARK
    # ==================================================

    c.saveState()

    c.translate(
        width / 2,
        386
    )

    c.rotate(28)

    c.setFillColor(
        HexColor(WATERMARK)
    )

    c.setFont(
        BOLD,
        64
    )

    c.drawCentredString(
        0,
        0,
        "SAMPLE"
    )

    c.restoreState()


    # ==================================================
    # CITIZEN ID CARD PHOTOGRAPH
    # ==================================================

    if has_photo:

        box(
            428,
            416,
            120,
            148,
            LIGHT
        )

        box(
            430,
            418,
            116,
            144,
            WHITE
        )

        photo = document.get("photo")

        if photo:

            image = ImageReader(
                io.BytesIO(photo)
            )

            c.drawImage(
                image,
                432,
                420,
                112,
                140,
                preserveAspectRatio=True
            )

        else:

            # Support older records without photographs.

            text(
                448,
                489,
                "Photo unavailable",
                10,
                GREY
            )


    # ==================================================
    # DOCUMENT FIELD LAYOUT
    # ==================================================

    value_width = (
        218 if has_photo else 335
    )

    for font_size in (12, 11, 10, 9):

        layout = []

        for label, value in fields:

            value_lines = wrap(
                value,
                value_width,
                font_size,
                BOLD
            )

            label_lines = wrap(
                label,
                138,
                10,
                PLAIN
            )

            row_count = max(
                len(label_lines),
                len(value_lines)
            )

            layout.append(
                (
                    label_lines,
                    value_lines,
                    row_count
                )
            )

        leading = font_size + 3

        total_text_height = sum(
            count * leading
            for _, _, count in layout
        )

        gap = min(
            32,
            (341 - total_text_height)
            / len(layout)
        )

        if gap >= 6:
            break

    else:

        raise ValueError(
            "Document fields exceed printable area."
        )


    # ==================================================
    # PRINT DOCUMENT DETAILS
    # ==================================================

    y = 560

    for label_lines, value_lines, row_count in layout:

        baseline = (
            y - gap / 2 - font_size
        )

        # Field labels.

        for i, label_line in enumerate(
            label_lines
        ):

            text(
                48,
                baseline - i * leading,
                label_line,
                10,
                GREY,
                PLAIN
            )

        # Field values.

        for i, value_line in enumerate(
            value_lines
        ):

            text(
                206,
                baseline - i * leading,
                value_line,
                font_size,
                DARK,
                BOLD
            )

        y -= (
            row_count * leading
            + gap
        )

        # Row separator.

        box(
            48,
            y,
            370 if has_photo else 499,
            0.6,
            LIGHT
        )


    # ==================================================
    # DIGITAL VERIFICATION PANEL
    # ==================================================

    box(
        46,
        91,
        width - 92,
        108,
        VERIFY_PANEL
    )

    box(
        46,
        91,
        4,
        108,
        BLUE
    )

    text(
        63,
        172,
        "Verify this document",
        15,
        NAVY,
        BOLD
    )

    text(
        63,
        151,
        "Digital signature: ML-DSA-65 / SHA3-256",
        10,
        GREY
    )

    text(
        63,
        131,
        "Sign in to DigiSeva and upload the PDF under Verify Document.",
        10,
        NAVY
    )

    text(
        63,
        113,
        "The QR code opens the owner's registered record.",
        10,
        NAVY
    )


    # --------------------------------------------------
    # QR CODE
    # --------------------------------------------------

    box(
        446,
        99,
        92,
        92,
        WHITE
    )

    _draw_qr(
        c,
        verification_url,
        446,
        99,
        92
    )


    # ==================================================
    # ACADEMIC DISCLAIMER
    # ==================================================

    text(
        48,
        61,
        "ACADEMIC DEMONSTRATION",
        9,
        NAVY,
        BOLD
    )

    text(
        48,
        46,
        "This sample has no legal validity and is not a government-issued certificate.",
        9,
        GREY
    )


    # ==================================================
    # FINALIZE PDF
    # ==================================================

    c.save()

    return buffer.getvalue()