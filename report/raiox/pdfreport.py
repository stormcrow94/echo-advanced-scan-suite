"""PDF curto do Raio-X. O relatório completo do ECHO continua em echo_report.py."""
from __future__ import annotations

from pathlib import Path

from viva_theme import BLUE, MAGENTA, NAVY, VIOLET, font_file


def render_raiox_pdf(doc: dict, path: Path) -> None:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen import canvas

    heading, body, body_b = "Helvetica-Bold", "Helvetica", "Helvetica-Bold"
    regular = font_file("OpenSans-Regular.ttf")
    bold = font_file("OpenSans-Bold.ttf")
    montserrat = font_file("Montserrat-Bold.ttf")
    if regular and bold:
        pdfmetrics.registerFont(TTFont("OpenSans", regular))
        pdfmetrics.registerFont(TTFont("OpenSans-Bold", bold))
        body, body_b = "OpenSans", "OpenSans-Bold"
    if montserrat:
        pdfmetrics.registerFont(TTFont("Montserrat", montserrat))
        heading = "Montserrat"

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pdf = canvas.Canvas(str(path), pagesize=A4)
    width, height = A4
    pdf.setFillColor(NAVY)
    pdf.rect(0, 0, width, height, stroke=0, fill=1)
    pdf.setFillColor(BLUE)
    pdf.setFont(heading, 11)
    pdf.drawString(18 * mm, height - 28 * mm, "VIVA SECURITY")
    pdf.setFillColor("#ffffff")
    pdf.setFont(heading, 22)
    title = str(doc.get("product") or "RAIO-X DE EXPOSIÇÃO — ECHO")
    pdf.drawString(18 * mm, height - 42 * mm, title[:70])
    pdf.setFont(body, 12)
    pdf.drawString(18 * mm, height - 54 * mm, f"{doc.get('domain', '')}  ·  fase {doc.get('phase', '')}")
    indicator = ((doc.get("post_quantum") or {}).get("indicator")) or "sem leitura"
    label = {"ready": "pronto", "partial": "parcial", "not_ready": "não pronto"}.get(indicator, str(indicator))
    pdf.setFillColor(VIOLET)
    pdf.roundRect(18 * mm, height - 72 * mm, 70 * mm, 10 * mm, 4, stroke=0, fill=1)
    pdf.setFillColor("#ffffff")
    pdf.setFont(body_b, 10)
    pdf.drawString(22 * mm, height - 68.5 * mm, f"Pós-quântico: {label}")
    pdf.setFillColor(MAGENTA)
    pdf.rect(0, 0, width, 12 * mm, stroke=0, fill=1)
    pdf.showPage()
    pdf.save()
