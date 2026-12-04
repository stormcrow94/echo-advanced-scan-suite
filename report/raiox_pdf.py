#!/usr/bin/env python3
"""PDF do Raio-X com a identidade VIVA Security."""
from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

NAVY = "#030d48"
PURPLE = "#5808fd"
BLUE = "#0f5af1"
MAGENTA = "#9601f8"
INK = "#142033"
MUTED = "#5C6B82"
PAPER = "#F4F6FB"

TIER_LABEL = {
    "demo": "Demonstração rápida",
    "initial": "Relatório inicial de pré-venda",
    "full": "Relatório completo",
}


def _font_pair():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    root = Path(__file__).resolve().parent.parent / "assets" / "fonts"
    body, bold = "Helvetica", "Helvetica-Bold"
    pairs = (
        ("OpenSans", "OpenSans-Regular.ttf", "OpenSans-Bold", "OpenSans-Bold.ttf"),
        ("Montserrat", "Montserrat-Regular.ttf", "Montserrat-Bold", "Montserrat-Bold.ttf"),
    )
    loaded = {}
    for regular_name, regular_file, bold_name, bold_file in pairs:
        reg = root / regular_file
        bld = root / bold_file
        if reg.is_file() and bld.is_file():
            pdfmetrics.registerFont(TTFont(regular_name, str(reg)))
            pdfmetrics.registerFont(TTFont(bold_name, str(bld)))
            loaded[regular_name] = (regular_name, bold_name)
    if "OpenSans" in loaded and "Montserrat" in loaded:
        return loaded["OpenSans"][0], loaded["Montserrat"][1]
    if "OpenSans" in loaded:
        return loaded["OpenSans"]
    if "Montserrat" in loaded:
        return loaded["Montserrat"]
    return body, bold


def render_raiox_pdf(model: dict, out_path: Path) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    font, font_b = _font_pair()
    E = lambda s: escape(str(s if s is not None else ""))
    body = ParagraphStyle("body", fontName=font, fontSize=9.5, leading=13.5, textColor=colors.HexColor(INK))
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=11, textColor=colors.HexColor(MUTED))
    h1 = ParagraphStyle("h1", parent=body, fontName=font_b, fontSize=14, leading=18, textColor=colors.HexColor(NAVY),
                        spaceBefore=8, spaceAfter=4)
    white = ParagraphStyle("white", parent=body, textColor=colors.HexColor(NAVY), fontName=font_b, fontSize=20, leading=24)
    white_sub = ParagraphStyle("whitesub", parent=body, textColor=colors.HexColor(BLUE), fontSize=11, leading=14)
    head = ParagraphStyle("head", parent=small, textColor=colors.white, fontName=font_b)

    def P(text, style=body):
        return Paragraph(text, style)

    scan = model.get("scan") or {}
    summ = model.get("summary") or {}
    tier = model.get("tier") or "demo"
    W, H = A4
    margin = 16 * mm

    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(colors.HexColor(NAVY))
        canvas.rect(0, H - 12 * mm, W, 12 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor(PURPLE))
        canvas.rect(0, H - 13.2 * mm, W, 1.4 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont(font_b, 8)
        canvas.drawString(margin, H - 7.5 * mm, "RAIO-X DE EXPOSIÇÃO — ECHO")
        canvas.setFont(font, 8)
        canvas.drawRightString(W - margin, H - 7.5 * mm, str(scan.get("target") or ""))
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.setFont(font, 8)
        canvas.drawRightString(W - margin, 8 * mm, f"VIVA Security · {doc.page}")
        canvas.restoreState()

    story = [
        P("VIVA SECURITY", ParagraphStyle("brand", parent=white_sub, textColor=colors.HexColor(MAGENTA), fontName=font_b)),
        P("RAIO-X DE EXPOSIÇÃO — ECHO", white),
        P(E(TIER_LABEL.get(tier, tier)), white_sub),
        P(E(scan.get("target") or ""), ParagraphStyle("dom", parent=white, fontSize=14, leading=18, textColor=colors.HexColor(BLUE))),
        Spacer(1, 16 * mm),
    ]

    def kpi_table(pairs):
        cells = []
        label = ParagraphStyle("kl", parent=small, alignment=TA_LEFT, textColor=colors.HexColor(MUTED))
        num = ParagraphStyle("kn", parent=body, fontName=font_b, fontSize=16, leading=18, textColor=colors.HexColor(NAVY))
        for name, value in pairs:
            cells.append([P(E(value), num), P(E(name), label)])
        data = []
        row = []
        for cell in cells:
            row.append(cell)
            if len(row) == 4:
                data.append(row)
                row = []
        if row:
            while len(row) < 4:
                row.append([P(""), P("")])
            data.append(row)
        widths = [(W - 2 * margin) / 4] * 4
        rows = []
        for raw in data:
            rows.append([Table([[c[0]], [c[1]]], colWidths=[widths[0] - 4]) for c in raw])
        table = Table(rows, colWidths=widths)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(PAPER)),
            ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DCEC")),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DCEC")),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return table

    leaks = (model.get("credentials") or {}).get("total")
    story.append(kpi_table([
        ("Subdomínios", summ.get("subdomains", 0)),
        ("Hosts resolvidos", summ.get("resolved_hosts", 0)),
        ("Portas abertas", summ.get("open_ports", 0)),
        ("Aplicações web", summ.get("web_services", 0)),
        ("Certificados", summ.get("tls_certificates", 0)),
        ("Achados", summ.get("findings_total", 0)),
        ("Credenciais", "—" if leaks is None else leaks),
        ("Ocultos", model.get("findings_hidden") or 0),
    ]))
    story.append(Spacer(1, 4 * mm))
    story.append(P("Conclusão", h1))
    story.append(P(E(model.get("conclusion") or "")))

    if tier != "demo":
        story.append(P("Sumário dos módulos", h1))
        rows = [[P("Módulo", head), P("Estado", head), P("Detalhe", head)]]
        for mod in model.get("modules") or []:
            rows.append([P(E(mod.get("name")), small), P(E(mod.get("status")), small), P(E(mod.get("detail")), small)])
        story.append(_grid(rows, [32 * mm, 22 * mm, W - 2 * margin - 54 * mm]))

        story.append(P("Aplicações", h1))
        apps = (model.get("assets") or {}).get("web") or []
        if not apps:
            story.append(P("Nenhuma aplicação web registrada nesta coleta.", small))
        else:
            arows = [[P("URL", head), P("Título", head), P("Tecnologias", head)]]
            for app in apps[:40]:
                techs = ", ".join(app.get("technologies") or [])
                arows.append([P(E(app.get("url")), small), P(E(app.get("title")), small), P(E(techs), small)])
            story.append(_grid(arows, [70 * mm, 45 * mm, W - 2 * margin - 115 * mm]))

        story.append(P("Certificados e TLS", h1))
        certs = (model.get("assets") or {}).get("tls") or []
        if not certs:
            story.append(P("Nenhum certificado analisado.", small))
        else:
            crows = [[P("Host", head), P("TLS", head), P("Expira", head), P("Alertas", head)]]
            for cert in certs[:40]:
                flags = ", ".join(cert.get("flags") or []) or "nenhum"
                crows.append([
                    P(E(f"{cert.get('host')}:{cert.get('port')}"), small),
                    P(E(cert.get("tls_version")), small),
                    P(E(str(cert.get("not_after") or "")[:10]), small),
                    P(E(flags), small),
                ])
            story.append(_grid(crows, [62 * mm, 22 * mm, 28 * mm, W - 2 * margin - 112 * mm]))

    story.append(P("Achados", h1))
    visible = model.get("findings") or []
    hidden = int(model.get("findings_hidden") or 0)
    if tier == "demo":
        story.append(P(
            f"A demonstração mostra a contagem ({summ.get('findings_total', 0)}). "
            "O detalhe entra no relatório inicial e no completo.",
            small,
        ))
    elif not visible:
        story.append(P("Nenhum achado para detalhar.", small))
    else:
        for finding in visible:
            story.append(P(f"<b>{E(finding.get('severity', '').upper())}</b> · {E(finding.get('name'))}", body))
            story.append(P(f"<b>Onde:</b> {E(finding.get('target'))}", small))
            if finding.get("description"):
                story.append(P(f"<b>Descrição:</b> {E(finding['description'][:700])}", small))
            if finding.get("evidence"):
                story.append(P("<b>Evidência:</b> " + E(", ".join(map(str, finding["evidence"]))[:400]), small))
            if finding.get("remediation"):
                story.append(P(f"<b>Correção sugerida:</b> {E(finding['remediation'][:500])}", small))
            story.append(Spacer(1, 2 * mm))
        if hidden:
            story.append(P(f"+{hidden} achados no relatório completo", ParagraphStyle(
                "more", parent=body, textColor=colors.HexColor(PURPLE), fontName=font_b)))

    creds = model.get("credentials") or {}
    story.append(P("Credenciais vazadas", h1))
    total = creds.get("total")
    if total is None:
        story.append(P("Fonte não configurada ou não executada. Nenhuma senha é armazenada.", small))
    else:
        story.append(P(f"Quantidade: {total}. Senhas não são exibidas.", small))
        for sample in creds.get("samples") or []:
            story.append(P(
                f"{E(sample.get('email_masked') or sample.get('username_masked') or 'conta')} · "
                f"{E(sample.get('database_name') or 'base não informada')} · "
                f"{E(sample.get('obtained_at') or 'data não informada')} · {E(sample.get('password_masked') or '')}",
                small,
            ))
    if tier == "full":
        story.append(P(E(creds.get("note") or ""), small))
        vips = creds.get("vips") or []
        story.append(P(f"Possíveis contas de função crítica: {len(vips)}.", small))
        story.append(P(f"Ciclo de vida: {E(creds.get('lifecycle'))}. Triagem: {E(creds.get('triage'))}.", small))

    email = model.get("email_auth") or {}
    if email and tier != "demo":
        story.append(P("E-mail: SPF, DKIM, DMARC e DNSBL", h1))
        story.append(P(
            f"SPF: {'presente' if email.get('spf', {}).get('present') else 'ausente'} · "
            f"DKIM: {'presente' if email.get('dkim', {}).get('present') else 'ausente'} · "
            f"DMARC: {'presente' if email.get('dmarc', {}).get('present') else 'ausente'}",
            small,
        ))
        if email.get("notes"):
            story.append(P(E("; ".join(email["notes"][:8])), small))
        listed = email.get("dnsbl") or []
        if listed:
            story.append(P("Listas de spam: " + E(", ".join(f"{i['ip']} ({', '.join(i['zones'])})" for i in listed)), small))
        else:
            story.append(P("Nenhum dos IPs consultados apareceu nas DNSBL verificadas.", small))

    story.append(P("Próximos passos", h1))
    for step in model.get("next_steps") or []:
        story.append(P(f"<b>{E(step.get('name'))}</b> — {E(step.get('summary'))}", small))
        story.append(P(E(step.get("url")), small))
    story.append(P("Contato", h1))
    for contact in model.get("contacts") or []:
        story.append(P(f"{E(contact.get('kind'))}: {E(contact.get('value'))}", small))
    story.append(Spacer(1, 4 * mm))
    story.append(P(E(model.get("methodology") or ""), small))

    doc = SimpleDocTemplate(
        str(out_path), pagesize=A4, leftMargin=margin, rightMargin=margin,
        topMargin=18 * mm, bottomMargin=14 * mm,
        title="RAIO-X DE EXPOSIÇÃO — ECHO", author="VIVA Security",
    )
    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)


def _grid(rows, widths):
    from reportlab.lib import colors
    from reportlab.platypus import Table, TableStyle

    table = Table(rows, colWidths=widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D5DCEC")),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return table
