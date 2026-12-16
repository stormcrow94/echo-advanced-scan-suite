"""PDF executivo do Raio-X de Exposição (fases A, B e C), espelhando o JSON."""
from __future__ import annotations

import os
from pathlib import Path
from xml.sax.saxutils import escape

from viva_theme import BLUE, MAGENTA, NAVY, VIOLET, font_file

from raiox.view import (
    apex_posture_rows,
    app_title_label,
    build_kpis,
    clean_report_text,
    email_posture_rows,
    host_sources_label,
    nemesiis_view,
    phase_label,
    pq_label,
    pqc_rows,
    scan_diff_rows,
    sev_label,
    source_label,
    threat_intel_rows,
    triage_counts,
)

MUTED = "#5B6577"
SEV_BG = {
    "critical": "#7B1FA2",
    "high": "#D32F2F",
    "medium": "#F57C00",
    "low": "#FBC02D",
    "info": "#1E88E5",
    "unknown": "#757575",
}


def _e(value) -> str:
    return escape(str("" if value is None else value))


def _fonts():
    from reportlab.lib.fonts import addMapping
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    heading, body, body_b, mono = "Helvetica-Bold", "Helvetica", "Helvetica-Bold", "Courier"
    regular = font_file("OpenSans-Regular.ttf")
    bold = font_file("OpenSans-Bold.ttf")
    montserrat = font_file("Montserrat-Bold.ttf")
    if regular and bold:
        pdfmetrics.registerFont(TTFont("OpenSans", regular))
        pdfmetrics.registerFont(TTFont("OpenSans-Bold", bold))
        addMapping("OpenSans", 0, 0, "OpenSans")
        addMapping("OpenSans", 1, 0, "OpenSans-Bold")
        addMapping("OpenSans", 0, 1, "OpenSans")
        addMapping("OpenSans", 1, 1, "OpenSans-Bold")
        body, body_b = "OpenSans", "OpenSans-Bold"
        heading = body_b
    if montserrat:
        pdfmetrics.registerFont(TTFont("Montserrat", montserrat))
        heading = "Montserrat"
    for base in ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu"):
        if os.path.exists(f"{base}/DejaVuSansMono.ttf"):
            pdfmetrics.registerFont(TTFont("DejaVuMono", f"{base}/DejaVuSansMono.ttf"))
            mono = "DejaVuMono"
            break
    return heading, body, body_b, mono


def render_raiox_pdf(doc: dict, path: Path) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    heading, font, font_b, mono = _fonts()
    ss = getSampleStyleSheet()
    body = ParagraphStyle("rx_body", parent=ss["BodyText"], fontName=font, fontSize=9, leading=12.5, textColor=colors.HexColor("#1A2238"))
    small = ParagraphStyle("rx_small", parent=body, fontSize=7.8, leading=10, textColor=colors.HexColor(MUTED))
    cell = ParagraphStyle("rx_cell", parent=body, fontSize=7.8, leading=10)
    cell_mono = ParagraphStyle("rx_mono", parent=cell, fontName=mono, fontSize=7.1, leading=9.2)
    h1 = ParagraphStyle(
        "rx_h1", parent=body, fontName=heading, fontSize=13.5, leading=17, spaceBefore=10, spaceAfter=5, textColor=colors.HexColor(NAVY)
    )
    h2 = ParagraphStyle(
        "rx_h2", parent=body, fontName=heading, fontSize=10.5, leading=14, spaceBefore=7, spaceAfter=3, textColor=colors.HexColor(VIOLET)
    )
    hdr_style = ParagraphStyle("rx_hdr", parent=cell, fontName=font_b, textColor=colors.white)

    P = lambda text, style=body: Paragraph(text, style)
    H = lambda text: Paragraph(_e(text), hdr_style)
    W, H_PAGE = A4
    margin = 14 * mm
    cw = W - 2 * margin

    def tbl(headers: list[str], rows: list[list], widths: list[float]) -> Table:
        data = [[H(h) for h in headers]] + rows
        tb = Table(data, colWidths=widths, repeatRows=1)
        style = [
            ("FONTNAME", (0, 0), (-1, -1), font),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#D5DBE5")),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ]
        for idx in range(1, len(data)):
            if idx % 2 == 0:
                style.append(("BACKGROUND", (0, idx), (-1, idx), colors.HexColor("#F5F7FC")))
        tb.setStyle(TableStyle(style))
        return tb

    def callout(text: str, accent: str = MAGENTA) -> Table:
        box = Table([[P(text, body)]], colWidths=[cw])
        box.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F1ECFF")),
            ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(accent)),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ]))
        return box

    phase = str(doc.get("phase") or "").lower()
    domain = str(doc.get("domain") or "")
    product = str(doc.get("product") or "RAIO-X DE EXPOSIÇÃO — ECHO")
    pq = doc.get("post_quantum") or {}
    pq_txt = pq_label(pq.get("indicator"))

    def on_page(canvas, pdf_doc):
        canvas.saveState()
        if pdf_doc.page > 1:
            canvas.setStrokeColor(colors.HexColor(BLUE))
            canvas.setLineWidth(1)
            canvas.line(margin, H_PAGE - 10 * mm, W - margin, H_PAGE - 10 * mm)
            canvas.setFont(font_b, 7.5)
            canvas.setFillColor(colors.HexColor(NAVY))
            canvas.drawString(margin, H_PAGE - 8.5 * mm, f"VIVA SECURITY · {product}")
            canvas.setFont(font, 7.5)
            canvas.drawRightString(W - margin, H_PAGE - 8.5 * mm, f"{domain} · {phase_label(phase)}")
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.setFont(font, 7.5)
        canvas.drawString(margin, 8 * mm, "Documento de pré-venda / diagnóstico externo")
        canvas.drawRightString(W - margin, 8 * mm, f"Página {pdf_doc.page}")
        canvas.restoreState()

    story = []
    # Cabeçalho executivo da página 1
    banner_title = ParagraphStyle("bt", parent=body, fontName=heading, fontSize=17, leading=21, textColor=colors.white)
    banner_eyebrow = ParagraphStyle("be", parent=body, fontName=heading, fontSize=8.5, leading=11, textColor=colors.HexColor("#8DB4FF"))
    banner_meta = ParagraphStyle("bm", parent=body, fontSize=8.5, leading=12, textColor=colors.HexColor("#DCE4FF"))
    banner = Table([
        [P(_e(f"VIVA SECURITY · {product}"), banner_eyebrow)],
        [P(_e(f"{domain}  ·  {phase_label(phase)}"), banner_title)],
        [P(_e(f"Status: {doc.get('status', '')} · Gerado em: {doc.get('generated_at', '')} · Pós-quântico: {pq_txt}"), banner_meta)],
    ], colWidths=[cw])
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(NAVY)),
        ("LINEBELOW", (0, -1), (-1, -1), 3, colors.HexColor(MAGENTA)),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 11),
        ("RIGHTPADDING", (0, 0), (-1, -1), 11),
    ]))
    story += [banner, Spacer(1, 4 * mm)]

    # KPIs em grade (até 4 por linha)
    kpis = build_kpis(doc)
    val_st = ParagraphStyle(
        "kv", parent=body, fontName=heading, fontSize=13, leading=16, alignment=TA_CENTER, textColor=colors.HexColor(NAVY)
    )
    lbl_st = ParagraphStyle("kl", parent=small, alignment=TA_CENTER)
    for start in range(0, len(kpis), 4):
        chunk = kpis[start : start + 4]
        col_w = cw / len(chunk)
        kt = Table(
            [[P(_e(val), val_st) for _, val in chunk], [P(_e(lbl), lbl_st) for lbl, _ in chunk]],
            colWidths=[col_w] * len(chunk),
        )
        kt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F5F7FC")),
            ("LINEABOVE", (0, 0), (-1, 0), 2, colors.HexColor(BLUE)),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#DCE2EF")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story += [kt, Spacer(1, 2.5 * mm)]

    exp = doc.get("exposure_score") or {}
    if exp and exp.get("score") is not None:
        story += [
            callout(
                f"<b>Índice de Postura Externa:</b> {exp.get('score')}/100 (Nota <b>{_e(exp.get('grade'))}</b> · "
                f"risco {_e(exp.get('risk_level'))})"
            ),
            Spacer(1, 2 * mm),
        ]
        for risk in (exp.get("top_risks") or [])[:3]:
            story.append(P(f"• [{_e(sev_label(risk.get('severity')))}] {_e(risk.get('title'))}", small))
        story.append(Spacer(1, 2 * mm))

    nv = nemesiis_view(doc)
    if nv:
        story.append(P(f"Alerta {nv['name']} ({nv['cve']})", h1))
        if nv["status"] in ("confirmed", "potential"):
            accent = SEV_BG.get(nv["severity"], MAGENTA)
            story += [
                callout(
                    f"<b>[{_e(nv['status_label'])}]</b> {_e(nv['summary'])}<br/>"
                    f"<i>{_e(nv['limitation_note'])}</i><br/>"
                    f"<b>Próximo passo:</b> {_e(nv['recommendation'])}",
                    accent,
                ),
                Spacer(1, 2 * mm),
            ]
            if nv["targets"]:
                n_rows = [[P(_e(t), cell_mono), P(_e(c), cell), P(_e(s), cell)] for t, c, s in nv["targets"][:8]]
                story += [
                    tbl(["Ativo", "Confiança", "Indícios externos"], n_rows, [62 * mm, 24 * mm, cw - 86 * mm]),
                    Spacer(1, 2 * mm),
                ]
        else:
            story.append(P(f"<b>[{_e(nv['status_label'])}]</b> {_e(nv['summary'])}", small))

    # Superfície e Aplicações / InternetDB
    story.append(P("Superfície de Ataque & Exposição", h1))
    surf = doc.get("attack_surface") or {}
    subs = surf.get("subdomains") or []
    if phase == "a":
        probe = doc.get("target_probe") or {}
        if probe:
            story.append(P(
                f"<b>Probe HTTP no apex:</b> {_e(probe.get('url'))} → HTTP <b>{_e(probe.get('status_code') or '-')}</b> "
                f"({_e(probe.get('detail'))})",
                body,
            ))
        idb = doc.get("internetdb") or []
        if idb:
            story.append(P("Portas e CVEs Passivos", h2))
            rows = [
                [
                    P(_e(r.get("ip")), cell_mono),
                    P(_e(r.get("status")), cell),
                    P(_e(", ".join(str(p) for p in (r.get("ports") or [])) or "-"), cell),
                    P(_e(", ".join(r.get("vulns") or []) or "-"), cell),
                    P(_e(", ".join((r.get("hostnames") or [])[:2]) or "-"), cell),
                ]
                for r in idb[:12]
            ]
            story.append(tbl(["IP", "Status", "Portas", "CVEs", "Hostnames"], rows, [34 * mm, 18 * mm, 32 * mm, 52 * mm, cw - 136 * mm]))
        apex_rows = apex_posture_rows(doc)
        if apex_rows:
            story.append(P("Postura Web & Cabeçalhos (Domínio Principal)", h2))
            story.append(tbl(["Controle", "Resultado"], [[P(_e(k), cell), P(_e(v), cell)] for k, v in apex_rows], [48 * mm, cw - 48 * mm]))
        dangling = surf.get("dangling_cnames") or []
        if dangling:
            story.append(P("Subdomínios com CNAME Órfão (Risco de Takeover)", h2))
            d_rows = [
                [P(_e(d.get("host")), cell_mono), P(_e(d.get("cname")), cell_mono), P(_e(d.get("provider")), cell)]
                for d in dangling[:10]
            ]
            story.append(tbl(["Subdomínio", "Alvo CNAME", "Provedor"], d_rows, [56 * mm, 68 * mm, cw - 124 * mm]))
        cve_items = (doc.get("cve_intel") or {}).get("items") or []
        if cve_items:
            story.append(P("Priorização de CVEs (Exploração Ativa)", h2))
            c_rows = [
                [
                    P(_e(c.get("cve")), cell_mono),
                    P("SIM" if c.get("kev") else "Não", cell),
                    P(f"{round((c.get('epss') or 0) * 100, 2)}%" if c.get("epss") is not None else "-", cell),
                ]
                for c in cve_items[:12]
            ]
            story.append(tbl(["CVE", "Exploração Ativa", "Prob. 30d"], c_rows, [50 * mm, 44 * mm, cw - 94 * mm]))
    else:
        apps = doc.get("applications") or []
        if apps:
            story.append(P("Aplicações Web Ativas", h2))
            rows = [
                [
                    P(_e(a.get("url")), cell_mono),
                    P(_e(a.get("status_code") or "-"), cell),
                    P(_e(app_title_label(a)), cell),
                    P(_e(", ".join((a.get("technologies") or [])[:5]) or "-"), cell),
                ]
                for a in apps[:12]
            ]
            story.append(tbl(["URL", "HTTP", "Título", "Tecnologias"], rows, [48 * mm, 14 * mm, 50 * mm, cw - 112 * mm]))
            if len(apps) > 12:
                story.append(P(f"Exibindo 12 de {len(apps)} aplicações.", small))

    if subs:
        story.append(P("Amostra de Subdomínios Descobertos", h2))
        s_rows = [
            [
                P(_e(s.get("host")), cell_mono),
                P(_e(", ".join((s.get("ips") or [])[:3]) or "-"), cell_mono),
                P(_e(host_sources_label(s.get("sources"))), cell),
            ]
            for s in subs[:10]
        ]
        story.append(tbl(["Host", "IPs", "Fontes"], s_rows, [64 * mm, cw - 98 * mm, 34 * mm]))
        if len(subs) > 10:
            story.append(P(f"+{len(subs) - 10} subdomínio(s) adicionais no JSON completo.", small))

    # Achados & Gancho Comercial
    if phase == "a":
        story += [
            P("Achados & Vulnerabilidades", h1),
            callout(
                "<b>Prévia não intrusiva (Fase A):</b> o perfil quick não executa varredura de portas ou testes ativos "
                "de vulnerabilidades. Agende o <b>Relatório Inicial (Fase B)</b> ou uma <b>demo da VIVA</b> para "
                "mapear serviços, vulnerabilidades e evidências."
            ),
        ]
    elif phase == "b":
        prev = doc.get("findings_preview") or {}
        vis = prev.get("visible") or []
        story.append(P("Prévia de Achados", h1))
        if vis:
            rows = [
                [
                    P(
                        f"<b>{_e(sev_label(f.get('severity')))}</b>",
                        ParagraphStyle(
                            "sv",
                            parent=cell,
                            textColor=colors.HexColor(SEV_BG.get((f.get("severity") or "").lower(), MUTED)),
                        ),
                    ),
                    P(_e(f.get("name") or f.get("id")), cell),
                    P(_e(f.get("target")), cell_mono),
                    P(_e((f.get("evidence") or ["-"])[0]), cell),
                ]
                for f in vis
            ]
            story.append(tbl(["Sev.", "Achado", "Alvo", "Evidência"], rows, [16 * mm, 46 * mm, 64 * mm, cw - 126 * mm]))
        else:
            story.append(P("Nenhum achado registrado.", small))
        if prev.get("hidden_label"):
            story += [
                Spacer(1, 2 * mm),
                callout(
                    f"<b>{_e(prev.get('hidden_label'))}</b> — Solicite a avaliação completa ou uma demonstração com a VIVA Security "
                    "para acessar todos os achados, evidências e plano de remediação."
                ),
            ]
    else:
        findings = doc.get("findings") or []
        story.append(P("Achados Consolidados (Fase C / LUCID)", h1))
        if findings:
            rows = [
                [
                    P(_e(sev_label(f.get("severity"))), cell),
                    P(_e(source_label(f.get("source"))), cell),
                    P(_e(f.get("name") or f.get("id")), cell),
                    P(_e(f.get("target")), cell_mono),
                ]
                for f in findings[:20]
            ]
            story.append(tbl(["Sev.", "Origem", "Achado", "Alvo"], rows, [16 * mm, 20 * mm, 64 * mm, cw - 100 * mm]))
            if len(findings) > 20:
                story.append(P(f"Exibindo 20 de {len(findings)} achados (lista completa no JSON).", small))
        else:
            story.append(P("Nenhum achado registrado.", small))

    # Credenciais Vazadas
    cred = doc.get("credentials") or {}
    mentions = cred.get("mentions") or {}
    story.append(P("Credenciais Vazadas", h1))
    story.append(P(_e(clean_report_text(cred.get("summary") or cred.get("detail") or "Não consultado.")), body))
    if mentions.get("total") is not None:
        story.append(
            P(
                f"<b>{_e(mentions.get('total'))}</b> {_e(mentions.get('label') or 'menções')} — "
                f"{_e(mentions.get('detail') or '')}",
                small,
            )
        )
    if phase == "a":
        story += [
            Spacer(1, 1.5 * mm),
            callout(
                "Na Fase A exibimos apenas as contagens. Nas fases completas liberamos bases datadas, "
                "senhas mascaradas e triagem de VIPs.",
                BLUE,
            ),
        ]
    else:
        recent = cred.get("recent") or []
        if recent:
            rows = [
                [
                    P(_e(item.get("email")), cell_mono),
                    P(_e(item.get("database_name") or "-"), cell),
                    P(_e(item.get("password_masked") or "-"), cell_mono),
                    P(_e(item.get("breach_date") or "Desconhecida"), cell),
                ]
                for item in recent
            ]
            story += [
                Spacer(1, 1.5 * mm),
                tbl(["E-mail", "Base", "Senha mascarada", "Data"], rows, [60 * mm, 52 * mm, 38 * mm, cw - 150 * mm]),
            ]
        if phase == "c":
            tc = triage_counts(cred)
            story.append(
                P(
                    f"VIPs identificados: {len(cred.get('vips') or [])} · "
                    f"Triagem: Alta={tc['alta']}, Média={tc['media']}, Baixa={tc['baixa']}.",
                    small,
                )
            )

    # Pós-Quântico & TLS
    story.append(P("TLS & Prontidão Pós-Quântica", h1))
    story.append(P(f"<b>Indicador:</b> {_e(pq_txt)} · <b>Referência:</b> {_e(pq.get('reference') or 'NIST FIPS 203')}", body))
    if pq.get("explanation"):
        story.append(P(_e(pq.get("explanation")), small))
    pq_list = pqc_rows(doc)
    if pq_list:
        rows = [
            [
                P(_e(t), cell_mono),
                P(_e(k), cell),
                P(_e(t13), cell),
                P(_e(grp), cell_mono),
                P(_e(cert), cell),
                P(_e(st), cell),
            ]
            for t, k, t13, grp, cert, st in pq_list
        ]
        story += [
            Spacer(1, 1.5 * mm),
            tbl(
                ["Host:Porta", "Tipo", "TLS 1.3", "Grupo / KEX", "Certificado", "Pós-quântico"],
                rows,
                [48 * mm, 14 * mm, 15 * mm, 42 * mm, 26 * mm, cw - 145 * mm],
            ),
        ]
    if phase in ("b", "c"):
        sd = doc.get("ssl_diagnosis") or {}
        ssl_diag = sd.get("assessment") or sd.get("ssllabs") or {}
        if ssl_diag:
            protos = ", ".join(ssl_diag.get("protocols") or [])
            ssl_extra = (
                f"Diagnóstico SSL/TLS: status={_e(ssl_diag.get('status'))}"
                + (f" · nota {_e(ssl_diag.get('grade'))}" if ssl_diag.get("grade") else "")
                + (f" · protocolos: {_e(protos)}" if protos else "")
                + (f" · {_e(clean_report_text(ssl_diag.get('detail')))}" if ssl_diag.get("detail") else "")
            )
            story.append(P(ssl_extra, small))

    # Postura de E-mail, Headers e Lookalikes
    story.append(P("Postura de E-mail, Cabeçalhos & Domínios Parecidos", h1))
    ep = email_posture_rows(doc)
    if ep:
        rows = [[P(_e(k), cell), P(_e(st), cell), P(_e(dt), cell)] for k, st, dt in ep]
        story.append(tbl(["Controle", "Status", "Detalhe"], rows, [42 * mm, 24 * mm, cw - 66 * mm]))
    saas = (doc.get("reputation") or {}).get("saas_footprint") or doc.get("saas_footprint") or []
    if saas:
        story.append(P("Ecossistema SaaS & Terceiros Detectados (Passivo)", h2))
        s_rows = [[P(_e(s.get("name")), cell), P(_e(s.get("category")), cell), P(_e(s.get("evidence")), cell)] for s in saas[:12]]
        story.append(tbl(["Serviço", "Categoria", "Evidência"], s_rows, [60 * mm, 54 * mm, cw - 114 * mm]))
    ti_rows = threat_intel_rows(doc)
    if ti_rows:
        story.append(P("Monitoramento de Ameaças & Vazamentos", h2))
        t_rows = [[P(_e(k), cell), P(_e(st), cell), P(_e(dt), cell)] for k, st, dt in ti_rows]
        story.append(tbl(["Sinal", "Resultado", "Detalhe"], t_rows, [48 * mm, 34 * mm, cw - 82 * mm]))
    if phase in ("b", "c"):
        headers = doc.get("http_headers") or []
        if headers:
            story.append(P("Cabeçalhos HTTP de Segurança", h2))
            rows = [
                [
                    P(_e(h.get("url")), cell_mono),
                    P(_e(h.get("status_code") or "-"), cell),
                    P(f"{len(h.get('present') or {})}/6", cell),
                    P(_e(", ".join(h.get("missing") or []) or "Nenhum ausente"), cell),
                ]
                for h in headers
            ]
            story.append(tbl(["URL", "HTTP", "Presentes", "Ausentes"], rows, [50 * mm, 14 * mm, 22 * mm, cw - 86 * mm]))
        lk = doc.get("lookalikes") or {}
        lk_domains = lk.get("domains") or []
        if lk_domains:
            story.append(P("Domínios Parecidos", h2))
            rows = [
                [
                    P(_e(d.get("domain")), cell_mono),
                    P(_e(", ".join((d.get("dns_a") or [])[:2]) or "-"), cell_mono),
                    P(_e(d.get("fuzzer") or "-"), cell),
                ]
                for d in lk_domains[:10]
            ]
            story.append(tbl(["Domínio", "DNS A", "Técnica"], rows, [56 * mm, 64 * mm, cw - 120 * mm]))
            if len(lk_domains) > 10:
                story.append(P(f"+{len(lk_domains) - 10} domínio(s) parecido(s) no JSON completo.", small))
        diff_rows = scan_diff_rows(doc)
        if diff_rows:
            story.append(P("Evolução desde o Scan Anterior", h2))
            d_rows = [[P(_e(k), cell), P(_e(v), cell)] for k, v in diff_rows]
            story.append(tbl(["Indicador", "Resultado"], d_rows, [68 * mm, cw - 68 * mm]))

    # Metodologia, Próximos Passos & Contato VIVA
    conclusion = doc.get("conclusion") or {}
    story.append(P("Próximos Passos & Serviços VIVA Security", h1))
    if conclusion.get("methodology"):
        story.append(P(_e(clean_report_text(conclusion.get("methodology"))), small))
    for step in conclusion.get("next_steps") or []:
        story.append(P(f"• {_e(step)}", body))
    for svc in conclusion.get("services") or []:
        story.append(P(f"<b>{_e(svc.get('name'))}:</b> {_e(svc.get('summary'))}", small))
    contacts = conclusion.get("contacts") or {}
    contact_line = " · ".join(part for part in (contacts.get("email"), contacts.get("phone"), contacts.get("site")) if part)
    if contact_line:
        story += [Spacer(1, 2 * mm), callout(f"<b>Contato VIVA Security:</b> {_e(contact_line)}", VIOLET)]

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pdf_doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=f"{product} — {domain}",
    )
    pdf_doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
