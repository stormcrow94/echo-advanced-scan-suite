"""HTML do Raio-X com as cores e as fontes da VIVA, espelhando o JSON para pré-venda."""
from __future__ import annotations

from html import escape

from viva_theme import BLUE, FONT_BODY, FONT_HEADING, MAGENTA, NAVY, VIOLET

from raiox.view import (
    apex_posture_rows,
    app_title_label,
    build_kpis,
    clean_report_text,
    email_posture_rows,
    host_sources_label,
    module_label,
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


def _e(value) -> str:
    return escape(str("" if value is None else value))


def _table(headers: list[str], rows: list[list[str]], empty_msg: str = "Sem registros nesta etapa.") -> str:
    if not rows:
        return f'<p class="muted">{_e(empty_msg)}</p>'
    ths = "".join(f"<th>{_e(h)}</th>" for h in headers)
    trs = "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return f'<div class="table-wrap"><table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table></div>'


def _surface_section(doc: dict, phase: str) -> str:
    surf = doc.get("attack_surface") or {}
    subs = surf.get("subdomains") or []
    parts = ["<h2>Superfície de Ataque &amp; Exposição</h2>"]

    if phase == "a":
        probe = doc.get("target_probe") or {}
        if probe:
            parts.append(
                f'<p><strong>Probe HTTP no apex:</strong> <code>{_e(probe.get("url"))}</code> '
                f'&rarr; HTTP <strong>{_e(probe.get("status_code") or "-")}</strong> '
                f'<span class="muted">({_e(probe.get("detail"))})</span></p>'
            )
        idb = doc.get("internetdb") or []
        idb_rows = [
            [
                f'<code>{_e(r.get("ip"))}</code>',
                _e(r.get("status")),
                _e(", ".join(str(p) for p in (r.get("ports") or [])) or "-"),
                _e(", ".join(r.get("vulns") or []) or "-"),
                _e(", ".join((r.get("hostnames") or [])[:3]) or "-"),
            ]
            for r in idb[:15]
        ]
        parts.append("<h3>Portas e CVEs Passivos</h3>")
        parts.append(_table(["IP", "Status", "Portas", "CVEs", "Hostnames"], idb_rows))
        if doc.get("internetdb_detail"):
            parts.append(f'<p class="muted">{_e(clean_report_text(doc.get("internetdb_detail")))}</p>')
        apex_rows = [[_e(k), _e(v)] for k, v in apex_posture_rows(doc)]
        if apex_rows:
            parts.append("<h3>Postura Web &amp; Cabeçalhos (Domínio Principal)</h3>")
            parts.append(_table(["Controle", "Resultado"], apex_rows))
        dangling = surf.get("dangling_cnames") or []
        if dangling:
            d_rows = [[f'<code>{_e(d.get("host"))}</code>', f'<code>{_e(d.get("cname"))}</code>', _e(d.get("provider"))] for d in dangling]
            parts.append("<h3>Subdomínios com CNAME Órfão (Risco de Takeover)</h3>")
            parts.append(_table(["Subdomínio", "Alvo CNAME", "Provedor"], d_rows))
        cve_items = (doc.get("cve_intel") or {}).get("items") or []
        if cve_items:
            c_rows = [
                [
                    f'<code>{_e(c.get("cve"))}</code>',
                    "<strong>SIM</strong>" if c.get("kev") else "Não",
                    f'{round((c.get("epss") or 0) * 100, 2)}%' if c.get("epss") is not None else "-",
                    "Ransomware conhecido" if c.get("ransomware_use") else "-",
                ]
                for c in cve_items[:15]
            ]
            parts.append("<h3>Priorização de CVEs (Exploração Ativa &amp; Probabilidade)</h3>")
            parts.append(_table(["CVE", "Exploração Ativa", "Prob. 30 dias", "Observação"], c_rows))
    else:
        apps = doc.get("applications") or []
        app_rows = [
            [
                f'<code>{_e(a.get("url"))}</code>',
                _e(a.get("status_code") or "-"),
                _e(app_title_label(a)),
                _e(", ".join((a.get("technologies") or [])[:6]) or "-"),
            ]
            for a in apps[:15]
        ]
        parts.append("<h3>Aplicações Web Ativas</h3>")
        parts.append(_table(["URL", "HTTP", "Título", "Tecnologias"], app_rows, "Nenhuma aplicação web ativa detectada."))
        if len(apps) > 15:
            parts.append(f'<p class="muted">Exibindo 15 de {len(apps)} aplicações.</p>')

    sub_rows = [
        [
            f'<code>{_e(s.get("host"))}</code>',
            _e(", ".join((s.get("ips") or [])[:4]) or "-"),
            _e(host_sources_label(s.get("sources"))),
        ]
        for s in subs[:12]
    ]
    parts.append("<h3>Amostra de Subdomínios Descobertos</h3>")
    parts.append(_table(["Host", "IPs", "Fontes"], sub_rows, "Nenhum subdomínio registrado."))
    if len(subs) > 12:
        parts.append(f'<p class="muted">+{len(subs) - 12} subdomínio(s) adicionais no JSON completo.</p>')
    return "\n".join(parts)


def _findings_section(doc: dict, phase: str) -> str:
    if phase == "a":
        return (
            "<h2>Achados &amp; Vulnerabilidades</h2>"
            '<div class="cta-box"><strong>Prévia não intrusiva (Fase A):</strong> o perfil <em>quick</em> não '
            "executa varredura ativa de portas nem testes de vulnerabilidades. Agende o <strong>Relatório Inicial (Fase B)</strong> ou "
            "uma <strong>demo da VIVA</strong> para mapear portas, tecnologias, vulnerabilidades e evidências reais.</div>"
        )
    if phase == "b":
        prev = doc.get("findings_preview") or {}
        vis = prev.get("visible") or []
        rows = [
            [
                f'<span class="sev sev-{_e((f.get("severity") or "").lower())}">{_e(sev_label(f.get("severity")))}</span>',
                _e(f.get("name") or f.get("id")),
                f'<code>{_e(f.get("target"))}</code>',
                _e((f.get("evidence") or ["-"])[0]),
                _e((f.get("remediation") or "-")[:140]),
            ]
            for f in vis
        ]
        hidden = prev.get("hidden_label") or ""
        cta = (
            f'<div class="cta-box"><strong>{_e(hidden)}</strong> — Solicite a avaliação completa ou uma '
            "demonstração com o time da VIVA Security para desbloquear todos os achados, evidências e plano de ação.</div>"
            if hidden
            else ""
        )
        return (
            "<h2>Prévia de Achados</h2>"
            + _table(["Severidade", "Achado", "Alvo", "Evidência", "Recomendação"], rows, "Nenhum achado registrado.")
            + cta
        )

    findings = doc.get("findings") or []
    rows = [
        [
            f'<span class="sev sev-{_e((f.get("severity") or "").lower())}">{_e(sev_label(f.get("severity")))}</span>',
            _e(source_label(f.get("source"))),
            _e(f.get("name") or f.get("id")),
            f'<code>{_e(f.get("target"))}</code>',
        ]
        for f in findings[:25]
    ]
    extra = f'<p class="muted">Exibindo 25 de {len(findings)} achados (export completo no JSON / LUCID).</p>' if len(findings) > 25 else ""
    return "<h2>Achados Consolidados (Fase C / LUCID)</h2>" + _table(["Severidade", "Origem", "Achado", "Alvo"], rows) + extra


def _credentials_section(doc: dict, phase: str) -> str:
    cred = doc.get("credentials") or {}
    mentions = cred.get("mentions") or {}
    parts = ["<h2>Credenciais Vazadas</h2>"]
    parts.append(f"<p>{_e(clean_report_text(cred.get('summary') or cred.get('detail') or 'Não consultado.'))}</p>")
    if mentions.get("total") is not None:
        parts.append(
            f'<p class="muted"><strong>{_e(mentions.get("total"))}</strong> {_e(mentions.get("label") or "menções")}: '
            f'{_e(mentions.get("detail") or "")}</p>'
        )
    if phase == "a":
        parts.append(
            '<div class="cta-box">Na Fase A exibimos apenas os totais. Nas fases completas liberamos '
            "as bases datadas, senhas mascaradas e triagem automática de executivos (VIPs).</div>"
        )
        return "\n".join(parts)

    recent = cred.get("recent") or []
    rows = [
        [
            f'<code>{_e(item.get("email"))}</code>',
            _e(item.get("database_name") or "-"),
            f'<code>{_e(item.get("password_masked") or "-")}</code>',
            _e(item.get("breach_date") or "Desconhecida"),
            _e({"publication": "Divulgação", "breach": "Vazamento"}.get(item.get("date_kind"), "-")),
        ]
        for item in recent
    ]
    parts.append(_table(["E-mail", "Base", "Senha mascarada", "Data", "Tipo"], rows, "Nenhum vazamento recente listado."))
    if cred.get("date_note"):
        parts.append(f'<p class="muted">{_e(cred.get("date_note"))}</p>')
    if phase == "c":
        vips = cred.get("vips") or []
        tc = triage_counts(cred)
        parts.append(
            f'<p><strong>Triagem:</strong> {len(vips)} VIP(s) identificados · '
            f'Prioridades: Alta={tc["alta"]}, Média={tc["media"]}, Baixa={tc["baixa"]}.</p>'
        )
    return "\n".join(parts)


def _pqc_and_tls_section(doc: dict, phase: str) -> str:
    pq = doc.get("post_quantum") or {}
    badge = pq_label(pq.get("indicator"))
    rows = [
        [f"<code>{_e(t)}</code>", _e(k), _e(t13), f"<code>{_e(grp)}</code>", _e(cert), _e(st)]
        for t, k, t13, grp, cert, st in pqc_rows(doc)
    ]
    parts = [
        "<h2>TLS &amp; Prontidão Pós-Quântica</h2>",
        f'<p><span class="badge">Pós-quântico: {_e(badge)}</span> '
        f'<span class="muted">Referência: <a href="{_e(pq.get("reference_url") or "#")}">'
        f'{_e(pq.get("reference") or "NIST FIPS 203")}</a></span></p>',
        f"<p>{_e(pq.get('explanation') or '')}</p>",
        _table(["Host:Porta", "Tipo", "TLS 1.3", "Grupo / KEX", "Certificado", "Pós-quântico"], rows),
    ]
    if phase in ("b", "c"):
        sd = doc.get("ssl_diagnosis") or {}
        ssl_diag = sd.get("assessment") or sd.get("ssllabs") or {}
        if ssl_diag:
            protos = ", ".join(ssl_diag.get("protocols") or [])
            parts.append(
                f'<p class="muted"><strong>Diagnóstico SSL/TLS:</strong> status={_e(ssl_diag.get("status"))} '
                f'{("· nota <strong>" + _e(ssl_diag.get("grade")) + "</strong>") if ssl_diag.get("grade") else ""} '
                f'{("· protocolos: " + _e(protos)) if protos else ""} '
                f'{("· " + _e(clean_report_text(ssl_diag.get("detail")))) if ssl_diag.get("detail") else ""}</p>'
            )
    recs = "".join(f"<li>{_e(item)}</li>" for item in (pq.get("recommendations") or []))
    if recs:
        parts.append(f"<ul>{recs}</ul>")
    return "\n".join(parts)


def _email_headers_lookalikes_section(doc: dict, phase: str) -> str:
    parts = ["<h2>Postura de E-mail, Cabeçalhos &amp; Domínios Parecidos</h2>"]
    posture = [[_e(k), f"<strong>{_e(st)}</strong>", _e(dt)] for k, st, dt in email_posture_rows(doc)]
    parts.append("<h3>Autenticação de E-mail &amp; Reputação</h3>")
    parts.append(_table(["Controle", "Status", "Detalhe"], posture))

    saas = (doc.get("reputation") or {}).get("saas_footprint") or doc.get("saas_footprint") or []
    if saas:
        s_rows = [[_e(item.get("name")), _e(item.get("category")), _e(item.get("evidence"))] for item in saas[:15]]
        parts.append("<h3>Ecossistema SaaS &amp; Terceiros Detectados (Passivo)</h3>")
        parts.append(_table(["Serviço / Plataforma", "Categoria", "Evidência"], s_rows))
    ti_rows = [[_e(k), f"<strong>{_e(st)}</strong>", _e(dt)] for k, st, dt in threat_intel_rows(doc)]
    if ti_rows:
        parts.append("<h3>Monitoramento de Ameaças &amp; Vazamentos</h3>")
        parts.append(_table(["Sinal", "Resultado", "Detalhe"], ti_rows))
    if phase in ("b", "c"):
        headers = doc.get("http_headers") or []
        h_rows = [
            [
                f'<code>{_e(h.get("url"))}</code>',
                _e(h.get("status_code") or "-"),
                f"{len(h.get('present') or {})}/6",
                _e(", ".join(h.get("missing") or []) or "Nenhum ausente"),
            ]
            for h in headers
        ]
        parts.append("<h3>Cabeçalhos HTTP de Segurança</h3>")
        parts.append(_table(["URL", "HTTP", "Presentes", "Ausentes"], h_rows))

        lk = doc.get("lookalikes") or {}
        lk_domains = lk.get("domains") or []
        lk_rows = [
            [f'<code>{_e(d.get("domain"))}</code>', _e(", ".join((d.get("dns_a") or [])[:3]) or "-"), _e(d.get("fuzzer") or "-")]
            for d in lk_domains[:12]
        ]
        parts.append("<h3>Domínios Parecidos</h3>")
        lk_empty = clean_report_text(lk.get("detail")) or "Nenhum domínio parecido ativo."
        parts.append(_table(["Domínio", "DNS A", "Técnica"], lk_rows, lk_empty))
        if len(lk_domains) > 12:
            parts.append(f'<p class="muted">+{len(lk_domains) - 12} domínio(s) parecido(s) no JSON completo.</p>')
        diff_rows = [[_e(k), f"<strong>{_e(v)}</strong>"] for k, v in scan_diff_rows(doc)]
        if diff_rows:
            parts.append("<h3>Evolução desde o Scan Anterior</h3>")
            parts.append(_table(["Indicador", "Contagem / Referência"], diff_rows))
    return "\n".join(parts)


def _nemesiis_section(doc: dict) -> str:
    nv = nemesiis_view(doc)
    if not nv:
        return ""
    badge = f'<span class="sev sev-{_e(nv["severity"])}">{_e(nv["status_label"])}</span>'
    parts = [f'<h2>Alerta {_e(nv["name"])} ({_e(nv["cve"])})</h2>']
    if nv["status"] in ("confirmed", "potential"):
        parts.append(
            f'<div class="cta-box">{badge} <strong>{_e(nv["summary"])}</strong><br>'
            f'<span class="muted">{_e(nv["limitation_note"])}</span><br>'
            f'<strong>Próximo passo:</strong> {_e(nv["recommendation"])}</div>'
        )
        if nv["targets"]:
            t_rows = [[f'<code>{_e(t)}</code>', _e(c), _e(s)] for t, c, s in nv["targets"]]
            parts.append(_table(["Ativo", "Confiança", "Indícios externos"], t_rows))
    elif nv["status"] == "inconclusive_waf":
        waf_list = ", ".join(f"<code>{_e(h)}</code>" for h in nv["waf_hosts"])
        parts.append(
            f'<div class="cta-box">{badge} <strong>{_e(nv["summary"])}</strong>'
            + (f"<br>Hosts protegidos por WAF/CDN: {waf_list}" if waf_list else "")
            + f'<br><span class="muted">{_e(nv["limitation_note"])}</span></div>'
        )
    else:
        parts.append(f'<p class="muted">{badge} {_e(nv["summary"])}</p>')
    return "\n".join(parts)


def render_html(doc: dict) -> str:
    domain = _e(doc.get("domain") or "")
    phase_raw = str(doc.get("phase") or "").lower()
    phase_title = _e(phase_label(phase_raw))
    status = _e(doc.get("status") or "")
    product = _e(doc.get("product") or "")
    generated = _e(doc.get("generated_at") or "")
    indicator = ((doc.get("post_quantum") or {}).get("indicator")) or ""
    badge = _e(pq_label(indicator))

    kpis = "".join(
        f'<div class="kpi"><div class="kpi-val">{_e(val)}</div><div class="kpi-lbl">{_e(lbl)}</div></div>'
        for lbl, val in build_kpis(doc)
    )
    exp = doc.get("exposure_score") or {}
    score_html = ""
    if exp and exp.get("score") is not None:
        risks_li = "".join(
            f'<li><span class="sev sev-{_e(r.get("severity"))}">{_e(sev_label(r.get("severity")))}</span> {_e(r.get("title"))}</li>'
            for r in (exp.get("top_risks") or [])
        )
        score_html = (
            f'<section class="cta-box"><strong>Índice de Postura Externa:</strong> '
            f'<span class="badge">{_e(exp.get("score"))}/100 · Nota {_e(exp.get("grade"))}</span> '
            f'<span class="muted">(risco {_e(exp.get("risk_level"))})</span>'
            + (f"<ul>{risks_li}</ul>" if risks_li else "")
            + "</section>"
        )
    modules = doc.get("modules") or {}
    chips = "".join(
        f'<li><span>{_e(module_label(name))}</span> <strong>{_e(state)}</strong></li>'
        for name, state in modules.items()
    )
    conclusion = doc.get("conclusion") or {}
    methodology = _e(clean_report_text(conclusion.get("methodology") or ""))
    steps = "".join(f"<li>{_e(item)}</li>" for item in (conclusion.get("next_steps") or []))
    services = "".join(
        f'<li><a href="{_e(item.get("url") or "")}">{_e(item.get("name") or "")}</a>'
        f' — {_e(item.get("summary") or "")}</li>'
        for item in (conclusion.get("services") or [])
    )
    contacts = conclusion.get("contacts") or {}
    contact = _e(" · ".join(part for part in (contacts.get("email"), contacts.get("phone"), contacts.get("site")) if part))

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>{product} — {domain}</title>
<style>
:root {{
  --navy: {NAVY};
  --violet: {VIOLET};
  --blue: {BLUE};
  --magenta: {MAGENTA};
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #f4f6fb; color: var(--navy); font-family: "{FONT_BODY}", sans-serif; line-height: 1.5; }}
header {{ background: var(--navy); color: #fff; padding: 32px 7vw 28px; border-bottom: 4px solid var(--magenta); }}
header .eyebrow {{
  font-family: "{FONT_HEADING}", sans-serif; letter-spacing: .08em; font-size: 12px;
  text-transform: uppercase; color: var(--blue); margin: 0 0 8px; font-weight: 700;
}}
h1, h2, h3 {{ font-family: "{FONT_HEADING}", sans-serif; }}
h1 {{ margin: 0; font-size: 28px; }}
h2 {{ margin: 28px 0 12px; font-size: 19px; border-left: 4px solid var(--violet); padding-left: 10px; }}
h3 {{ margin: 18px 0 8px; font-size: 14px; color: #2b3564; }}
main {{ padding: 24px 7vw 60px; max-width: 1180px; margin: 0 auto; }}
.meta {{ color: #c7d2fe; font-size: 13px; margin: 8px 0 0; }}
.badge {{
  display: inline-block; background: var(--violet); color: #fff; padding: 5px 12px;
  border-radius: 999px; font-size: 13px; font-weight: 700;
}}
.kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 16px 0 22px; }}
.kpi {{
  background: #fff; border-radius: 8px; padding: 14px 16px; border-top: 3px solid var(--blue);
  box-shadow: 0 1px 4px rgba(3,13,72,.06);
}}
.kpi-val {{ font-family: "{FONT_HEADING}", sans-serif; font-size: 22px; font-weight: 700; color: var(--navy); }}
.kpi-lbl {{ font-size: 12px; color: #5b6577; margin-top: 2px; }}
.table-wrap {{ overflow-x: auto; background: #fff; border-radius: 8px; box-shadow: 0 1px 4px rgba(3,13,72,.06); margin: 10px 0 14px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th {{ background: var(--navy); color: #fff; text-align: left; padding: 9px 10px; font-weight: 600; }}
td {{ padding: 8px 10px; border-bottom: 1px solid #e6ebf5; vertical-align: top; word-break: break-word; }}
tr:nth-child(even) td {{ background: #f8faff; }}
code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #eef2ff;
  padding: 1px 4px; border-radius: 4px;
}}
.muted {{ color: #5b6577; font-size: 13px; }}
.cta-box {{ background: #efe9ff; border-left: 4px solid var(--magenta); padding: 12px 16px; border-radius: 6px; margin: 12px 0; }}
.sev {{
  display: inline-block; padding: 2px 8px; border-radius: 4px; color: #fff;
  font-size: 11px; font-weight: 700; text-transform: uppercase;
}}
.sev-critical {{ background: #7b1fa2; }} .sev-high {{ background: #d32f2f; }} .sev-medium {{ background: #f57c00; }}
.sev-low {{ background: #fbc02d; color: #222; }} .sev-info {{ background: #1e88e5; }} .sev-unknown {{ background: #757575; }}
a {{ color: var(--magenta); font-weight: 600; }}
ul.mods {{ list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 8px; }}
ul.mods li {{ background: #fff; border-left: 4px solid var(--blue); padding: 7px 12px; font-size: 13px; border-radius: 4px; }}
footer {{ margin-top: 32px; padding-top: 16px; border-top: 1px solid #dbe2f0; font-size: 13px; }}
</style>
</head>
<body>
<header>
<p class="eyebrow">{product}</p>
<h1>{domain} · {phase_title}</h1>
<p class="meta">Status: {status} · Gerado em: {generated} · Pós-quântico: {badge}</p>
</header>
<main>
<section class="kpis">{kpis}</section>
{score_html}
{_nemesiis_section(doc)}
<h2>Módulos Executados</h2>
<ul class="mods">{chips}</ul>
{_surface_section(doc, phase_raw)}
{_findings_section(doc, phase_raw)}
{_credentials_section(doc, phase_raw)}
{_pqc_and_tls_section(doc, phase_raw)}
{_email_headers_lookalikes_section(doc, phase_raw)}
<h2>Metodologia &amp; Próximos Passos</h2>
<p class="muted">{methodology}</p>
<ul>{steps}</ul>
<h2>Como a VIVA Security Pode Apoiar</h2>
<ul>{services}</ul>
<footer><strong>Contato VIVA Security:</strong> {contact}</footer>
</main>
</body>
</html>
"""
