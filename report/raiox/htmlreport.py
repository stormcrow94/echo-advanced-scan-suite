"""HTML do Raio-X com as cores e as fontes da VIVA."""
from __future__ import annotations

from html import escape

from viva_theme import BLUE, FONT_BODY, FONT_HEADING, MAGENTA, NAVY, VIOLET


def render_html(doc: dict) -> str:
    domain = escape(str(doc.get("domain") or ""))
    phase = escape(str(doc.get("phase") or ""))
    status = escape(str(doc.get("status") or ""))
    product = escape(str(doc.get("product") or ""))
    generated = escape(str(doc.get("generated_at") or ""))
    indicator = ((doc.get("post_quantum") or {}).get("indicator")) or "sem leitura"
    badge = {"ready": "pronto", "partial": "parcial", "not_ready": "não pronto"}.get(indicator, escape(str(indicator)))
    modules = doc.get("modules") or {}
    chips = "".join(
        f'<li><span>{escape(name)}</span> <strong>{escape(str(state))}</strong></li>'
        for name, state in modules.items()
    )
    pq = doc.get("post_quantum") or {}
    explanation = escape(str(pq.get("explanation") or ""))
    recs = "".join(f"<li>{escape(str(item))}</li>" for item in (pq.get("recommendations") or []))
    conclusion = doc.get("conclusion") or {}
    steps = "".join(f"<li>{escape(str(item))}</li>" for item in (conclusion.get("next_steps") or []))
    services = "".join(
        f'<li><a href="{escape(str(item.get("url") or ""))}">{escape(str(item.get("name") or ""))}</a>'
        f' — {escape(str(item.get("summary") or ""))}</li>'
        for item in (conclusion.get("services") or [])
    )
    contacts = conclusion.get("contacts") or {}
    contact = escape(
        " · ".join(
            part for part in (contacts.get("email"), contacts.get("phone"), contacts.get("site")) if part
        )
    )
    preview = doc.get("findings_preview") or {}
    hidden = escape(str(preview.get("hidden_label") or ""))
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
body {{ margin: 0; background: #f4f6fb; color: var(--navy); font-family: "{FONT_BODY}", sans-serif; }}
header {{ background: var(--navy); color: #fff; padding: 32px 8vw 28px; }}
header p {{
  font-family: "{FONT_HEADING}", sans-serif; letter-spacing: .08em;
  text-transform: uppercase; color: var(--blue); margin: 0 0 8px;
}}
h1, h2 {{ font-family: "{FONT_HEADING}", sans-serif; }}
h1 {{ margin: 0; font-size: 32px; }}
main {{ padding: 28px 8vw 64px; }}
.badge {{ display: inline-block; background: var(--violet); color: #fff; padding: 6px 12px; border-radius: 999px; }}
a {{ color: var(--magenta); }}
ul.mods {{ list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 8px; }}
ul.mods li {{ background: #fff; border-left: 4px solid var(--blue); padding: 8px 12px; }}
</style>
</head>
<body>
<header>
<p>{product}</p>
<h1>Fase {phase.upper()} · {domain}</h1>
<p>status {status} · {generated}</p>
</header>
<main>
<p class="badge">Pós-quântico: {badge}</p>
<h2>Módulos</h2>
<ul class="mods">{chips}</ul>
<h2>Por que a troca de chaves importa</h2>
<p>{explanation}</p>
<ul>{recs}</ul>
<h2>Próximos passos</h2>
<ul>{steps}</ul>
<h2>Serviços VIVA</h2>
<ul>{services}</ul>
<p>{contact}</p>
<p>{hidden}</p>
</main>
</body>
</html>
"""
