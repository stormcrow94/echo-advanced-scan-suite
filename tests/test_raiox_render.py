#!/usr/bin/env python3
"""Renderização HTML e PDF do Raio-X nas fases A, B e C usando os exemplos versionados."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "report"))

from i18n import STRINGS  # noqa: E402
from raiox.htmlreport import render_html  # noqa: E402
from raiox.pdfreport import render_raiox_pdf  # noqa: E402

FORBIDDEN_TOOL_NAMES = (
    "subfinder", "findomain", "crt.sh", "dnsx", "naabu", "httpx", "tlsx",
    "waymore", "katana", "nuclei", "nikto", "dehashed", "internetdb",
    "shodan", "dnstwist", "ssl labs", "have i been pwned", "data-wells",
    "safe browsing", "urlhaus", "virustotal", "abuseipdb", "zap",
)


class RaioxRenderTest(unittest.TestCase):
    def test_reports_do_not_mention_tool_names(self):
        import re

        catalog = json.loads((ROOT / "report" / "viva_catalog.json").read_text(encoding="utf-8"))
        for phase, text in (catalog.get("methodology") or {}).items():
            for tool in FORBIDDEN_TOOL_NAMES:
                self.assertNotRegex(text, rf"\b{re.escape(tool)}\b", f"ferramenta {tool} na metodologia fase {phase}")
        for lang, table in STRINGS.items():
            for key, text in table.items():
                for tool in FORBIDDEN_TOOL_NAMES:
                    self.assertNotRegex(text, rf"\b{re.escape(tool)}\b", f"ferramenta {tool} em i18n[{lang}][{key}]")

    def test_render_html_and_pdf_for_all_phases(self):
        catalog = json.loads((ROOT / "report" / "viva_catalog.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            for phase in ("a", "b", "c"):
                doc = json.loads(
                    (ROOT / "docs" / "examples" / f"raio-x-fase-{phase}.example.json").read_text(encoding="utf-8")
                )
                doc.setdefault("conclusion", {})["methodology"] = catalog["methodology"][phase]
                html = render_html(doc)
                for token in ("#030d48", "#5808fd", "#0f5af1", "#9601f8", "Montserrat", "Open Sans", doc["domain"]):
                    self.assertIn(token, html, f"token {token} ausente na fase {phase}")
                for tool in FORBIDDEN_TOOL_NAMES:
                    import re
                    self.assertNotRegex(html, rf"\b{re.escape(tool)}\b", f"ferramenta {tool} no HTML fase {phase}")
                self.assertIn("Credenciais Vazadas", html)
                self.assertIn("Prontidão Pós-Quântica", html)
                if phase == "b":
                    self.assertIn("achados ocultos", html)
                if phase == "c":
                    self.assertIn("Triagem:", html)

                pdf = Path(tmp) / f"raio-x-{phase}.pdf"
                render_raiox_pdf(doc, pdf)
                data = pdf.read_bytes()
                self.assertTrue(data.startswith(b"%PDF"), f"PDF inválido na fase {phase}")
                self.assertGreater(len(data), 3000, f"PDF muito curto na fase {phase}")


if __name__ == "__main__":
    unittest.main()
