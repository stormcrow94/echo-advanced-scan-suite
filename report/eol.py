"""Detecção de software em fim de vida (EOL) a partir das tecnologias detectadas pelo httpx."""
from __future__ import annotations

import json
import os
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

# Limites mínimos suportados em produção (referência conservadora para detecção offline).
# Formato: produto normalizado -> (slug endoflife.date, mínimo_suportado_tuple, rótulo)
EOL_MIN_SUPPORTED: dict[str, tuple[str, tuple[int, ...], str]] = {
    "php": ("php", (8, 2), "PHP"),
    "nginx": ("nginx", (1, 26), "Nginx"),
    "wordpress": ("wordpress", (6, 5), "WordPress"),
    "jquery": ("jquery", (3, 0), "jQuery"),
    "bootstrap": ("bootstrap", (5, 0), "Bootstrap"),
    "nodejs": ("nodejs", (20, 0), "Node.js"),
    "node.js": ("nodejs", (20, 0), "Node.js"),
    "grafana": ("grafana", (10, 0), "Grafana"),
    "openssl": ("openssl", (3, 0), "OpenSSL"),
    "apache": ("apache", (2, 4, 58), "Apache HTTP Server"),
    "apache tomcat": ("tomcat", (9, 0), "Apache Tomcat"),
    "tomcat": ("tomcat", (9, 0), "Apache Tomcat"),
    "iis": ("iis", (10, 0), "Microsoft IIS"),
    "drupal": ("drupal", (10, 0), "Drupal"),
    "python": ("python", (3, 9), "Python"),
    "laravel": ("laravel", (10, 0), "Laravel"),
    "angular": ("angular", (17, 0), "Angular"),
    "react": ("react", (18, 0), "React"),
}

_TECH_VER_RE = re.compile(r"^([A-Za-z0-9 ._/-]+?):(\d+(?:\.\d+){0,2})")


def _parse_version(raw: str) -> tuple[int, ...] | None:
    parts = [p for p in raw.strip().split(".") if p.isdigit()]
    if not parts:
        return None
    return tuple(int(p) for p in parts)


def _pad_cmp(ver: tuple[int, ...], target: tuple[int, ...]) -> bool:
    """Retorna True se ver < target (comparando pelos componentes disponíveis)."""
    size = min(len(ver), len(target))
    if size == 0:
        return False
    return ver[:size] < target[:size]


def _lookup_online_eol(slug: str, ver: tuple[int, ...], cache_dir: Path | None) -> str | None:
    """Consulta opcionalmente o catálogo público endoflife.date com cache local de 7 dias."""
    if os.environ.get("ECHO_RAIOX_OFFLINE") == "1" or cache_dir is None:
        return None
    cache_file = Path(cache_dir) / "catalog" / f"eol-{slug}.json"
    cycles = None
    try:
        if cache_file.is_file():
            data = json.loads(cache_file.read_text(encoding="utf-8"))
            fetched = datetime.fromisoformat(str(data.get("fetched_at") or ""))
            if fetched.tzinfo is None:
                fetched = fetched.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - fetched).total_seconds() <= 7 * 86400:
                cycles = data.get("cycles")
    except Exception:
        cycles = None
    if cycles is None:
        try:
            req = urllib.request.Request(
                f"https://endoflife.date/api/{slug}.json",
                headers={"Accept": "application/json", "User-Agent": "ECHO-EOL-Check/2.0"},
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                if resp.status == 200:
                    cycles = json.loads(resp.read().decode("utf-8", "replace"))
                    cache_file.parent.mkdir(parents=True, exist_ok=True)
                    cache_file.write_text(
                        json.dumps({"fetched_at": datetime.now(timezone.utc).isoformat(), "cycles": cycles}),
                        encoding="utf-8",
                    )
        except Exception:
            cycles = None
    if not isinstance(cycles, list):
        return None
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    ver_str = ".".join(str(x) for x in ver)
    for row in cycles:
        if not isinstance(row, dict):
            continue
        cyc = str(row.get("cycle") or "")
        if cyc and (ver_str == cyc or ver_str.startswith(cyc + ".")):
            eol = row.get("eol")
            if eol is True or (isinstance(eol, str) and eol and eol < today):
                return str(eol)
    return None


def detect_eol_findings(web_assets: list[dict], lang: str = "pt-BR", cache_dir: Path | None = None) -> list[dict]:
    """Gera achados estruturados para versões EOL detectadas em serviços web."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for asset in web_assets or []:
        url = str(asset.get("url") or "")
        for tech in asset.get("technologies") or []:
            m = _TECH_VER_RE.match(str(tech).strip())
            if not m:
                continue
            raw_name, raw_ver = m.group(1).strip().lower(), m.group(2).strip()
            spec = EOL_MIN_SUPPORTED.get(raw_name)
            if not spec:
                continue
            slug, min_ver, label = spec
            parsed = _parse_version(raw_ver)
            if not parsed:
                continue
            is_eol = _pad_cmp(parsed, min_ver)
            eol_date = _lookup_online_eol(slug, parsed, cache_dir) if not is_eol else None
            if not is_eol and not eol_date:
                continue
            key = (urlsplit(url).netloc or url, f"{slug}:{raw_ver}")
            if key in seen:
                continue
            seen.add(key)
            min_str = ".".join(str(x) for x in min_ver)
            if lang == "en":
                name = f"End-of-Life software detected: {label} {raw_ver}"
                desc = f"{label} {raw_ver} is below the actively supported baseline ({min_str}+) and no longer receives security patches."
                rem = f"Upgrade {label} to a supported release ({min_str}+) and validate application compatibility."
            else:
                name = f"Software em fim de vida útil (EOL): {label} {raw_ver}"
                desc = (
                    f"O componente {label} {raw_ver} está abaixo da linha mínima suportada ({min_str}+) "
                    "e não recebe mais correções de segurança."
                )
                rem = f"Atualizar {label} para versão suportada ({min_str}+) e validar dependências."
            findings.append({
                "id": f"echo-eol-{slug}",
                "source": "eol",
                "severity": "medium",
                "name": name,
                "target": url,
                "description": desc,
                "remediation": rem,
                "references": [],
                "tags": ["eol", "compliance"],
                "evidence": [f"{label}:{raw_ver}" + (f" (EOL {eol_date})" if eol_date else f" (< {min_str})")],
                "timestamp": None,
            })
    return findings
