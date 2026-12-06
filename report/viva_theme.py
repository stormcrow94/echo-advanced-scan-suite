"""Identidade visual da VIVA Security para PDF e HTML do ECHO."""
from __future__ import annotations

import os
from pathlib import Path

NAVY = "#030d48"
VIOLET = "#5808fd"
BLUE = "#0f5af1"
MAGENTA = "#9601f8"
FONT_HEADING = "Montserrat"
FONT_BODY = "Open Sans"

REPO_ROOT = Path(__file__).resolve().parent.parent


def font_dirs() -> list[Path]:
    found = []
    for candidate in (REPO_ROOT / "assets" / "fonts", Path("/app/assets/fonts")):
        if candidate.is_dir() and candidate not in found:
            found.append(candidate)
    return found


def font_file(name: str) -> str | None:
    for folder in font_dirs():
        path = folder / name
        if path.is_file() and os.access(path, os.R_OK):
            return str(path)
    return None
