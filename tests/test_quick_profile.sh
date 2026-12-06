#!/usr/bin/env bash
# O perfil quick não dispara crawling, portas, nuclei, nikto, ZAP nem as outras etapas lentas.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() { printf 'FALHOU: %s\n' "$*" >&2; exit 1; }

modules_of() {
    printf '%s\n' "$1" | sed -n 's/^  Módulos:[[:space:]]*//p'
}

out="$(./recon.sh -d example.com -p quick --dry-run --no-banner)"
printf '%s\n' "$out" | grep -q 'Perfil:     quick' || fail "perfil quick não apareceu"
printf '%s\n' "$out" | grep -q 'orçamento: 5 min' || fail "o quick deveria nascer com 5 minutos"
printf '%s\n' "$out" | grep -q 'Raio-X:     quick' || fail "fase A não resolvida"
mods="$(modules_of "$out")"
[[ "$mods" == *"raiox"* ]] || fail "módulo raiox ausente: $mods"
for bad in subdomains dns ports web tls urls crawl js nuclei nikto zap; do
    if [[ " $mods " == *" $bad "* ]]; then
        fail "perfil quick disparou ${bad} (${mods})"
    fi
done

out_std="$(./recon.sh -d example.com --dry-run --no-banner)"
printf '%s\n' "$out_std" | grep -q 'Perfil:     standard' || fail "standard deixou de ser o padrão"
printf '%s\n' "$out_std" | grep -q 'Raio-X:     initial' || fail "standard deveria gerar a fase B"
printf '%s\n' "$out_std" | grep -q 'orçamento: 60 min' || fail "orçamento do standard mudou"

out_deep="$(./recon.sh -d example.com -p deep --dry-run --no-banner)"
printf '%s\n' "$out_deep" | grep -q 'Raio-X:     full' || fail "deep deveria gerar a fase C"

out_pre="$(./recon.sh -d example.com -p presales --dry-run --no-banner)"
printf '%s\n' "$out_pre" | grep -q 'Perfil:     presales' || fail "perfil presales não apareceu"
printf '%s\n' "$out_pre" | grep -q 'Raio-X:     initial' || fail "presales deveria gerar a fase B"
printf '%s\n' "$out_pre" | grep -q 'orçamento: 10 min' || fail "orçamento padrão do presales mudou"
printf '%s\n' "$out_pre" | grep -q 'portas: 21,22,25,80,443' || fail "portas críticas ausentes no presales"
mods_pre="$(modules_of "$out_pre")"
for bad in urls crawl js nikto zap; do
    if [[ " $mods_pre " == *" $bad "* ]]; then
        fail "perfil presales disparou ${bad} (${mods_pre})"
    fi
done

out_min="$(./recon.sh -d example.com -p quick --max-minutes 2 --dry-run --no-banner)"
printf '%s\n' "$out_min" | grep -q 'orçamento: 2 min' || fail "--max-minutes não sobrescreveu o padrão do quick"

out_alias="$(./recon.sh -d example.com --report initial --dry-run --no-banner)"
printf '%s\n' "$out_alias" | grep -q 'Raio-X:     initial' || fail "--report initial não selecionou a fase B"

python3 - << 'PY'
import pathlib
import sys
for name in ("README.md", "README.pt-BR.md"):
    text = pathlib.Path(name).read_text(encoding="utf-8")
    quick = text.find("| `quick`")
    passive = text.find("| `passive`")
    if quick < 0 or passive < 0 or quick > passive:
        sys.exit(f"{name}: quick precisa aparecer antes de passive")
PY

echo "ok"
