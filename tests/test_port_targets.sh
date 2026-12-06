#!/usr/bin/env bash
# Gera a lista de alvos do naabu e cobre o caso vazio, sem varredura real.
# IPs só da RFC 5737 / documentação (192.0.2.0/24 e 2001:db8::/32).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/port_targets.sh
source "$ROOT/scripts/port_targets.sh"

command -v jq >/dev/null 2>&1 || { echo "jq ausente" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 ausente" >&2; exit 1; }

fail() { printf 'FALHOU: %s\n' "$*" >&2; exit 1; }

assert_same() {
    local got="$1" expected="$2" label="$3"
    if ! diff -u "$expected" "$got"; then
        fail "$label"
    fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# --- JSON sujo: esquema, CR, curinga, IP inválido, duplicata ---
python3 - "$TMP/dns.json" <<'PY'
import json, sys
path = sys.argv[1]
rows = [
    {"host": "https://API.Example.com/v1", "a": ["192.0.2.11", "not-an-ip", "192.0.2.256"], "aaaa": ["2001:db8::11"]},
    {"host": "www.example.com\r", "a": ["192.0.2.10", "192.0.2.10"]},
    {"host": "www.example.com", "a": ["192.0.2.10"]},
    {"host": "dead.example.com", "cname": ["x.example.net"]},
    {"host": "bad host", "a": ["192.0.2.12"]},
    {"host": "*.cdn.example.com", "a": ["192.0.2.13"]},
    {"host": "badip.example.com", "a": ["999.2.3.4"]},
]
with open(path, "w", encoding="utf-8", newline="\n") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
PY

echo_apply_resolution "$TMP/dns.json" "$TMP/resolved.txt" "$TMP/targets.txt" "$TMP/map.tsv"
printf '%s\n' '192.0.2.12' 'api.example.com' 'cdn.example.com' 'www.example.com' > "$TMP/resolved.exp"
printf '%s\n' '192.0.2.10' '192.0.2.11' '192.0.2.12' '192.0.2.13' '2001:db8::11' > "$TMP/targets.exp"
printf '%s\n' \
    $'192.0.2.10\twww.example.com' \
    $'192.0.2.11\tapi.example.com' \
    $'192.0.2.12\t192.0.2.12' \
    $'192.0.2.13\tcdn.example.com' \
    $'2001:db8::11\tapi.example.com' > "$TMP/map.exp"
assert_same "$TMP/resolved.txt" "$TMP/resolved.exp" "hosts resolvidos"
assert_same "$TMP/targets.txt" "$TMP/targets.exp" "alvos do naabu"
assert_same "$TMP/map.tsv" "$TMP/map.exp" "mapa ip-host"
if grep -q $'\r' "$TMP/targets.txt"; then fail "CR na lista de alvos"; fi
if grep -q '://' "$TMP/targets.txt"; then fail "esquema na lista de alvos"; fi

# JSON sem IP válido não reaproveita a lista crua de nomes.
printf '%s\n' 'www.example.com' 'https://api.example.com' > "$TMP/keep.txt"
printf '%s\n' '{"host":"www.example.com","cname":["cdn.example.net"]}' > "$TMP/cname.json"
echo_apply_resolution "$TMP/cname.json" "$TMP/keep.txt" "$TMP/empty-targets.txt" "$TMP/empty-map.tsv"
[[ ! -s "$TMP/empty-targets.txt" ]] || fail "alvo indevido quando o DNS não tem IP"
[[ ! -s "$TMP/keep.txt" ]] || fail "host sem IP continuou em resolved"
[[ ! -s "$TMP/empty-map.tsv" ]] || fail "mapa indevido"

# Sem JSON: sanitiza a lista (esquema, porta, CR) e descarta o que não é host/IP.
printf 'https://WWW.Example.com:8443/a\r\n192.0.2.5\r\nnot a host!!\nadmin@example.com\n' > "$TMP/raw-hosts.txt"
echo_apply_resolution "" "$TMP/raw-hosts.txt" "$TMP/fallback-targets.txt" "$TMP/fallback-map.tsv"
printf '%s\n' '192.0.2.5' 'www.example.com' > "$TMP/fallback.exp"
assert_same "$TMP/fallback-targets.txt" "$TMP/fallback.exp" "fallback sem JSON"
assert_same "$TMP/raw-hosts.txt" "$TMP/fallback.exp" "resolved sanitizado"
[[ ! -s "$TMP/fallback-map.tsv" ]] || fail "mapa no fallback"

# Regravação: IPv4, IPv6 sem colchetes, prefixo mais longo e linha já em host:porta.
printf '%s\n' \
    $'192.0.2.10\twww.example.com' \
    $'2001:db8::1\tone.example.com' \
    $'2001:db8::10\tten.example.com' \
    > "$TMP/rw.map"
printf '%s\n' \
    '192.0.2.10:443' \
    '192.0.2.10:22' \
    '2001:db8::10:8443' \
    '2001:db8::1:443' \
    '[2001:db8::10]:9443' \
    '192.0.2.99:80' \
    $'keep.example.com:8080\r' \
    > "$TMP/rw.in"
cp "$TMP/rw.in" "$TMP/rw.ports"
echo_rewrite_port_hosts "$TMP/rw.ports" "$TMP/rw.map"
printf '%s\n' \
    '192.0.2.99:80' \
    'keep.example.com:8080' \
    'one.example.com:443' \
    'ten.example.com:8443' \
    'ten.example.com:9443' \
    'www.example.com:22' \
    'www.example.com:443' \
    > "$TMP/rw.exp"
assert_same "$TMP/rw.ports" "$TMP/rw.exp" "regravação host:porta"
if grep -q $'\r' "$TMP/rw.ports"; then fail "CR depois da regravação"; fi

# Sem mapa: só limpa CR e duplicata.
printf 'b.example.com:80\r\na.example.com:80\nb.example.com:80\r\n' > "$TMP/nomap.ports"
echo_rewrite_port_hosts "$TMP/nomap.ports" "$TMP/fallback-map.tsv"
printf '%s\n' 'a.example.com:80' 'b.example.com:80' > "$TMP/nomap.exp"
assert_same "$TMP/nomap.ports" "$TMP/nomap.exp" "limpeza sem mapa"

# Filtro "responde em tudo", inclusive chave IPv6 (último ":" é a porta).
printf '%s\n' \
    'h1.example.com:22' \
    'h1.example.com:80' \
    'h1.example.com:443' \
    'h2.example.com:22' \
    '2001:db8::10:22' \
    '2001:db8::10:80' \
    '2001:db8::10:443' \
    > "$TMP/open.ports"
echo_filter_all_open "$TMP/open.ports" "$TMP/open.all" 3 "$TMP/open.raw"
printf '%s\n' \
    '2001:db8::10:443' \
    '2001:db8::10:80' \
    'h1.example.com:443' \
    'h1.example.com:80' \
    'h2.example.com:22' \
    > "$TMP/open.exp"
printf '%s\n' '2001:db8::10' 'h1.example.com' > "$TMP/open.all.exp"
assert_same "$TMP/open.ports" "$TMP/open.exp" "filtro tudo-aberto"
assert_same "$TMP/open.all" "$TMP/open.all.exp" "hosts tudo-aberto"
[[ -s "$TMP/open.raw" ]] || fail "ports_raw não gravado"

# Resolvers: sempre incluem um público; o do sistema entra se existir.
resolvers="$(echo_naabu_resolver_csv)"
grep -q '1.1.1.1' <<< "$resolvers" || fail "resolver público ausente"

# --- recon.sh com ferramentas falsas: nenhum pacote sai da máquina ---
MOCK="$TMP/mockbin"
mkdir -p "$MOCK"

cat > "$MOCK/dnsx" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) out="${2:-}"; shift 2 ;;
        *) shift ;;
    esac
done
[[ -n "$out" && -n "${DNS_FIXTURE:-}" && -f "$DNS_FIXTURE" ]] || exit 1
cp "$DNS_FIXTURE" "$out"
EOF

cat > "$MOCK/naabu" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
list=""
dest=""
[[ -n "${NAABU_ARGS:-}" ]] && printf '%s\n' "$@" > "$NAABU_ARGS"
while [[ $# -gt 0 ]]; do
    case "$1" in
        -l) list="${2:-}"; shift 2 ;;
        -o) dest="${2:-}"; shift 2 ;;
        *) shift ;;
    esac
done
[[ -n "$list" && -n "$dest" ]] || exit 1
mode="${NAABU_MODE:-ips}"
if [[ "$mode" == "fatal" ]]; then
    echo "[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found" >&2
    exit 1
fi
if [[ ! -s "$list" ]] || grep -q $'\r' "$list" || grep -q '://' "$list"; then
    echo "[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found" >&2
    exit 1
fi
if [[ "$mode" == "ips" ]]; then
    if grep -Evq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$|^[0-9a-f:]+$' "$list"; then
        echo "[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found" >&2
        exit 1
    fi
fi
: > "$dest"
while IFS= read -r target || [[ -n "$target" ]]; do
    [[ -n "$target" ]] || continue
    printf '%s:443\n' "$target" >> "$dest"
done < "$list"
EOF
chmod +x "$MOCK/dnsx" "$MOCK/naabu"

run_recon() {
    local out="$1"
    shift
    local -a envs=() flags=()
    local seen=0 arg
    for arg in "$@"; do
        if [[ "$seen" -eq 0 && "$arg" == "--" ]]; then
            seen=1
            continue
        fi
        if [[ "$seen" -eq 0 ]]; then
            envs+=("$arg")
        else
            flags+=("$arg")
        fi
    done
    mkdir -p "$out"
    if ! env PATH="$MOCK:$PATH" "${envs[@]}" "$ROOT/recon.sh" -d example.com --raio-x off --format none --no-banner -o "$out" "${flags[@]}" \
        >"$out/stdout.txt" 2>"$out/stderr.txt"; then
        echo "--- stdout ---" >&2
        cat "$out/stdout.txt" >&2 || true
        echo "--- stderr ---" >&2
        cat "$out/stderr.txt" >&2 || true
        fail "recon.sh saiu com erro"
    fi
}

# 1) Há IPs resolvidos: naabu recebe só IP e ports.txt volta como host:porta.
cp "$TMP/dns.json" "$TMP/fixture-ok.json"
rm -f "$TMP/naabu-ok.args"
run_recon "$TMP/scan-ok" DNS_FIXTURE="$TMP/fixture-ok.json" NAABU_ARGS="$TMP/naabu-ok.args" NAABU_MODE=ips \
    -- -m dns,ports
scan_ok="$(find "$TMP/scan-ok" -mindepth 1 -maxdepth 1 -type d -name 'recon-example.com-*' | head -n 1)"
[[ -n "$scan_ok" ]] || fail "diretório do scan ok não apareceu"
assert_same "$scan_ok/hosts/port_targets.txt" "$TMP/targets.exp" "port_targets no scan"
assert_same "$scan_ok/hosts/resolved.txt" "$TMP/resolved.exp" "resolved no scan"
printf '%s\n' \
    '192.0.2.12:443' \
    'api.example.com:443' \
    'cdn.example.com:443' \
    'www.example.com:443' > "$TMP/ports-ok.exp"
assert_same "$scan_ok/hosts/ports.txt" "$TMP/ports-ok.exp" "ports.txt com hostname"
[[ "$(jq -r '.status' "$scan_ok/status.json")" == "completed" ]] || fail "scan ok não completou"
[[ "$(jq -r '.modules[] | select(.name=="ports") | .status' "$scan_ok/status.json")" == "ok" ]] || fail "ports não ficou ok"
grep -q -- '-system-resolver' "$TMP/naabu-ok.args" || fail "naabu sem -system-resolver"
grep -q -- '-skip-host-discovery' "$TMP/naabu-ok.args" || fail "naabu sem -skip-host-discovery"
# Argumentos do naabu vão um por linha; o valor de -l é a linha seguinte.
list_file="$(awk '$0=="-l" {getline; print; exit}' "$TMP/naabu-ok.args")"
assert_same "$list_file" "$TMP/targets.exp" "arquivo -l do naabu"

# 2) DNS sem IP: não chama o naabu e o aviso é em português.
printf '%s\n' '{"host":"old.example.com","cname":["x.example.net"]}' > "$TMP/fixture-empty.json"
rm -f "$TMP/naabu-empty.args"
run_recon "$TMP/scan-empty" DNS_FIXTURE="$TMP/fixture-empty.json" NAABU_ARGS="$TMP/naabu-empty.args" NAABU_MODE=ips \
    -- -m dns,ports
scan_empty="$(find "$TMP/scan-empty" -mindepth 1 -maxdepth 1 -type d -name 'recon-example.com-*' | head -n 1)"
[[ -n "$scan_empty" ]] || fail "diretório do scan vazio não apareceu"
[[ "$(jq -r '.status' "$scan_empty/status.json")" == "completed" ]] || fail "scan vazio não completou"
[[ "$(jq -r '.modules[] | select(.name=="ports") | .status' "$scan_empty/status.json")" == "empty" ]] || fail "ports vazio não ficou empty"
[[ "$(jq -r '.modules[] | select(.name=="ports") | .detail' "$scan_empty/status.json")" == "nenhum alvo resolvível para varredura de portas" ]] || fail "aviso em português ausente"
[[ ! -e "$TMP/naabu-empty.args" ]] || fail "naabu rodou sem alvos"

# 3) Sem módulo dns: o domínio sanitizado segue para o naabu (não é erro fatal).
rm -f "$TMP/naabu-host.args"
run_recon "$TMP/scan-host" NAABU_ARGS="$TMP/naabu-host.args" NAABU_MODE=hosts \
    -- -m ports
scan_host="$(find "$TMP/scan-host" -mindepth 1 -maxdepth 1 -type d -name 'recon-example.com-*' | head -n 1)"
[[ -n "$scan_host" ]] || fail "diretório do scan de host não apareceu"
printf '%s\n' 'example.com' > "$TMP/host-target.exp"
assert_same "$scan_host/hosts/port_targets.txt" "$TMP/host-target.exp" "alvo hostname sanitizado"
printf '%s\n' 'example.com:443' > "$TMP/host-ports.exp"
assert_same "$scan_host/hosts/ports.txt" "$TMP/host-ports.exp" "porta no hostname"
[[ "$(jq -r '.modules[] | select(.name=="ports") | .status' "$scan_host/status.json")" == "ok" ]] || fail "ports com hostname não ficou ok"

# 4) O naabu ainda responde "no valid targets": aviso, não erro fatal, e o scan completa.
rm -f "$TMP/naabu-fatal.args"
run_recon "$TMP/scan-fatal" DNS_FIXTURE="$TMP/fixture-ok.json" NAABU_ARGS="$TMP/naabu-fatal.args" NAABU_MODE=fatal \
    -- -m dns,ports
scan_fatal="$(find "$TMP/scan-fatal" -mindepth 1 -maxdepth 1 -type d -name 'recon-example.com-*' | head -n 1)"
[[ -n "$scan_fatal" ]] || fail "diretório do scan fatal não apareceu"
[[ "$(jq -r '.status' "$scan_fatal/status.json")" == "completed" ]] || fail "FTL do naabu abortou o scan"
[[ "$(jq -r '.modules[] | select(.name=="ports") | .status' "$scan_fatal/status.json")" == "empty" ]] || fail "FTL do naabu ficou failed"
[[ "$(jq -r '.modules[] | select(.name=="ports") | .detail' "$scan_fatal/status.json")" == "nenhum alvo resolvível para varredura de portas" ]] || fail "FTL sem aviso em português"
if grep -q '\[✖\] ports:' "$scan_fatal/recon.log"; then fail "FTL ainda aparece como erro"; fi

# 5) Perfil presales usa portas críticas (-p) em vez de -top-ports.
rm -f "$TMP/naabu-pre.args"
run_recon "$TMP/scan-pre" DNS_FIXTURE="$TMP/fixture-ok.json" NAABU_ARGS="$TMP/naabu-pre.args" NAABU_MODE=ips \
    -- -p presales -m dns,ports
grep -qx -- '-p' "$TMP/naabu-pre.args" || fail "presales sem -p no naabu"
grep -qx -- '21,22,25,80,443,445,3306,3389,5432,8080,8443' "$TMP/naabu-pre.args" || fail "portas críticas ausentes no naabu"
if grep -qx -- '-top-ports' "$TMP/naabu-pre.args"; then fail "presales usou -top-ports"; fi

echo "ok: lista de alvos, regravação e lista vazia"
