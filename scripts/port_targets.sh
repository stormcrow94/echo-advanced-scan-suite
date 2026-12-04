# shellcheck shell=bash
# Funções puras da etapa de portas.
# Chamadas por recon.sh; testáveis sem rede e sem naabu.
#
# O naabu 2.7 não usa os A/AAAA que o dnsx já gravou. Ele resolve de novo
# cada linha de -l com os resolvers públicos (UDP/53) e só cai no resolver
# do sistema com -system-resolver. Se nenhuma linha vira IP, ele aborta com
# "no valid ipv4 or ipv6 targets were found". Aqui a lista entregue ao
# naabu são os IPs já resolvidos (sem esquema, sem CR, sem duplicata).

# Limpa esquema, caminho, porta, curinga, CR e espaços.
# Imprime o token numa linha, ou retorna 1 se sobrar vazio.
echo_sanitize_token() {
    local s="$1"
    s="${s//$'\r'/}"
    s="${s//$'\n'/}"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    s="${s,,}"
    s="${s#http://}"
    s="${s#https://}"
    s="${s%%/*}"
    s="${s%%\?*}"
    s="${s#\*.}"
    if [[ "$s" =~ ^\[([0-9a-f:]+)\](:[0-9]+)?$ ]]; then
        s="${BASH_REMATCH[1]}"
    elif [[ "$s" != *:*:* && "$s" == *:* ]]; then
        s="${s%:*}"
    fi
    s="${s%.}"
    [[ -n "$s" ]] || return 1
    printf '%s\n' "$s"
}

echo_is_ipv4() {
    local s="$1" o
    [[ "$s" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1:4}"; do
        if ((10#$o > 255)); then
            return 1
        fi
    done
    return 0
}

echo_is_ipv6() {
    local s="$1" colons
    [[ "$s" == *:* ]] || return 1
    [[ "$s" =~ ^[0-9a-f:]+$ ]] || return 1
    colons="${s//[^:]/}"
    [[ ${#colons} -ge 2 ]]
}

echo_is_ip() { echo_is_ipv4 "$1" || echo_is_ipv6 "$1"; }

echo_is_hostname() {
    local s="$1"
    [[ ${#s} -le 253 ]] || return 1
    [[ "$s" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]
}

# JSONL do dnsx (ou do fallback DoH) -> TSV "ip<TAB>host" ainda sem validar o IP.
echo_dns_ip_tsv() {
    local f="$1"
    [[ -s "$f" ]] || return 0
    jq -r '
      def clean:
        tostring
        | gsub("\r"; "")
        | gsub("\n"; "")
        | gsub("^[[:space:]]+|[[:space:]]+$"; "");
      select(type == "object")
      | (.host // "" | clean) as $h
      | (
          ((.a // []) | if type == "array" then . else [] end)
          + ((.aaaa // []) | if type == "array" then . else [] end)
        )[]?
      | select(type == "string")
      | clean
      | select(length > 0)
      | [., $h]
      | @tsv
    ' "$f" 2>/dev/null || true
}

# Preenche:
#   resolved_out  hosts sanitizados que têm IP (ou a lista sanitizada, se não houver JSON)
#   targets_out   o que o naabu deve ler: IPs já resolvidos, ou hosts sanitizados se não houver JSON
#   map_out       ip<TAB>host para regravar a saída do naabu como host:porta
# Se o JSON existe e não tem IP válido, as saídas ficam vazias: o DNS já respondeu
# e não vale a pena reenviar a lista crua de subdomínios.
echo_apply_resolution() {
    local dns_json="$1" resolved_out="$2" targets_out="$3" map_out="$4"
    local raw="" ip="" host="" ip_s="" host_s=""
    local tmp_map tmp_hosts tmp_ips
    tmp_map=$(mktemp)
    tmp_hosts=$(mktemp)
    tmp_ips=$(mktemp)

    if [[ -n "$dns_json" && -s "$dns_json" ]]; then
        raw=$(echo_dns_ip_tsv "$dns_json")
    fi
    if [[ -n "$raw" ]]; then
        while IFS=$'\t' read -r ip host || [[ -n "${ip:-}" ]]; do
            [[ -z "${ip:-}" ]] && continue
            ip_s=$(echo_sanitize_token "$ip") || continue
            echo_is_ip "$ip_s" || continue
            host_s=$(echo_sanitize_token "${host:-}") || host_s=""
            if ! echo_is_hostname "$host_s"; then
                host_s="$ip_s"
            fi
            printf '%s\t%s\n' "$ip_s" "$host_s" >> "$tmp_map"
            printf '%s\n' "$ip_s" >> "$tmp_ips"
            printf '%s\n' "$host_s" >> "$tmp_hosts"
        done <<< "$raw"
    fi

    if [[ -s "$tmp_ips" ]]; then
        LC_ALL=C sort -u "$tmp_map" -o "$map_out"
        LC_ALL=C sort -u "$tmp_ips" -o "$targets_out"
        LC_ALL=C sort -u "$tmp_hosts" -o "$resolved_out"
    elif [[ -n "$dns_json" && -s "$dns_json" ]]; then
        : > "$map_out"
        : > "$targets_out"
        : > "$resolved_out"
    else
        : > "$map_out"
        : > "$tmp_hosts"
        if [[ -n "$resolved_out" && -s "$resolved_out" ]]; then
            while IFS= read -r host || [[ -n "${host:-}" ]]; do
                host_s=$(echo_sanitize_token "$host") || continue
                if echo_is_ip "$host_s" || echo_is_hostname "$host_s"; then
                    printf '%s\n' "$host_s" >> "$tmp_hosts"
                fi
            done < "$resolved_out"
        fi
        LC_ALL=C sort -u "$tmp_hosts" -o "$targets_out"
        cp "$targets_out" "$resolved_out"
    fi
    rm -f "$tmp_map" "$tmp_hosts" "$tmp_ips"
}

# Resolvers do container primeiro (no Docker Desktop, 127.0.0.11), depois os públicos.
# Usado só quando o alvo ainda é um nome. IP não passa por DNS.
echo_naabu_resolver_csv() {
    local sys=""
    if [[ -r /etc/resolv.conf ]]; then
        # mawk (awk padrão do Ubuntu) entra em panic com {1,3} nesse padrão.
        sys=$(awk '
            function is_ipv4(s,    n, a, i) {
                n = split(s, a, ".")
                if (n != 4) return 0
                for (i = 1; i <= 4; i++) {
                    if (a[i] !~ /^[0-9]+$/) return 0
                    if (length(a[i]) > 3) return 0
                    if (a[i] + 0 > 255) return 0
                }
                return 1
            }
            /^nameserver[[:space:]]+/ {
                ns = $2
                sub(/%.*/, "", ns)
                if (is_ipv4(ns)) {
                    printf "%s%s", sep, ns
                    sep = ","
                }
            }
        ' /etc/resolv.conf) || true
    fi
    if [[ -n "$sys" ]]; then
        printf '%s,1.1.1.1,8.8.8.8,9.9.9.9\n' "$sys"
    else
        printf '%s\n' '1.1.1.1,8.8.8.8,9.9.9.9'
    fi
}

# Troca ip:porta pelo host do mapa. IPv6 do naabu sai sem colchetes (2001:db8::1:443);
# o IP mais longo que for prefixo da linha ganha. Sem mapa, só tira CR e duplicata.
echo_rewrite_port_hosts() {
    local ports="$1" map="$2"
    local tmp
    [[ -f "$ports" ]] || : > "$ports"
    tmp=$(mktemp)
    if [[ -s "$map" ]]; then
        # mawk (padrão do Ubuntu): sem o terceiro argumento de match() do gawk.
        awk -F'\t' '
            function add_host(ip, host,    i, k, arr, dup) {
                if (ip == "" || host == "") return
                if (!(ip in hosts)) {
                    hosts[ip] = host
                    ips[++nip] = ip
                    return
                }
                k = split(hosts[ip], arr, SUBSEP)
                dup = 0
                for (i = 1; i <= k; i++) if (arr[i] == host) dup = 1
                if (!dup) hosts[ip] = hosts[ip] SUBSEP host
            }
            function emit(ip, port,    i, k, arr) {
                if (!(ip in hosts)) {
                    print ip ":" port
                    return
                }
                k = split(hosts[ip], arr, SUBSEP)
                for (i = 1; i <= k; i++) print arr[i] ":" port
            }
            NR == FNR {
                add_host($1, $2)
                next
            }
            {
                line = $0
                gsub(/\r/, "", line)
                sub(/[ \t]+$/, "", line)
                if (line == "") next
                if (line ~ /^\[[0-9A-Fa-f:]+\]:[0-9]+$/) {
                    ip = line
                    sub(/^\[/, "", ip)
                    sub(/\]:[0-9]+$/, "", ip)
                    port = line
                    sub(/^.*:/, "", port)
                    emit(ip, port)
                    next
                }
                if (line ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$/) {
                    ip = line
                    sub(/:[0-9]+$/, "", ip)
                    port = line
                    sub(/^.*:/, "", port)
                    emit(ip, port)
                    next
                }
                best = ""
                bestlen = 0
                for (i = 1; i <= nip; i++) {
                    ip = ips[i]
                    pref = ip ":"
                    if (index(line, pref) == 1) {
                        rest = substr(line, length(pref) + 1)
                        if (rest ~ /^[0-9]+$/ && length(ip) > bestlen) {
                            best = ip
                            bestlen = length(ip)
                        }
                    }
                }
                if (best != "") {
                    emit(best, substr(line, bestlen + 2))
                    next
                }
                print line
            }
        ' "$map" "$ports" | LC_ALL=C sort -u > "$tmp"
    else
        tr -d '\r' < "$ports" | awk 'NF' | LC_ALL=C sort -u > "$tmp"
    fi
    mv "$tmp" "$ports"
}

# Hosts com >= limit portas abertas ficam só com 80/443.
# A chave do host é tudo antes do último ":" (IPv6 não pode usar -F:).
# raw_out, se não vazio, recebe a lista anterior só quando alguém é filtrado.
echo_filter_all_open() {
    local ports="$1" all_open_out="$2" limit="$3" raw_out="${4:-}"
    local src filtered
    [[ -f "$ports" ]] || : > "$ports"
    src=$(mktemp)
    filtered=$(mktemp)
    cp "$ports" "$src"
    : > "$all_open_out"
    awk -v lim="$limit" -v allf="$all_open_out" '
        function host_of(line,    h) {
            h = line
            sub(/:[^:]*$/, "", h)
            return h
        }
        function port_of(line,    p) {
            p = line
            sub(/^.*:/, "", p)
            return p
        }
        {
            line = $0
            gsub(/\r/, "", line)
            if (line == "") next
            h = host_of(line)
            c[h]++
            lines[++n] = line
        }
        END {
            for (h in c) if (c[h] + 0 >= lim + 0) sus[h] = 1
            for (h in sus) print h > (allf)
            for (i = 1; i <= n; i++) {
                line = lines[i]
                h = host_of(line)
                p = port_of(line) + 0
                if (!(h in sus) || p == 80 || p == 443) print line
            }
        }
    ' "$src" > "$filtered"
    LC_ALL=C sort -u -o "$all_open_out" "$all_open_out"
    LC_ALL=C sort -u -o "$ports" "$filtered"
    if [[ -n "$raw_out" ]]; then
        if [[ -s "$all_open_out" ]]; then
            cp "$src" "$raw_out"
        else
            rm -f "$raw_out"
        fi
    fi
    rm -f "$src" "$filtered"
}
