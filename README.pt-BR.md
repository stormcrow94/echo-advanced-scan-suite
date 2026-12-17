<p align="center">
  <img src="assets/banner.png" alt="ECHO - Advanced Scan Suite" width="100%">
</p>

<p align="center">
  <b>Português (Brasil)</b> · <a href="README.md">English</a>
</p>

<p align="center">
  <img alt="Bash" src="https://img.shields.io/badge/bash-5%2B-4EAA25?logo=gnubash&logoColor=white">
  <img alt="Go" src="https://img.shields.io/badge/API-Go%20stdlib-00ADD8?logo=go&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/relat%C3%B3rios-Python%203%20%2B%20ReportLab-3776AB?logo=python&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/docker-ubuntu%2024.04-2496ED?logo=docker&logoColor=white">
  <img alt="Relatórios" src="https://img.shields.io/badge/relat%C3%B3rios-PDF%20%7C%20JSON%20%7C%20en%20%7C%20pt--BR-00E5A8">
  <a href="https://github.com/stormcrow94/echo-advanced-scan-suite/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/stormcrow94/echo-advanced-scan-suite/actions/workflows/ci.yml/badge.svg"></a>
</p>

O **ECHO** é um pipeline automatizado de reconhecimento externo. Aponte para um domínio que você tem autorização
para testar e ele mapeia a superfície de ataque (subdomínios, DNS, portas, serviços web, TLS, URLs históricas e
rastreadas, endpoints em JavaScript), roda verificações não intrusivas do Nuclei e entrega um **relatório PDF
profissional e um export JSON** em português ou inglês. Funciona como CLI, imagem Docker ou API REST.

> [!WARNING]
> Escaneie apenas ativos que você possui ou tem **autorização por escrito** para testar. Veja [Uso legal e ético](#uso-legal-e-ético).

## Sumário

- [Recursos](#recursos) · [Módulos](#módulos) · [Perfis](#perfis) · [Requisitos](#requisitos)
- [Instalação](#instalação) · [Uso](#uso) · [Relatórios](#relatórios) · [API REST](#api-rest)
- [Estrutura de saída](#estrutura-de-saída) · [Configuração](#configuração) · [Solução de problemas](#solução-de-problemas)
- [Contribuindo](#contribuindo) · [Uso legal e ético](#uso-legal-e-ético) · [Changelog](CHANGELOG.md)

## Recursos

- **Recon passivo + ativo leve** em um comando, com **limite global de taxa** (`--rate`, padrão 50 req/s) e
  **orçamento de tempo** total (`--max-minutes`).
- **Cinco perfis** (`quick`, `passive`, `presales`, `standard`, `deep`) e `--modules` / `--skip` para controle fino. O `standard` continua sendo o padrão.
- **Seguro por padrão**: o Nuclei roda pastas de templates não intrusivos, com tags de DoS, fuzzing, força bruta e
  credenciais padrão excluídas; não há módulos de exploração.
- **Resiliente**: ferramenta ausente só pula o módulo dela; cada módulo grava `ok / empty / skipped / failed` no
  `status.json`; erros fatais das ferramentas aparecem em vez de gerar arquivos vazios em silêncio.
- **Proteção contra falsos positivos**: hosts que respondem em quase todas as portas (firewall/WAF/tarpit) são
  detectados e reduzidos, e redes atrás de proxy transparente *fake-IP* (198.18.0.0/15) são detectadas: os hosts
  são re-resolvidos via DNS-over-HTTPS e a varredura de portas é pulada.
- **Relatórios**: PDF (capa, sumário executivo, gráfico de severidade, tabela de módulos, achados com detalhes,
  superfície de ataque, metodologia) e JSON com [schema estável documentado](docs/REPORT_SCHEMA.md); `en`, `pt-BR`
  ou ambos; título, cliente, autor e logo personalizáveis. Os entregáveis executivos do **Raio-X** (`raio-x.json`,
  `report/raio-x.html`, `report/raio-x.pdf`) não expõem nomes de ferramentas ou provedores externos nos textos visíveis.
- **Versões fixadas** em um único arquivo ([`scripts/versions.env`](scripts/versions.env)), usado pelo instalador
  nativo e pelo Dockerfile; binários oficiais pré-compilados (sem quebras de `go install @latest`).
- **API REST** (Go, só stdlib) com autenticação obrigatória por token (`Bearer` / `X-API-Key`), limite de concorrência e download do relatório ([referência da API](docs/API.md)).

## Módulos

| Módulo | Ferramenta(s) | O que faz | Toca o alvo? |
|---|---|---|---|
| `subdomains` | [subfinder](https://github.com/projectdiscovery/subfinder), [findomain](https://github.com/Findomain/Findomain), [alterx](https://github.com/projectdiscovery/alterx), crt.sh | Enumeração passiva e paralela de subdomínios + permutações inteligentes (`standard`/`deep`) | Não (só DNS para `alterx`) |
| `dns` | [dnsx](https://github.com/projectdiscovery/dnsx) | Resolve A/AAAA/CNAME e mantém só hosts resolvíveis | Só DNS |
| `takeovers` | `report/takeovers.py` | Detecta CNAMEs órfãos e candidatos a Subdomain Takeover | DNS + HTTP leve |
| `ports` | [naabu](https://github.com/projectdiscovery/naabu) | Top 100 (standard) / 1000 (deep) portas nos IPs já resolvidos, connect scan sem root, ciente de CDN | Sim (com limite) |
| `ssh_audit` | [ssh-audit](https://github.com/jtesta/ssh-audit) | Audita serviços SSH expostos (porta 22) para cifras/KEX fracos e CVEs | Sim |
| `cloud` | `report/cloud_buckets.py` | Descobre buckets públicos em nuvem (AWS S3, GCP Storage, Azure Blob) | APIs de Cloud |
| `web` | [httpx](https://github.com/projectdiscovery/httpx) | Serviços web ativos, status, título, servidor, tecnologias, CDN (+ checagem de EOL nos relatórios) | Sim |
| `waf_origin` | [wafw00f](https://github.com/EnableSecurity/wafw00f) + `report/origin_bypass.py` | Identifica WAF e testa se IPs não-CDN expõem o servidor de origem fora da camada CDN/WAF | Sim |
| `tls` | [tlsx](https://github.com/projectdiscovery/tlsx) | Certificados: expirado, autoassinado, nome divergente, não confiável, TLS legado e cifra negociada | Sim |
| `urls` | [waymore](https://github.com/xnl-h4ck3r/waymore) | URLs históricas (Wayback, Common Crawl, OTX, URLScan, GhostArchive) | Não |
| `crawl` | [katana](https://github.com/projectdiscovery/katana) | Crawling dos sites (profundidade 3, robots/sitemap, parsing de JS, tempo limitado) | Sim |
| `js` | httpx + curl + [gitleaks](https://github.com/gitleaks/gitleaks) | Encontra arquivos JavaScript ativos, extrai endpoints/URLs, testa `.js.map` e varre segredos localmente nos JS baixados | Sim (coleta JS) |
| `github_leaks` | [trufflehog](https://github.com/trufflesecurity/trufflehog) | Busca segredos verificados em repositórios públicos do GitHub quando `GITHUB_ORG` está definido | Não |
| `nuclei` | [nuclei](https://github.com/projectdiscovery/nuclei) | Templates de misconfiguration, exposições, painéis, takeover, SSL e DNS (low+); o deep adiciona o profile `recommended` e info | Sim |
| `nikto` | [nikto](https://github.com/sullo/nikto) | Verificações do servidor web (só deep, sem testes de DoS, tempo limitado) | Sim |
| `zap` | [ZAP baseline](https://www.zaproxy.org/docs/docker/baseline-scan/) | Scan passivo baseline (deep + `--zap`, requer `zap-baseline.py`) | Sim |
| `raiox` | crt.sh, CertSpotter, DNS/DoH, InternetDB, CISA KEV/EPSS, tlsx, OpenSSL 3.5 | Fase A JSON + HTML/PDF (`quick`, com inspeção profunda no apex, SaaS footprint, ransomware/stealers e score). Também gera HTML/PDF/JSON das fases B/C | Handshake + um GET |

## Perfis

| Perfil | Módulos | Quando usar |
|---|---|---|
| `quick` | CT paralelo (`crt.sh` + CertSpotter) + DNS DoH, inspeção profunda no apex (nota de cabeçalhos, cookies, CORS, WAF/CDN, `security.txt`, validade do cert), InternetDB + CISA KEV/EPSS, contagem do DeHashed, anti-spoofing + SaaS footprint, ASN/RDAP, OSINT de ransomware/infostealers, PQC e Exposure Score (`0–100`/`A–F`). Sem crawling, portas, Nuclei, Nikto ou ZAP | Triagem/demonstração instantânea de pré-venda (~15–25 s, Fase A); `--max-minutes` padrão 5 |
| `passive` | subdomains, dns, urls | Só OSINT; nenhum tráfego HTTP ao alvo |
| `presales` | subdomains, dns, takeovers, ports (11 portas críticas), ssh_audit, cloud, web, waf_origin, tls, nuclei | Pré-venda completa e rápida (~6–11 min em cache frio): `--max-minutes` 10, Nuclei 5 min, grava a fase B (+ EOL e scan diff) |
| `standard` *(padrão)* | + takeovers, ports (top 100), ssh_audit, cloud, web, waf_origin, tls, crawl, js (`gitleaks` + `.js.map`), github_leaks\*, nuclei (não intrusivo) | Revisão periódica de exposição externa (~20–30 min) |
| `deep` | + ports (top 1000), perfil `recommended` do nuclei (CVEs), nikto, zap\* | Avaliações autorizadas com janela de manutenção |

**Principais diferenças entre `quick` e `presales`:**
- **Profundidade vs. velocidade:** o `quick` fecha em ~15–25 s porque não enumera subdomínios via `subfinder`/`findomain` nem varre portas/web/Nuclei, mas já entrega nota de cabeçalhos HTTP, WAF/CDN, anti-spoofing real, SaaS footprint, ASN/RDAP, OSINT de ransomware/infostealers, PQC e Exposure Score; o `presales` faz descoberta completa, checa takeovers e buckets públicos, testa as 11 portas críticas, audita SSH, sonda HTTP (`httpx`) + WAF/bypass de origem, inspeciona todos os certificados (`tlsx`), detecta software EOL, roda Nuclei (5 min) e executa validações completas de e-mail e `dnstwist`.
- **Subdomínios vs. Hosts resolvidos:** no `quick`, o KPI *Subdomínios* lista até 30 nomes descobertos via Certificate Transparency em paralelo (`crt.sh` + CertSpotter + Chaos opcional), incluindo registros antigos que já não resolvem no DNS. No `presales`, *Subdomínios* traz toda a união passiva (`subfinder` + `findomain` + `crt.sh`), enquanto **Hosts resolvidos** mostra apenas o subconjunto com IP ativo no DNS hoje.
- **Aplicações Web:** o Raio-X ordena as URLs ativas por relevância (`2xx` → `401/403` → redirects `https://` → `4xx/5xx` → redirects `http://`) e resume destinos de `301`/`302` (ex.: SSO/login) sem tokens longos.

O `standard` continua sendo o padrão. O `quick` grava a fase A (`raio-x.json`) aos poucos, com `status: running` até o fim; `presales` e `standard` gravam a fase B (relatório inicial); e `deep` grava a fase C (export completo para o LUCID, sem chamar o LUCID). Toda fase também gera `report/raio-x.html` e `report/raio-x.pdf` sem citar ferramentas ou provedores externos. A fase sai do perfil, ou de `--raio-x quick|initial|full|off` (`--report` é atalho e não mexe no `--format`). Os coletores de cada fase rodam em paralelo mantendo a ordem determinística, e as fases B/C reaproveitam o cache do domínio (`ECHO_CACHE_TTL_HOURS`, padrão 24 h). O passo a passo está em [docs/RAIO-X.md](docs/RAIO-X.md).

## Requisitos

- **Docker** (recomendado), ou Linux (família Debian/Ubuntu ou RHEL, amd64/arm64) com `bash` ≥ 4, `curl`, `jq`,
  `python3` + `reportlab` (PDF) e as ferramentas de [`scripts/versions.env`](scripts/versions.env).
- Acesso à internet (fontes públicas, download das ferramentas, templates do Nuclei).
- Opcional: chaves de API das fontes do subfinder em `~/.config/subfinder/provider-config.yaml` (mais subdomínios).

## Instalação

### Docker (recomendado)

```bash
git clone https://github.com/stormcrow94/echo-advanced-scan-suite.git
cd echo-advanced-scan-suite
docker build -t echo-scanner .
```

### Nativa (Linux)

```bash
sudo ./scripts/install.sh        # pacotes do sistema + binários fixados em /usr/local/bin
./recon.sh --check-deps          # confere cada ferramenta e os templates do Nuclei
```

Sem root: `PREFIX=$HOME/.local SKIP_SYSTEM_PACKAGES=1 ./scripts/install.sh` (instale `jq`, `libpcap` e
`python3-reportlab` por conta própria). `./recon.sh --install` é um atalho para o instalador.

### Validar no Docker Desktop (Windows)

Estes comandos não varrem domínios de terceiros. O teste usa mocks e endereços de documentação
(RFC 5737 `192.0.2.0/24` e `2001:db8::/32`). No PowerShell, na raiz do repositório:

```powershell
docker build -t echo-scanner .
docker run --rm echo-scanner --version
docker run --rm echo-scanner -d example.com --dry-run --no-banner
docker run --rm --entrypoint bash -v "${PWD}:/work:ro" -w /work echo-scanner -c "bash tests/test_port_targets.sh && bash tests/test_quick_profile.sh"
```

A imagem usa `entrypoint.sh`, que manda qualquer argumento (exceto `serve`) para `recon.sh`. O teste
precisa de `--entrypoint bash` para rodar o script direto. O `docker build` é o que coloca a correção
dentro da imagem usada nos scans de verdade; o teste monta o código da branch e confere a lista de alvos.

O que precisa passar:

- `hosts/port_targets.txt` só tem IPs (ou um host sanitizado, se não houve DNS), sem `http://` e sem CR.
- `ports.txt` volta como `host:porta`. O naabu vê o IP; `hosts/ip_host.tsv` restaura o nome.
- Sem alvo resolvível, o módulo `ports` fica `empty`, com o aviso `nenhum alvo resolvível para varredura de portas`, e o processo termina com sucesso. As etapas seguintes e o relatório continuam.

A API (`echo-api` em `127.0.0.1:8080`, com `output/` em `/app/output`) chama o mesmo `recon.sh`. Depois de um
scan que você tem autorização para fazer, abra o `status.json`: `ports` deve ser `ok` ou `empty`, nunca
`failed` com `no valid ipv4 or ipv6 targets`. A lista entregue ao naabu fica em `hosts/port_targets.txt`.

No Windows, o `.gitattributes` força `eol=lf` nos textos. Sem isso, um checkout com CRLF quebra o container
(`/usr/bin/env: 'bash\r'`).

Sem Docker, na mesma máquina em que o repositório está (com `jq` e `bash`): `bash tests/test_port_targets.sh`.

## Uso

```bash
# Docker: perfil standard, relatório em pt-BR (PDF + JSON)
docker run --rm -v "$PWD/output:/app/output" echo-scanner -d example.com

# Só passivo, relatório JSON em inglês
docker run --rm -v "$PWD/output:/app/output" echo-scanner -d example.com -p passive --format json --report-lang en

# Relatório personalizado nos dois idiomas, taxa baixa, orçamento de 30 minutos
docker run --rm -e TZ=America/Sao_Paulo -v "$PWD/output:/app/output" -v "$PWD/logo.png:/app/logo.png:ro" \
  echo-scanner -d example.com --rate 20 --max-minutes 30 --report-lang both \
  --client "Example Corp" --author "Blue Team" --report-title "Revisão de Exposição Externa" --logo /app/logo.png

# Nativo: só alguns módulos, conferindo o plano antes
./recon.sh -d example.com -m subdomains,dns,web,tls --dry-run
./recon.sh -d example.com -m subdomains,dns,web,tls
```

<details>
<summary><b>Todas as opções</b> (<code>./recon.sh --help</code>)</summary>

| Opção | Padrão | Descrição |
|---|---|---|
| `-d, --domain` | — | Domínio alvo (obrigatório) |
| `-o, --output DIR` | `$ECHO_OUTPUT_DIR`, `/app/output` (Docker) ou `./output` | Diretório raiz de saída |
| `-p, --profile` | `standard` | `quick`, `passive`, `presales`, `standard`, `deep` |
| `-m, --modules LISTA` | do perfil | Módulos separados por vírgula (substitui o perfil) |
| `--skip LISTA` | — | Módulos a pular |
| `--rate N` | `50` | Requisições/s ao alvo (dnsx, naabu, httpx, katana, nuclei) |
| `--top-ports N` | 100 / 1000 (deep) | `100` ou `1000` |
| `--ports LISTA` | `ECHO_CRITICAL_PORTS` no `presales` | Lista explícita de portas para o naabu (ex.: `80,443,8080`) |
| `--max-minutes N` | `60` (`5` `quick`, `10` `presales`) | Orçamento de tempo; ao estourar, os módulos restantes são pulados |
| `--raio-x` | `auto` | `quick` (fase A), `initial` (fase B), `full` (fase C) ou `off`. `auto` segue o perfil |
| `--skip-dehashed` | desligado (`ECHO_SKIP_DEHASHED=1`) | Ignora a consulta ao DeHashed no Raio-X sem desligar o restante da análise |
| `--zap` | desligado | Habilita ZAP baseline (perfil deep) |
| `--dry-run` | — | Mostra o plano e as dependências, sem enviar tráfego |
| `--check-deps` | — | Verifica as ferramentas e sai |
| `--install` | — | Executa `scripts/install.sh` |
| `--no-banner` | — | Oculta o banner ASCII |
| `--report-lang` | `pt-BR` | `en`, `pt-BR`, `both` |
| `--format` | `both` | `pdf`, `json`, `both`, `none` |
| `--report-dir DIR` | `<scan>/report` | Onde gravar os relatórios |
| `--report-title`, `--client`, `--author` | — | Personalização do relatório |
| `--logo ARQUIVO` | — | PNG/JPG exibido na capa |
| `-V, --version`, `-h, --help` | — | Versão / ajuda |

</details>

## Relatórios

Ao fim de cada execução o ECHO chama [`report/echo_report.py`](report/echo_report.py), que lê o diretório do scan e
grava `report-<idioma>.pdf` e/ou `report-<idioma>.json`. Dá para gerar de novo depois, em outro idioma ou com outra
identidade visual, sem escanear novamente:

```bash
python3 report/echo_report.py --scan-dir output/recon-example.com-2026-11-25-120000 \
  --lang pt-BR --format pdf --client "Example Corp" --author "Blue Team" --logo logo.png
```

| Seção do PDF | Conteúdo |
|---|---|
| Capa | Banner, título, alvo, cliente, autor, perfil, início/término/duração (com fuso UTC), risco geral |
| 1. Sumário executivo | Indicadores, achados por severidade (tabela + gráfico), metadados do scan |
| 2. Módulos executados | Status, duração e resultado de cada módulo |
| 3. Achados | Tabela por severidade + detalhes (descrição, recomendação, evidência, referências) dos críticos/altos/médios |
| 4. Superfície de ataque | Serviços web, portas abertas, certificados TLS, subdomínios, amostra de endpoints JS |
| 5. Metodologia e aviso legal | O que foi executado e seus limites |

Exemplos gerados com dados **fictícios** de `example.com`: [`samples/report-pt-BR.pdf`](samples/report-pt-BR.pdf),
[`samples/report-en.pdf`](samples/report-en.pdf), [`samples/report-pt-BR.json`](samples/report-pt-BR.json).
O formato JSON está em [`docs/REPORT_SCHEMA.md`](docs/REPORT_SCHEMA.md) (`schema: echo-report`, `schema_version: 1.0`).

## API REST

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e ECHO_API_TOKEN="$(openssl rand -hex 24)" \
  -v "$PWD/output:/app/output" echo-scanner serve
```

| Método e caminho | Descrição |
|---|---|
| `GET /api/health` | Saúde + número de scans em execução (sem autenticação) |
| `POST /api/scans` | Inicia um scan. Corpo: `{"domain":"example.com","profile":"presales","report_lang":"both","format":"both","skip_dehashed":false,"client":"…","author":"…","title":"…"}` (`profile`: `quick\|passive\|presales\|standard\|deep`, `raio_x` e `skip_dehashed` opcionais; só `domain` é obrigatório). Retorna `202` com `{"id":"recon-example.com-2026-11-25-120000","status":"running"}` |
| `GET /api/scans` | Lista os IDs de scan |
| `GET /api/scans/{id}` | Em execução: status + progresso dos módulos. Finalizado: resultado JSON completo (subdomains, hosts, urls, js, vulns, nikto, zap, report_files) |
| `GET /api/scans/{id}/report?format=pdf\|json&lang=en\|pt-BR` | Baixa o relatório gerado |
| `GET /api/scans/{id}/raio-x` | Retorna o documento vivo/final `raio-x.json` (`Cache-Control: no-store`) |

```bash
TOKEN=…; API=http://127.0.0.1:8080
curl -s -X POST "$API/api/scans" -H "Authorization: Bearer $TOKEN" -d '{"domain":"example.com","report_lang":"pt-BR"}'
curl -s "$API/api/scans/recon-example.com-2026-11-25-120000" -H "Authorization: Bearer $TOKEN" | jq .status
curl -s -o relatorio.pdf "$API/api/scans/recon-example.com-2026-11-25-120000/report?format=pdf&lang=pt-BR" -H "Authorization: Bearer $TOKEN"
```

Configuração da API: `ECHO_API_TOKEN` (obrigatório — a API se recusa a iniciar sem ele; envie via `Authorization: Bearer <token>` ou `X-API-Key: <token>`), `ECHO_API_ADDR` (padrão `:8080`), `PORT`, `ECHO_MAX_CONCURRENT` (padrão 2; acima disso retorna `429`),
`OUTPUT_DIR`. Nunca exponha a API na internet sem token e TLS (proxy reverso).

- **Sem dados / vazio**: `GET /api/scans` retorna `{"scans":[]}` quando vazio; em `GET /api/scans/{id}`, listas principais vazias ou ausentes (`subdomains`, `hosts.resolved`, `hosts.ports`, `hosts.alive`, `urls`, `js.endpoints`, `vulns`) retornam `null`, enquanto campos opcionais (`profile`, `error`, `modules`, `js.urls`, `nikto`, `zap`, `report_files`) são omitidos; `/report` e `/raio-x` retornam `404` se ainda não existirem.
- **Erros**: JSON `{"error":"…"}` com `400` (JSON/domínio/parâmetro/ID inválido), `401` (token ausente ou inválido), `404` (scan, relatório ou `raio-x.json` ausente), `409` (já há scan rodando para o mesmo domínio), `429` (limite `ECHO_MAX_CONCURRENT` atingido), `500` (erro de SO/execução). Detalhes completos em [`docs/API.md`](docs/API.md).

## Estrutura de saída

```
output/recon-example.com-2026-11-25-120000/
├── status.json              # id, domínio, perfil, horários, status, resultado por módulo
├── recon.log                # log completo do console
├── subdomains.txt           # subdomínios únicos no escopo (+ subdomains/<fonte>.txt)
├── hosts/
│   ├── dns.json             # JSON do dnsx (A/AAAA/CNAME)
│   ├── resolved.txt         # hosts resolvíveis
│   ├── port_targets.txt     # IPs (ou hosts sanitizados) entregues ao naabu
│   ├── ip_host.tsv          # IP e host, para regravar a saída como host:porta
│   ├── ports.txt            # host:porta abertos (após o filtro de "tudo aberto")
│   ├── ports_all_open.txt   # hosts que respondem em ≥80% das portas (firewall/WAF/tarpit)
│   ├── httpx.json           # detalhes da sondagem web
│   ├── wafw00f.json         # identificação de WAF (presales/standard/deep)
│   └── alive.txt            # URLs web ativas
├── tls/tlsx.json            # dados dos certificados
├── urls.txt                 # URLs históricas (waymore)
├── urls/crawl.txt           # URLs rastreadas (katana)
├── js/js_urls.txt           # arquivos JavaScript ativos
├── js/endpoints.txt         # endpoints extraídos do JS
├── js/sourcemaps.txt        # sourcemaps .js.map acessíveis publicamente
├── vulns/nuclei.json|.txt   # achados do Nuclei (JSONL + texto)
├── vulns/takeovers.json     # CNAMEs órfãos e candidatos a Subdomain Takeover
├── vulns/ssh_audit.json     # auditoria de SSH (porta 22)
├── vulns/cloud_buckets.json # buckets públicos S3/GCP/Azure
├── vulns/origin_bypass.json # IPs de origem não-CDN que expõem o site fora do WAF
├── vulns/gitleaks.json      # segredos mascarados encontrados nos JS baixados
├── vulns/trufflehog.json    # segredos verificados em GITHUB_ORG (opcional)
├── vulns/nikto_*.json       # Nikto (deep)
├── raio-x.json              # JSON vivo/final do Raio-X (fases A/B/C)
└── report/
    ├── report-<idioma>.pdf|.json
    └── raio-x.html|.pdf     # Raio-X executivo HTML & PDF (sem nomes de ferramentas)
```

## Configuração

Variáveis de ambiente (as flags da CLI têm prioridade): `ECHO_OUTPUT_DIR`, `ECHO_PROFILE`, `ECHO_RATE`,
`ECHO_TOP_PORTS`, `ECHO_PORTS`, `ECHO_CRITICAL_PORTS`, `ECHO_RAIOX`, `MAX_SCAN_MINUTES`, `REPORT_LANG`,
`REPORT_FORMAT`, `REPORT_TITLE`, `REPORT_CLIENT`, `REPORT_AUTHOR`, `REPORT_LOGO`, `NO_COLOR`, `NO_BANNER`,
além dos ajustes finos (chaves de API e opções do Raio-X em [`.env.example`](.env.example) e [docs/RAIO-X.md](docs/RAIO-X.md)):

| Variável | Padrão | Significado |
|---|---|---|
| `ECHO_CRITICAL_PORTS` | `21,22,25,80,443,445,3306,3389,5432,8080,8443` | Portas do perfil `presales` quando `--top-ports` não é informado |
| `HTTPX_THREADS` / `HTTPX_TIMEOUT` / `HTTPX_RETRIES` | `10` / `15` / `2` | Concorrência, timeout (s) e retentativas da sondagem web |
| `URLS_MAX` | `20000` | Máximo de URLs históricas mantidas |
| `JS_MAX` | `150` | Máximo de arquivos JS baixados para extrair endpoints |
| `CRAWL_DURATION` | `5m` | Tempo máximo de crawling do katana |
| `NUCLEI_TIMEOUT_MIN` | `20` (`5` no `presales`) | Limite de tempo do Nuclei (minutos) |
| `NUCLEI_SEVERITY` | `low,medium,high,critical` (standard) / `info,…` (deep) | Severidades reportadas |
| `NUCLEI_EXCLUDE_TAGS` | `dos,fuzz,…,default-login,…` | Tags que nunca rodam |
| `PORTS_ALLOPEN_PCT` | `80` | % das portas abertas que marca um host como "responde tudo" |
| `ECHO_FORCE_PORTS` | `false` | Varre portas mesmo com proxy fake-IP detectado |
| `DOH_URL` | `https://cloudflare-dns.com/dns-query` | Endpoint DNS-over-HTTPS usado para re-resolver hosts em redes fake-IP |
| `NIKTO_MAX_HOSTS` / `ZAP_MAX_HOSTS` | `5` / `3` | Hosts analisados pelo Nikto / ZAP |
| `SHODAN_API_KEY` / `CHAOS_API_KEY` | vazio | Reforço opcional de Shodan Full API e ProjectDiscovery Chaos na Fase A |
| `HUDSONROCK_API_KEY` / `GITHUB_ORG` | vazio | Chave opcional Hudson Rock e org do GitHub para habilitar `github_leaks` (`trufflehog`) |
| `ECHO_KEV_TTL_HOURS` | `24` | TTL em horas do cache local do catálogo CISA KEV |
| `TZ` (Docker) | `UTC` | Fuso dos horários e relatórios, ex.: `America/Sao_Paulo` |

## Solução de problemas

| Sintoma | Causa / solução |
|---|---|
| Módulo `web` pulado: *"ausente ou é o httpx do Python"* | O CLI `httpx` do Python sobrepõe o da ProjectDiscovery. Instale o httpx da PD (`scripts/install.sh`) e coloque-o antes no `PATH` |
| Todos os hosts com todas as portas abertas | Um firewall/WAF/tarpit responde a todo SYN. O ECHO reduz esses hosts a 80/443 e os lista em `hosts/ports_all_open.txt` |
| *"proxy fake-IP (198.18.0.0/15)"* e `ports` pulado | Sua rede resolve tudo para um proxy transparente (comum em sandboxes e clientes VPN). O ECHO re-resolve os hosts via DoH, mas portas não são confiáveis ali: rode de uma rede normal ou use `ECHO_FORCE_PORTS=true` |
| `ports` com `no valid ipv4 or ipv6 targets` | O naabu não conseguiu transformar a lista em IP. Desde a rev 2026.12.0 a etapa manda os IPs já resolvidos (`hosts/port_targets.txt`). Se realmente não houver alvo, o módulo fica `empty` com o aviso "nenhum alvo resolvível para varredura de portas" e o scan continua. Reconstrua a imagem (`docker build -t echo-scanner .`) |
| `subdomains` mostra `crt.sh:0` | O crt.sh vive sobrecarregado (HTTP 502). O ECHO tenta 4 vezes; as outras fontes continuam |
| Poucos subdomínios | Adicione chaves de API em `~/.config/subfinder/provider-config.yaml` |
| Sem PDF, só JSON | Falta o `reportlab`: `apt install python3-reportlab` (ou `pip install --user reportlab`) |
| `Permission denied` em `output/` | O container roda com UID 1000: `sudo chown -R 1000:1000 output/` |
| Nuclei `no templates provided` | Templates não baixados: `nuclei -ut` (feito automaticamente na 1ª execução e no build da imagem) |

## Contribuindo

1. Crie um branch, mantenha as mudanças focadas e atualize o `CHANGELOG.md`.
2. Rode as mesmas verificações da CI: `shellcheck -x recon.sh entrypoint.sh scripts/install.sh scripts/port_targets.sh tests/test_port_targets.sh tests/test_quick_profile.sh`,
   `bash tests/test_port_targets.sh && bash tests/test_quick_profile.sh`, `go vet ./api && go test ./api`,
   `ruff check report tests`, `python3 -m unittest discover -s tests -p 'test_*.py'` e
   `python3 tests/make_fixture.py /tmp/fx && python3 report/echo_report.py --scan-dir /tmp/fx/recon-example.com-2026-11-25-120000 --lang both`.
3. Para atualizar uma ferramenta, edite `scripts/versions.env`, reconstrua a imagem e rode um scan contra um domínio seu.
4. Use `example.com` (e IPs da RFC 5737) em docs, testes e exemplos — nunca dados reais de clientes.

## Uso legal e ético

O ECHO é destinado a **avaliações de segurança autorizadas** de ativos que você possui ou tem permissão explícita e
por escrito para testar. Mesmo uma varredura "leve" pode ser ilegal sem autorização, pode acionar IDS/IPS e deve
respeitar os termos das fontes de dados de terceiros consultadas. Você é o único responsável pelo uso desta
ferramenta; os autores não se responsabilizam por uso indevido ou danos. Os resultados são automatizados, podem
conter falsos positivos e não substituem um pentest manual.

## Licença

Ainda não há um arquivo de licença. Até que um seja adicionado, todos os direitos são reservados ao autor.
