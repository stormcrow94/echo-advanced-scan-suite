# Changelog

Todas as mudanças relevantes deste projeto. Formato inspirado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [Unreleased]

### Adicionado
- **Controle por scan para pular a consulta ao DeHashed:**
  - Campo booleano opcional `skip_dehashed` em `POST /api/scans` (`api/main.go`), flag `--skip-dehashed` em `recon.sh` e `report/raiox_cli.py`, além da variável de ambiente `ECHO_SKIP_DEHASHED=1` (documentada em `.env.example`, `docs/API.md`, `docs/RAIO-X.md`, `README.md` e `README.pt-BR.md`). Quando ativo, o módulo `credentials` do Raio-X fica `skipped` sem consultar a API do DeHashed e sem desligar o restante da análise.

### Corrigido
- **Compatibilidade do `nuclei` em CPUs Xeon sem `PCLMULQDQ`/`AVX` (ex.: Xeon E5504):**
  - O `Dockerfile` agora compila o `nuclei` (`NUCLEI_VERSION`) com `-tags gofuzz`, selecionando o fallback oficial em Go puro (`github.com/goccy/go-json`) no lugar de `github.com/bytedance/sonic` e eliminando o crash silencioso por `SIGILL`.
  - O `recon.sh` agora verifica código de saída diferente de zero e sinais/panics (`SIG*`, `panic:`, `fatal error:`) em `vulns/nuclei.err`, marcando o módulo como `failed` em caso de falha em vez de reportar `[✔] nuclei: 0 achados`.

## [2.1] - 2026-12-13 (branch `echo2.1`)

### Adicionado
- **Detector de exposição externa à `CVE-2026-142748` (NemesIIS)** (`report/raiox/nemesiis.py`):
  - Identifica sinais externos não intrusivos de Microsoft IIS e ASP.NET clássico (`Server: Microsoft-IIS/*`, `X-AspNet-Version`, `X-Powered-By: ASP.NET`, cookie `ASP.NET_SessionId`, marcadores `__VIEWSTATE`/`.aspx`, rotas `.aspx`/`.ashx`/`.asmx`/`.axd` e eventuais CVEs reportadas) a partir do perfil `presales` (Fases B e C do Raio-X + `echo_report.py`; não executa no `quick`/Fase A).
  - Classifica o resultado de forma honesta (`confirmed` | `potential` com confiança `medium`/`low` | `inconclusive_waf` | `not_detected`), expondo `vulnerable_indication`, `requires_host_validation` e `limitation_note` nos JSONs (`docs/schemas/raio-x-fase-{b,c}-1.0.schema.json`), além de alerta dedicado no HTML e PDF do Raio-X (`report/raiox/view.py`, `report/raiox/htmlreport.py`, `report/raiox/pdfreport.py`) e achado estruturado no `echo_report.py`.

## [2026.12.2] - 2026-12-09 (branch `echo2.0`)

### Adicionado
- **Quick Mode (Fase A) turbinado mantendo janela < 1–2 min:**
  - `crt.sh` (timeout reduzido para 10 s) em paralelo com **CertSpotter** e **ProjectDiscovery Chaos** opcional (`CHAOS_API_KEY`), mais resolução DoH paralela (`A`/`AAAA`/`CNAME`) com detecção automática de **CNAME órfão (Subdomain Takeover)** (`report/raiox/collect.py`, `report/raiox/live.py`).
  - **Inspeção profunda no apex sem tráfego extra (`analyze_apex_probe`)**: nota de cabeçalhos HTTP (`A`–`F`), higiene de cookies (`Secure`/`HttpOnly`/`SameSite`), CORS permissivo, detecção de WAF/CDN, exposição de tecnologias, validade do certificado TLS e `security.txt` / caminhos sensíveis em `robots.txt` (`report/raiox/quick_intel.py`).
  - **Priorização de CVEs (`report/raiox/cve_intel.py`)**: catálogo **CISA KEV** em cache local (24 h) + **FIRST EPSS** (probabilidade de exploração em 30 dias) em todas as fases do Raio-X.
  - **Anti-spoofing de e-mail & SaaS Footprint passivo**: veredito real de spoofing (`SPF` + `DMARC p=none/reject` + `CAA`) e inventário automático de SaaS/terceiros a partir de registros `TXT`/`MX`/`SPF`.
  - **Contexto de infraestrutura & inteligência de ameaças**: ASN/provedor via Team Cymru DNS, expiração RDAP na Fase A, menções em **ransomware.live**, indícios de infostealers (**Hudson Rock Cavalier** opcional) e suporte opcional a **Shodan Full API** (`SHODAN_API_KEY`).
  - **Índice de Postura Externa (`exposure_score`, 0–100 / nota A–F)** + Top 5 riscos priorizados no JSON, HTML e PDF do Raio-X.
- **Novos módulos e ferramentas open-source (`presales`, `standard`, `deep`):**
  - `gitleaks` (`8.30.1`) varrendo localmente arquivos JS baixados no módulo `js` (zero tráfego extra ao alvo, com mascaramento automático de segredos).
  - `alterx` (`0.1.0`) para permutação inteligente de subdomínios nos perfis `standard`/`deep`.
  - `ssh-audit` (`3.9.0`) em hosts com porta 22 aberta (`ssh_audit`).
  - `takeovers` (`report/takeovers.py`) para verificação de Subdomain Takeover (CNAME órfão + fingerprint HTTP).
  - `cloud` (`report/cloud_buckets.py`) para descoberta leve de buckets públicos (AWS S3, GCP Storage, Azure Blob).
  - `report/eol.py` para detecção automática de software em fim de vida útil (EOL) sobre tecnologias detectadas pelo `httpx`.
  - `report/diff.py` para comparação incremental (`diff` / `scan_diff`) contra o último scan concluído do mesmo domínio (com exibição nos relatórios HTML e PDF das Fases B/C).
  - `waf_origin` (`wafw00f` `2.4.2` + `report/origin_bypass.py`) para detecção de WAF e bypass de origem via IPs não-CDN expostos.
  - Verificação de exposição de sourcemaps `.js.map` no módulo `js`.
  - `github_leaks` (`trufflehog` `3.100.1`, opcional via `GITHUB_ORG`) para segredos verificados em repositórios públicos.

## [2026.12.1] - 2026-12-07

### Alterado
- **Avaliação TLS 100% local (`ssl_diagnosis.assessment`):** substituída a chamada externa à API v3 do Qualys SSL Labs (HTTP `441` sem registro e restrições comerciais) por avaliação local com `tlsx` (`-tv -cipher -ex -ss -mm -un` em toda a superfície + `-ve -ce -ct weak,insecure` no apex), achados SSL do Nuclei, OpenSSL 3.5 e verificação de HSTS somente quando `final_url` permanece em HTTPS no mesmo hostname avaliado (`report/raiox/tls_assessment.py`, `report/raiox/live.py`, `report/raiox/collect.py`).
- **Ordenação de aplicações web e resumo de redirects:** `web_sort_key` em `report/echo_report.py` prioriza `2xx`, `401/403` e redirects `https://` antes de redirects `http://`; `applications[]` preserva `location` e `app_title_label` resume destinos de `301`/`302`/`307`/`308` (ex.: SSO/login) sem tokens longos de query.
- **Documentação atualizada:** `README.md`, `README.pt-BR.md` e `docs/RAIO-X.md` atualizados com o comparativo explícito entre `quick` e `presales`, a diferença entre *Subdomínios* (histórico/passivo) e *Hosts resolvidos* (ativos no DNS) e o contrato `ssl_diagnosis.assessment`.

## [2026.12.0] - 2026-12-06

### Adicionado
- **Perfil `presales`** (`subdomains dns ports web tls nuclei`) focado em pré-venda rápida, mantendo `standard` (top 100, todos os 9 módulos) e `deep` intactos: escaneia as 11 portas críticas de `ECHO_CRITICAL_PORTS` (`21,22,25,80,443,445,3306,3389,5432,8080,8443`, aceitando `--ports` explícito), `--max-minutes` padrão `10`, `NUCLEI_TIMEOUT_MIN` padrão `5`, suporte completo na API (`/api/scans`) e entrega da Fase B do Raio-X.
- **Raio-X executivo completo em HTML e PDF (`report/raio-x.html` e `report/raio-x.pdf`)** com view-model compartilhado (`report/raiox/view.py`) espelhando os blocos de `raio-x.json` na paleta VIVA (`#030d48`, `#5808fd`, `#0f5af1`, `#9601f8`, Montserrat e Open Sans). O PDF padrão do ECHO (`report/echo_report.py`) preserva as cores originais da capa (`#0B1220` / `#00E5A8`).
- **Paralelismo determinístico:** fontes de `subdomains` (`subfinder`, `findomain`, `crt.sh`) executam em paralelo no `recon.sh`, e os coletores das fases A, B e C do Raio-X rodam em `ThreadPoolExecutor` com locks em cache/publicador (`report/raiox/io.py`) e mesclagem segura de TLS/SSL Labs (`tests/test_raiox_parallel.py`).
- **Raio-X de Exposição** para a pré-venda da VIVA, em três fases com JSON Schema 1.0 em `docs/schemas/` e exemplos em `docs/examples/`. O perfil `quick` (antes do `passive` na tabela; o `standard` segue como padrão) grava a fase A aos poucos, com `status: running` até `complete`. `presales` e `standard` gravam a fase B e `deep` grava a fase C. `--raio-x` (atalho `--report`) escolhe a fase sem mexer no `--format`.
- **Testes automatizados adicionais:** `tests/test_quick_profile.sh`, `tests/test_raiox_parallel.py`, `tests/test_raiox_render.py` e `tests/test_http_and_cert.py`.

### Alterado
- **Privacidade nos relatórios finais:** removidos nomes de ferramentas de varredura e provedores externos dos textos voltados ao cliente em `raio-x.html`, `raio-x.pdf`, `report-*.pdf`, textos traduzidos do `report-*.json` e `report/viva_catalog.json` (validado por `test_reports_do_not_mention_tool_names`).
- **Sondagem web (`httpx`) mais resiliente:** flags `-t 10 -timeout 15 -retries 2` (configuráveis por `HTTPX_THREADS`, `HTTPX_TIMEOUT` e `HTTPX_RETRIES`).
- **DeHashed fallback:** quando `email:@domínio` retorna HTTP 200 vazio (`total: 0`) mas `domain:` traz e-mails `@domínio`, a contagem principal passa a usar `domain_filtered`.

### Corrigido
- **Pós-quântico e preview de achados:** alvos de `collect_pqc` filtrados apenas para `https://`, strings `<NULL>`/`none` de grupo TLS 1.3 normalizadas para vazio, re-sonda automática quando cache TLS não possui algoritmo do certificado, descarte de entradas `!ServFail`/não-IP no `dnstwist`, e fallback de descrição/remediação/evidência na prévia da fase B via `tags`/severidade.
- **Dockerfile (permissões e templates do Nuclei):** diretório do `waymore` no venv recebe `chown recon:recon` (evitando falha de escrita ao baixar `collinfo.json`), download de `nuclei-templates` movido para antes das cópias de código e com fallback automático via tarball (`codeload.github.com`) quando `api.github.com` retorna 403 rate-limit.
- Fase A: superfície (crt.sh + DNS), portas e CVEs pelo Shodan InternetDB, contagem de credenciais no DeHashed, reputação, indicador pós-quântico e próximos passos lidos de `report/viva_catalog.json`.
- Fase B: sumário do relatório que já existia, três achados com evidência, descrição e correção, `+N achados ocultos`, e-mail (SPF com o limite de 10 lookups, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI, DNSSEC, CAA, STARTTLS, RDAP), cabeçalhos, domínios parecidos e o detalhe pós-quântico por host. SSL Labs só nesta fase.
- Fase C: export documentado para o LUCID (todos os achados, ciclo de vida das credenciais, VIPs, ZAP), sem chamada ao LUCID.
- DeHashed v2 com até duas buscas pagas por scan no mesmo cache (`ECHO_CACHE_TTL_HOURS`, padrão 24 h). A contagem principal tenta `email:.*@domínio` (regex) e, se a API devolver 400, `email:@domínio` sem curinga; as duas 400 não gastam crédito. Se as duas falharem, os e-mails `@domínio` saem da página `domain:` (`basis: domain_filtered`). O total cru de `domain:` fica em `mentions`. Senha mascarada. Sem `DEHASHED_API_KEY` o módulo fica `skipped`.
- InternetDB e o restante do transporte HTTP enviam `User-Agent: ECHO-RaioX (vivasecurity.com.br)`. Falha do InternetDB grava o status HTTP e o motivo em `internetdb_detail`.
- A sonda TLS lê o certificado sem `-brief` (algoritmo e tamanho da chave). A imagem instala `openssh-client` para o KEX do SSH.
- Datas de vazamento para as fases B e C a partir de `GET /data-wells` (paginação `page` e `count`), em cache versionado por `ECHO_BREACH_CATALOG_TTL_DAYS` (padrão 7), com backoff em 429. Sem data no DeHashed, usa a lista pública do Have I Been Pwned. Coletânea marca `date_kind: publication`.
- OpenSSL 3.5.10 na imagem, só como CLI em `/opt/openssl`, para testar o grupo `X25519MLKEM768` (0x11EC). A libssl do Ubuntu 24.04 continua a 3.0.
- Visual da VIVA nos PDF/HTML: `#030d48`, `#5808fd`, `#0f5af1`, `#9601f8`, Montserrat e Open Sans.

### Corrigido
- **Etapa de portas**: o naabu 2.7 não usa os A/AAAA que o dnsx já gravou. Ele resolve de novo cada linha de `-l` com resolvers públicos (UDP/53) e, sem `-system-resolver`, ignora o DNS do container (`127.0.0.11` no Docker Desktop). Se nenhuma linha vira IP, o processo termina com `[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found` e o ECHO marcava o módulo como `failed`. Agora `hosts/port_targets.txt` leva os IPs já resolvidos (deduplicados, sem esquema e sem CR) e `hosts/ip_host.tsv` devolve `host:porta` em `ports.txt`. Sem alvo válido, o módulo fica `empty` com o aviso "nenhum alvo resolvível para varredura de portas" e o pipeline segue. Com `ECHO_FORCE_PORTS=true` depois de um proxy fake-IP, a varredura usa os IPs obtidos via DoH.

### Adicionado
- `.gitattributes` com `eol=lf` para um checkout no Windows não reintroduzir CRLF nos scripts (`/usr/bin/env: 'bash\r'`).
- `tests/test_port_targets.sh`: geração da lista de alvos e o caso vazio, sem varredura real (mocks e IPs da RFC 5737).

## [2026.11.2] - 2026-11-26

### Corrigido
- **waymore no Docker**: a instalação como root não usa mais `pip --user` (o usuário `recon` não
  importava as dependências e o módulo `urls` saía vazio). O pacote vai para um venv compartilhado
  (`$OPT_DIR/venv`, no Docker `/opt/echo/venv`), com symlink em `$PREFIX/bin` e permissão `a+rX`.
  O fallback do reportlab como root também instala no Python do sistema, não no user-site.
- **API**: `OUTPUT_DIR` relativo é resolvido para caminho absoluto antes de passar `--output` e
  de definir o cwd do `recon.sh`, evitando que os scans gravem em `<output>/<output>/<id>`.
- **API**: o identificador do scan ganha um sufixo `-nN` se o diretório (ou um scan em execução)
  já existir no mesmo segundo, para não sobrescrever artefatos de uma execução anterior.

## [2026.11.1] - 2026-11-26

### Alterado
- O módulo `urls` passou a usar **[waymore](https://github.com/xnl-h4ck3r/waymore) 8.9** no lugar do **gau**.
  O gau ainda recebe commits, mas não tinha release desde outubro de 2024. O waymore é chamado em `-mode U`
  (só URLs, sem baixar respostas arquivadas), inclui subdomínios por padrão e não exige chaves de API.
  A saída continua em `urls.txt` para o relatório e o módulo `js`. Instalação via `pip`/`pipx` (versão em
  `scripts/versions.env`).

## [Revisão completa 2026.11] - 2026-11-25

Revisão geral do projeto: ferramentas atualizadas ou substituídas, bugs corrigidos, sistema de relatórios novo e
documentação reescrita.

### Adicionado
- **Relatórios PDF e JSON** gerados ao fim de cada execução (`report/echo_report.py`): idioma `en`, `pt-BR` ou
  ambos (`--report-lang`), formato `pdf|json|both|none` (`--format`), diretório (`--report-dir`) e personalização
  (`--report-title`, `--client`, `--author`, `--logo`). PDF com capa, sumário executivo, gráfico de severidade,
  módulos, achados detalhados, superfície de ataque e metodologia. JSON com schema estável documentado em
  `docs/REPORT_SCHEMA.md`. Exemplos com dados fictícios em `samples/`.
- Módulos novos: **`tls`** (tlsx: certificado expirado, autoassinado, nome divergente, não confiável, TLS < 1.2),
  **`crawl`** (katana com parsing de JS, robots e sitemap) e **crt.sh** como fonte de subdomínios.
- **Perfis** `passive`, `standard` (padrão) e `deep`; `--modules`, `--skip`, `--rate`, `--top-ports`,
  `--max-minutes`, `--dry-run`, `--check-deps`, `--install`, `--no-banner`, `--version`, `--help`.
- Banner ASCII na inicialização (desliga com `--no-banner`; cores desligam com `NO_COLOR` ou fora de terminal).
- `status.json` com o resultado de cada módulo (`ok`, `empty`, `skipped`, `failed`), duração e motivo.
- Detecção de hosts que "respondem em todas as portas" (firewall/WAF/tarpit) e de redes com proxy **fake-IP**
  (198.18.0.0/15): nesse caso os hosts são re-resolvidos via DNS-over-HTTPS e a varredura de portas é pulada,
  evitando milhares de falsos positivos.
- `scripts/install.sh` (Debian/Ubuntu e RHEL, amd64/arm64) e `scripts/versions.env` com versões fixadas, usados
  também pelo Dockerfile.
- API: token bearer opcional (`ECHO_API_TOKEN`), limite de scans simultâneos (`ECHO_MAX_CONCURRENT`, `429`),
  `GET /api/health`, `GET /api/scans/{id}/report`, parâmetros `profile`, `report_lang`, `format`, `title`,
  `client`, `author` no `POST /api/scans`, progresso por módulo e testes (`go test ./api`).
- CI no GitHub Actions: ShellCheck, gofmt/vet/test/build, ruff, geração de relatório de teste, build e smoke test
  da imagem Docker.
- Banner (`assets/banner.png`) e social preview (`assets/social-preview.png`), README em inglês e pt-BR.

### Alterado
- Imagem base `ubuntu:22.04` → `ubuntu:24.04`; API compilada em estágio separado (`golang:1.26`).
- Ferramentas instaladas a partir dos binários oficiais nas versões de `scripts/versions.env`
  (subfinder 2.17.0, dnsx 1.3.1, naabu 2.7.0, httpx 1.12.0, tlsx 1.5.0, katana 1.8.0, nuclei 3.11.1, gau 2.2.4,
  findomain 11.0.0, nikto 2.6.1) em vez de `go install ...@latest`.
- **Nuclei** roda uma única vez (JSONL; o `.txt` é derivado dele) com pastas de templates válidas no layout atual
  (`http/misconfiguration`, `http/exposures`, `http/exposed-panels`, `http/takeovers`, `ssl`, `dns`, severidade
  low+; tecnologias vêm do httpx), um alvo por host:porta, sem interactsh no perfil standard e com as tags `dos`, `fuzz`, `intrusive`, `bruteforce`,
  `default-login` etc. excluídas. O perfil deep usa o profile `recommended`.
- **naabu** usa connect scan quando não é root (o container roda como usuário sem privilégio), `-exclude-cdn` e
  taxa limitada; padrão top 100 (top 1000 no deep).
- **httpx** grava JSON com status, título, servidor, tecnologias, IP e CDN; varre portas não padrão encontradas.
- **gau** consulta o domínio com `--subs` uma vez (antes rodava por host vivo) e não descarta mais `.js`.
- **Nikto** só no perfil deep, com `-Tuning x6` (sem testes de DoS), `-maxtime` e pausa entre requisições.
- IDs de scan agora incluem a hora (`recon-<domínio>-AAAA-MM-DD-HHMMSS`), permitindo vários scans no mesmo dia.
  A API continua aceitando o formato antigo `recon-<domínio>-AAAA-MM-DD`.
- Erros da API agora são JSON (`{"error": "..."}`).
- Diretório de saída configurável (`-o`, `ECHO_OUTPUT_DIR`); antes era fixo em `/app/output`.

### Removido
- **assetfinder** (sem manutenção; no teste só trouxe o domínio raiz além do que o subfinder já encontra).
- **amass** (a v4 passiva retornou 0 resultados; a v5 exige o engine/servidor próprio e não se encaixa no pipeline).
- **waybackurls** (coberto pelo provider `wayback` do gau) e **getJS** (era usado de forma errada e foi substituído
  por katana + extração própria de endpoints).
- **anew** e **nmap** (não eram necessários / não eram usados).

### Corrigido
- **Build do Docker quebrado**: Go 1.25.7 + `@latest` falhava porque as ferramentas atuais exigem Go ≥ 1.26
  (e o getJS, sem `go.mod`, não consegue trocar de toolchain).
- **Nuclei não rodava nenhum template**: as pastas `technologies,cves,...` não existem mais na raiz do
  nuclei-templates (`no templates provided for scan`) e o erro era escondido por `2>/dev/null`. Também rodava duas
  vezes (texto e JSON), dobrando o tráfego.
- Análise de JS nunca encontrava arquivos vindos do gau (`--blacklist ...,js,...` removia todos os `.js`) e o
  getJS recebia URLs de JS como se fossem páginas.
- Com `set -e`, uma falha do dnsx/naabu/httpx (ou arquivo de saída inexistente) abortava o scan inteiro.
- O scan terminava com erro quando não havia subdomínios/hosts vivos; agora o módulo fica `empty` e o relatório
  é gerado mesmo assim.
- `MAX_SCAN_MINUTES` era lido mas nunca aplicado; agora é um orçamento de tempo real.
- O `-h/--help` e `--install` citados no README não existiam; argumentos só eram aceitos como exatamente `-d X`.
- API: validação fraca de domínio (aceitava valores como `-h`, que viravam argumento do `recon.sh`), sem
  autenticação, sem limite de concorrência, data obtida via `exec date`.
- `useradd -u 1000` falharia no Ubuntu 24.04 (UID já usado pelo usuário `ubuntu`).
- O `httpx` do Python (mesmo nome) era aceito como se fosse o da ProjectDiscovery.

## [2.2] - 2025

- Versão anterior: recon com subfinder/assetfinder/findomain/amass, dnsx, naabu, httpx, waybackurls/gau, getJS,
  nuclei, nikto e ZAP opcional; API REST em Go.
