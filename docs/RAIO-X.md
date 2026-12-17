# RAIO-X DE EXPOSIÇÃO — ECHO

Documento da pré-venda da VIVA Security. O site (vivasecurity.com.br) não é deste repositório: o orquestrador chama o container e lê os JSON. O perfil `standard` continua sendo o padrão.

A correção de portas do naabu, já nesta branch, permanece. O teste dela é `tests/test_port_targets.sh`.

## Fases

Cada fase é um JSON com `schema_version` `1.0`, `phase`, `domain`, `generated_at` (ISO 8601 com fuso), `status` (`running`, `complete` ou `failed`) e `modules` (`ok`, `empty`, `skipped` ou `failed`). Schemas em `docs/schemas/`, exemplos com `example.com` em `docs/examples/`.

| Fase | Quando sai | Arquivo vivo |
|---|---|---|
| A | perfil `quick`, ou `--raio-x quick` | `raio-x.json` (também `raio-x-a.json`, `report/raio-x.html` e `report/raio-x.pdf`) |
| B | perfis `presales` ou `standard`, ou `--raio-x initial` | `raio-x.json` (também `raio-x-b.json`, `report/raio-x.html` e `report/raio-x.pdf`) |
| C | perfil `deep`, ou `--raio-x full` | `raio-x.json` (também `raio-x-c.json`, `report/raio-x.html` e `report/raio-x.pdf`) |

`--report quick|initial|full|off` é atalho de `--raio-x` e não altera `--format`. `auto` (padrão) segue a tabela (`quick`→A, `presales`/`standard`→B, `deep`→C, `passive`→off). `--raio-x off` desliga.

A fase A é regravada a cada módulo, em arquivo temporário no mesmo diretório e `rename` (com lock por PID/thread). Enquanto corre, `status` é `running`. No fim, `complete`. O site pode ler o arquivo montado em `output/` ou `GET /api/scans/{id}/raio-x` (cabeçalho `Cache-Control: no-store`).

Ao fim de qualquer fase, o `report/raiox_cli.py` também gera **HTML e PDF executivos completos** em `<scan>/report/raio-x.html` e `<scan>/report/raio-x.pdf` (espelhando os blocos do JSON com a identidade visual da VIVA: `#030d48`, `#5808fd`, `#0f5af1`, `#9601f8`, Montserrat e Open Sans). Os relatórios voltados ao cliente final (`raio-x.html`, `raio-x.pdf` e os textos legíveis de `report-*.pdf`/`.json`) omitem nomes de ferramentas internas e provedores externos, regra verificada automaticamente em `tests/test_raiox_render.py`. O PDF padrão do ECHO (`report/echo_report.py`) preserva a capa escura original (`#0B1220` / `#00E5A8`).

Os coletores das fases A, B e C rodam em paralelo (`ThreadPoolExecutor` com ordem determinística na saída e proteção de escrita no cache e na mesclagem de TLS/PQC), assim como as fontes do módulo `subdomains` no `recon.sh`.

### Perfil `presales` (Fase B rápida)

Entre o `quick` (segundos/poucos minutos, só passivo + apex) e o `standard` completo (top 100 portas, `urls`, `crawl`, `js` e Nuclei de até 20 min), o perfil **`presales`** executa `subdomains dns ports web tls nuclei` focado em pré-venda (janela típica de ~6–11 min em cache frio, variando conforme o tamanho da superfície e o timeout do Nuclei), preservando o `standard` e o `deep` intactos:

- Portas limitadas às 11 portas críticas definidas em `ECHO_CRITICAL_PORTS` (`21,22,25,80,443,445,3306,3389,5432,8080,8443`, sobrescrevíveis por `--ports` ou `--top-ports`).
- `--max-minutes` padrão `10` e `NUCLEI_TIMEOUT_MIN` padrão `5`.
- Sondagem web do `httpx` ajustada para resiliência (`-t 10 -timeout 15 -retries 2`, via `HTTPX_THREADS`, `HTTPX_TIMEOUT` e `HTTPX_RETRIES`).
- Gera normalmente `report/report-*.pdf|.json` e a Fase B completa do Raio-X (`raio-x.json`, `report/raio-x.html`, `report/raio-x.pdf`).

### Principais diferenciais: `quick` (Fase A) vs. `presales` (Fase B)

| Critério | `quick` (Fase A) | `presales` (Fase B) |
|---|---|---|
| **Tempo típico (cache frio)** | **~15–25 s** (`--max-minutes` 5) | **~6–11 min** (`--max-minutes` 10) |
| **Descoberta de subdomínios** | Paralelo: `crt.sh` (10 s) + CertSpotter + Chaos opcional (teto `crt_max = 30`), sem `subfinder`/`findomain` | Paralelo: `subfinder` + `findomain` + `crt.sh` (sem teto artificial) |
| **Resolução DNS e ativos vivos** | DoH paralelo (`A`/`AAAA`/`CNAME`) nos até 30 nomes + CNAME órfão | `dnsx` valida toda a lista, separa **Subdomínios totais** vs. **Hosts resolvidos** e `takeovers.py` testa takeover via HTTP |
| **Portas e serviços web** | Passivo via Shodan InternetDB + CISA KEV/EPSS + GET/TLS profundo no apex (headers, cookies, CORS, WAF/CDN, `security.txt`, cert) | Varredura ativa nas 11 portas críticas (`naabu`), `ssh-audit`, `cloud`, `httpx`, `waf_origin` (`wafw00f` + bypass de origem) e ordenação `2xx`→`401/403`→redirects `https://` |
| **Diagnóstico TLS e nota** | Handshake TLS + PQC + validade do certificado no apex | `tlsx` em todos os endpoints HTTPS (`certificates[]`) + nota `ssl_diagnosis.assessment` (`A+` a `F`/`T`) + PQC multi-host |
| **Vulnerabilidades** | Sem Nuclei (exibe CISA KEV/EPSS se houver CVEs passivas + chamada comercial) | Nuclei (low+, até 5 min), EOL (`eol.py`), takeovers/buckets/WAF origin + prévia de 3 achados (`+N achados ocultos`) |
| **E-mail, cabeçalhos, ameaças e score** | Anti-spoofing (SPF/DMARC/CAA/DNSSEC) + DNSBL + SaaS footprint + ASN/RDAP + `ransomware.live`/infostealers + Exposure Score (`0–100`/`A–F`) | Completo: SPF (10 lookups), DKIM, DMARC, MTA-STS, TLS-RPT, BIMI, CAA, STARTTLS, RDAP, headers HTTP, `dnstwist`, SaaS footprint, `scan_diff` e Exposure Score |

> [!NOTE]
> **Por que a contagem de subdomínios pode parecer diferente entre `quick` e `presales`?**
> - O `quick` lê até **30 nomes históricos de certificados no `crt.sh`**, misturando subdomínios ativos e registros antigos que não resolvem mais no DNS. Além disso, o `crt.sh` oscila (HTTP 502 / *rate limit*), podendo devolver só o apex quando falha.
> - O `presales` descobre **mais subdomínios** (combinando `subfinder`, `findomain` e `crt.sh`) e separa claramente nos KPIs: **Subdomínios** (total descoberto no escopo, incluindo histórico) e **Hosts resolvidos** (apenas o que tem IP ativo no DNS hoje e segue para portas/web/TLS). Na tabela de amostra do PDF/HTML, exibe até 10/12 linhas priorizando os hosts resolvidos; a lista integral vai em `raio-x.json`.

### Fase A — perfil `quick`

Meta de poucos minutos. `--max-minutes` nasce em 5 nesse perfil e pode ser alterado. Não há crawling, varredura de portas, Nuclei, Nikto nem ZAP. O único contato com o alvo é um handshake TLS e um GET simples no apex, mais a sonda de troca de chaves.

- Superfície: Certificate Transparency em paralelo (`crt.sh` com timeout de 10 s + CertSpotter + `CHAOS_API_KEY` opcional) e DoH paralelo (`A`/`AAAA`/`CNAME`), já sinalizando CNAMEs órfãos (`dangling_cnames`).
- Inspeção profunda no apex (`target_probe`): nota de cabeçalhos HTTP (`A`–`F`), higiene de cookies, CORS, WAF/CDN, tecnologias expostas, `security.txt`, caminhos sensíveis em `robots.txt` e dias restantes do certificado TLS.
- Portas e CVEs: Shodan InternetDB (`https://internetdb.shodan.io/<ip>`), com `User-Agent: ECHO-RaioX (vivasecurity.com.br)`, enriquecido com **CISA KEV** (cache local de 24 h em `output/.cache/catalog/cisa-kev.json`, sem chave) e **FIRST EPSS** (sem chave) em `cve_intel`.
- Credenciais: número principal da busca `email:*@domínio` (total de registros e e-mails únicos @domínio). A busca `domain:` fica em `mentions`, com o rótulo "registros que citam o domínio". Senha não entra neste JSON.
- Reputação & SaaS footprint: veredito real de anti-spoofing (SPF/DMARC/CAA/DNSSEC), inventário passivo de SaaS/terceiros (`saas_footprint`), DNSBL e, se houver chave, Safe Browsing, URLhaus, VirusTotal e AbuseIPDB (reforço opcional).
- Infraestrutura & Ameaças (`infra`, `threat_intel`): ASN/organização via Team Cymru DNS, expiração de domínio via RDAP, menções em `ransomware.live` (sem chave), indícios de infostealers via Hudson Rock Cavalier OSINT (sem chave; reforço opcional via `HUDSONROCK_API_KEY`) e Shodan Full opcional (`SHODAN_API_KEY`).
- Indicador pós-quântico: `ready` (pronto), `partial` (parcial) ou `not_ready` (não pronto).
- Índice de Postura Externa (`exposure_score`): nota ponderada `0–100` (`A`–`F`) e Top 5 riscos priorizados, também calculado nas Fases B e C (considerando cabeçalhos HTTP, EOL e severidades).
- Comparação incremental (`scan_diff` nas Fases B e C): compara contra o último scan completo não-`quick` do mesmo domínio em `output/` (`report/diff.py`) e renderiza no HTML/PDF.
- Conclusão, metodologia e próximos passos, com serviços e contatos da VIVA lidos de `report/viva_catalog.json`.

### Fase B — relatório inicial

Reaproveita o scan do `standard` (a janela prática continua na casa de 20 a 30 minutos, limitada por `--max-minutes`) e o cache do mesmo domínio.

- Superfície e a tabela-resumo que o PDF do ECHO já usa (`summary` e `summary_table`).
- Aplicações e certificados.
- Diagnóstico SSL/TLS local (`tlsx` com `-ve -ce`, achados SSL do Nuclei, HSTS e OpenSSL), calculando nota (`A+` a `F`/`T`) em `ssl_diagnosis.assessment` sem depender de API externa. RSA e tamanho de chave são informativos.
- Três achados com evidência, descrição e correção, e o texto `+N achados ocultos`.
- Total de e-mails únicos @domínio e os dois ou três vazamentos mais recentes da página, ordenados pela data do catálogo. Sem data, ficam no fim. Senha sempre mascarada. Coletânea marca `date_kind: publication` (data de divulgação, não a do vazamento original).
- E-mail e DNS: SPF (incluindo a falha de mais de 10 lookups da RFC 7208), DKIM nos seletores comuns, DMARC (`p=none` e `rua`), MTA-STS, TLS-RPT, BIMI, DNSSEC (presença de DS, sem validar a cadeia inteira), CAA, STARTTLS e certificado nos MX, DNSBL e expiração do domínio via RDAP.
- **Superfície, aplicações e prévia:** aplicações web ordenadas por relevância (`2xx` → `401/403` → redirects `https://` → `4xx/5xx` → redirects `http://`), preservando `location` com resumo limpo de destino de redirect (ex.: SSO/login) sem expor tokens longos na tabela; alvos pós-quânticos filtrados apenas para `https://`, entradas de cache TLS sem algoritmo são re-sondadas e a prévia de achados da fase B gera fallback automático por severidade/tags caso o template omita descrição, remediação ou evidência.
- **Diagnóstico TLS e HSTS:** a nota (`ssl_diagnosis.assessment.grade`) avalia o domínio principal (`apex`) e só contabiliza `HSTS` para `A+` quando a resposta final em HTTPS (`final_url`) permanece no mesmo hostname avaliado (evitando herança indevida via redirect para `www` ou outro domínio). Os certificados individuais de todos os subdomínios seguem detalhados em `certificates[]`.
- **Cabeçalhos e lookalikes:** cabeçalhos HTTP de segurança, domínios parecidos (`dnstwist` em `--registered`, só DNS, descartando respostas `!ServFail` ou não-IP; sem o binário, um gerador interno com o mesmo critério) e o pós-quântico por host.
- **Indicador NemesIIS (`CVE-2026-142748`):** a partir do perfil `presales` (Fases B e C + `echo_report.py`, fora do `quick`), avalia indícios externos não intrusivos de Microsoft IIS e ASP.NET clássico (`Server: Microsoft-IIS/*`, `X-AspNet-Version`, `X-Powered-By: ASP.NET`, `ASP.NET_SessionId`, `__VIEWSTATE`, rotas `.aspx`/`.ashx`/`.asmx`/`.axd` e eventuais CVEs reportadas), classificando `status` em `confirmed` | `potential` (`confidence`: `medium` ou `low`) | `inconclusive_waf` | `not_detected`, com `vulnerable_indication`, `requires_host_validation` e `limitation_note` explicando a necessidade de validação interna no servidor.

### Fase C — export do LUCID

Todos os achados, credenciais com ciclo de vida, VIPs e triagem, e os alertas do ZAP. O campo `lucid.integrated` é `false`: o JSON é o contrato de importação, e o ECHO não chama o LUCID. Se a fase B já rodou dentro do TTL, `ssl_diagnosis.assessment` entra pelo cache.

As fases B e C não repetem as buscas do DeHashed. O cache das buscas fica em `output/.cache/<domínio>/` (ou `ECHO_CACHE_DIR`), com TTL `ECHO_CACHE_TTL_HOURS` (padrão 24). O catálogo de datas é outro arquivo, em `output/.cache/catalog/`, com TTL `ECHO_BREACH_CATALOG_TTL_DAYS` (padrão 7).

## DeHashed

`POST https://api.dehashed.com/v2/search`, cabeçalho `Dehashed-Api-Key`, corpo `{query, page, size, wildcard, regex, de_dupe}`. No máximo duas consultas por scan, as duas na primeira página (`size` 100, `de_dupe` true, `regex` false):

1. E-mails do domínio. `email:*@domínio` com `wildcard: true` começa o termo com curinga e a v2 responde `400 {"error": "Issue with query format"}` (não gasta crédito). A documentação não aceita wildcard e regex ao mesmo tempo, e o curinga não pode abrir o termo. O código tenta, nesta ordem, no máximo duas candidatas; a primeira que responder 200 é a contagem principal (`basis: email`):
   - `email:.*@domínio` com `regex: true` e `wildcard: false` (os pontos do domínio escapados, por exemplo `email:.*@jsl\.com\.br`);
   - `email:@domínio` com `regex: false` e `wildcard: false` (termo sem curinga, por exemplo `email:@jsl.com.br`).
   Se as duas voltarem 400 — ou se `email:@domínio` responder 200 com `total: 0` enquanto a consulta `domain:` traz e-mails `@domínio` —, o número principal passa a ser os e-mails `@domínio` filtrados da página do `domain:`, contados no cliente, com `basis: domain_filtered`. O `detail` inclui o corpo do erro da API quando aplicável. Não há terceira busca.
2. Menções: `query` `domain:domínio`, sem curinga. O total vai em `credentials.mentions`, com o rótulo "registros que citam o domínio". Essa busca também conta combolists e registros que só citam o site, então o número fica inflado e não é a contagem de credenciais.

As duas respostas ficam no mesmo cache do domínio. Erros 401, 403 (sem crédito) e 429 na busca de e-mail marcam o módulo `failed` e não gravam cache. Se só a busca `domain:` falha, a de e-mail permanece em cache e a próxima execução tenta de novo só a que faltou. Sem `DEHASHED_API_KEY` — ou ao passar `--skip-dehashed` / `ECHO_SKIP_DEHASHED=1` (na API: `"skip_dehashed": true` em `POST /api/scans`) —, o módulo fica `skipped` sem consultar o DeHashed e sem desligar o restante do Raio-X. A chave não vai para log, exceção, cache nem JSON. Senha e hash não são armazenados; a senha sai mascarada.

### Datas dos vazamentos

`/v2/search` não devolve data. A fonte principal é o catálogo gratuito `GET https://api.dehashed.com/data-wells` (o caminho `/v2/data-wells` responde 404), com o mesmo cabeçalho `Dehashed-Api-Key`. A paginação documentada usa `page` (a partir de 1) e `count` (20 ou 50; o ECHO pede 50) e segue enquanto `next_page` for true. O catálogo completo entra em cache local versionado (`schema_version` 1.0) e não é baixado de novo dentro do TTL. Resposta 429 espera 1 s, 2 s, 4 s e 8 s antes de desistir daquela página; sem o catálogo inteiro, o arquivo não é gravado e a próxima execução tenta outra vez.

O cruzamento é `database_name` com `name`, depois de minúsculas e de tirar pontuação e espaços repetidos. Se não houver data no DeHashed, entra a lista pública do Have I Been Pwned: `GET https://haveibeenpwned.com/api/v3/breaches`, sem chave, com `User-Agent: ECHO-RaioX (vivasecurity.com.br)` e o campo `BreachDate`, também em cache. Sem correspondência, `date_source` é `unknown`, a descrição é "Data desconhecida." e o item vai para o fim da ordenação.

Coletâneas e combolists (ALIEN TXTBASE, Collections, Naz.API, Cit0day, ou quando o nome ou a descrição trazem collection, combolist ou compilation) ficam com `date_kind: publication`. O texto do relatório diz que é a data de divulgação, não a do vazamento original. Nos demais casos com data, `date_kind` é `breach`. Cada vazamento leva `breach_date`, `date_kind`, `date_source` (`dehashed`, `hibp` ou `unknown`) e `description`. A fase B ordena por data e mostra os três mais recentes. A fase C lista todos, com data.

As outras integrações seguem a mesma regra: sem a chave, ou se a chamada falha, o módulo fica `skipped` ou `failed` e o pipeline continua. Os nomes estão em `.env.example`, sem valor.

## Pós-quântico

O risco de colher agora e decifrar depois está na troca de chaves, não na assinatura do certificado. O teste pede o grupo híbrido `X25519MLKEM768` (IANA `0x11EC`) com:

```text
openssl s_client -groups X25519MLKEM768 -tls1_3 -connect host:443 -servername host
```

Também medimos TLS 1.3 (normalizando `<NULL>`/`none` para vazio quando não há grupo negociado), o algoritmo e o tamanho da chave do certificado (só informação) e o KEX do SSH exposto (`mlkem768x25519-sha256` ou `sntrup761x25519-sha512`). A recomendação no JSON é habilitar a troca híbrida e fazer o inventário criptográfico, com referência ao NIST FIPS 203.

O Ubuntu 24.04 entrega OpenSSL 3.0.13. Esse CLI não conhece o grupo, que entrou no OpenSSL 3.5. A imagem compila o **3.5.10** (patch de 1º de dezembro de 2026 da linha LTS 3.5, suporte até 2030) em `/opt/openssl` e aponta `ECHO_OPENSSL` para ele. A libssl do sistema não é trocada, para os outros pacotes continuarem linkados na 3.0. Sem OpenSSL 3.5 no `PATH` (instalação nativa), o módulo pós-quântico fica `skipped` em vez de derrubar o scan.

## internet.nl e AbuseIPDB

**internet.nl não entra.** A API deles dispara um teste ativo que leva vários minutos e estoura o orçamento do `quick`. O tráfego sai da infraestrutura deles, o que é outra conversa de autorização. A fase B já cobre o que o internet.nl é conhecido por mostrar nesse recorte (SPF acima de 10 lookups, DKIM, DMARC, DNSSEC, STARTTLS). Se um cliente quiser o selo independente, o caminho é uma flag explícita, desligada por padrão, só na fase B — não está implementada.

**AbuseIPDB fica opcional, como reforço.** O sinal padrão de reputação é DNSBL (Spamhaus ZEN e SpamCop), sem chave e sem cota. O AbuseIPDB repete parte disso e gasta cota; com `ABUSEIPDB_API_KEY` ele olha poucos IPs do apex e não segura o restante do Raio-X. Sem a chave, o bloco fica `skipped`.

## Validar no Docker Desktop (Windows)

Na raiz do repositório, no PowerShell. Estes comandos não varrem domínio de terceiro e não chamam DeHashed, Shodan nem crt.sh. Os testes usam mocks e o endereço de documentação `example.com`.

```powershell
docker build -t echo-scanner .
docker run --rm --entrypoint /opt/openssl/bin/openssl echo-scanner version
docker run --rm --entrypoint /opt/openssl/bin/openssl echo-scanner list -tls1_3 -tls-groups
docker run --rm echo-scanner -d example.com -p quick --dry-run --no-banner
docker run --rm echo-scanner -d example.com -p presales --dry-run --no-banner
docker run --rm echo-scanner -d example.com --dry-run --no-banner
docker run --rm --entrypoint bash -v "${PWD}:/work:ro" -w /work echo-scanner -c "bash tests/test_quick_profile.sh && bash tests/test_port_targets.sh"
docker run --rm --entrypoint bash -v "${PWD}:/work:ro" -w /work echo-scanner -c "pip install -q --target /tmp/pydeps jsonschema ruff && /tmp/pydeps/bin/ruff check --no-cache report/ tests/test_echo2_features.py && PYTHONPATH=/tmp/pydeps python3 -m unittest discover -s tests -p 'test_*.py'"
```

O que precisa aparecer:

- `openssl version` mostra `OpenSSL 3.5`.
- A lista de grupos TLS 1.3 contém `X25519MLKEM768`.
- O dry-run do `quick` lista só o módulo `raiox`, orçamento de 5 min e `Raio-X: quick`. Não lista `ports`, `crawl`, `nuclei`, `nikto` nem `zap`.
- O dry-run do `presales` lista `subdomains dns takeovers ports ssh_audit cloud web waf_origin tls nuclei`, orçamento de 10 min e `Raio-X: initial`.
- O dry-run sem `-p` continua `standard`, com `Raio-X: initial`.
- Os testes de portas, perfis, paralelismo e renderização passam (`OK`).

Um scan de verdade só em domínio autorizado, com `output/` montado em `/app/output` e a API em `127.0.0.1:8080`:

```powershell
docker run --rm -d --name echo-api -p 127.0.0.1:8080:8080 -e ECHO_API_TOKEN="troque-por-um-token-seguro" -v "${PWD}/output:/app/output" echo-scanner serve
```

`POST /api/scans` com `{"domain":"...","profile":"quick"}`. Enquanto `raio-x.json` estiver `running`, os números já podem ir para o site.

## Pendências

- internet.nl, se um dia for pedido, só com flag desligada por padrão.
- DeHashed não pagina a busca: acima de 100 registros o `total` está certo, os e-mails únicos e as datas saem da primeira página, e o ciclo de vida cobre essa página.
- O catálogo data-wells só é gravado quando a paginação termina (`next_page` false). Um 429 no meio adia o cache para a próxima execução.
- DKIM olha seletores comuns, não um inventário do provedor.
- DNSSEC confere DS no pai e não valida a cadeia.
- A avaliação TLS local (`tlsx` no apex + `tlsx.json` + Nuclei SSL) depende da resposta do host na porta 443; quando indisponível, o módulo fica `empty`/`skipped` sem derrubar a fase B.
- VIP é heurística no local-part (e na lista `VIVA_VIP_EMAILS`), não um diretório de pessoas.
- Não há teste de integração contra alvo real no CI, de propósito.
