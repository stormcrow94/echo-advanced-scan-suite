# Raio-X de Exposição — ECHO

Produto de pré-venda da [VIVA Security](https://vivasecurity.com.br). O front do site não faz parte deste
repositório: ele consome a API. Os textos para quem lê o resultado estão em português.

## Modos

| Perfil | Tempo padrão | Tier do relatório | O que entrega |
|---|---|---|---|
| `demo` | 4 min | `demo` | Superfície leve (subdomínios, DNS, portas 22/80/443/8080/8443/3389, tecnologias), credenciais, reputação, conclusão e próximos passos. Achados só como contagem. |
| `presale` | 25 min | `initial` | O de cima mais TLS, e-mail, nuclei curto e **3 achados** com evidência, descrição e correção. O resto aparece como "+N achados no relatório completo". |
| `full` | 60 min | `full` | Conjunto amplo (inclui ZAP se `zap-baseline.py` existir). JSON estável para importar no LUCID. |
| `passive`, `standard`, `deep` | como antes | `technical` | Relatório técnico que já existia. Não muda. |

`--max-minutes` e `MAX_SCAN_MINUTES` continuam valendo se você definir. `--report-tier technical|demo|initial|full`
troca só o relatório.

O `status.json` ganha `highlights` a cada módulo que termina (subdomínios, hosts, IPs, portas, aplicações,
credenciais, reputação). É o que o front mostra em tempo real.

## API

`POST /api/scans` aceita o perfil novo:

```json
{"domain": "example.com", "profile": "demo", "format": "json", "report_lang": "pt-BR"}
```

Até dois domínios, sem misturar com `domain`:

```json
{"domains": ["example.com", "example.org"], "profile": "demo"}
```

A resposta de um domínio continua `{"id","status"}`. Com `domains`, vem `{"scans":[...]}`.

Enquanto corre:

- `GET /api/scans/{id}` devolve `status: running`, `modules` e `highlights`.
- `GET /api/scans/{id}/events` é SSE (`event: progress` e, no fim, `event: done`).

`ECHO_API_CORS` (ver `.env.example`) libera o browser do front. Vazio significa sem cabeçalho de CORS.

## Variáveis

Nomes em `.env.example`. Valores só no ambiente.

| Variável | Se faltar |
|---|---|
| `DEHASHED_API_KEY` | módulo `dehashed` = `skipped` |
| `ABUSEIPDB_API_KEY` | módulo `abuseipdb` = `skipped` |
| `INTERNETNL_API_USER` + `INTERNETNL_API_PASSWORD` | provedor internet.nl = `skipped` |
| `INTELX_API_KEY` | provedor Intelligence X = `skipped` |

DeHashed: `POST https://api.dehashed.com/v2/search`, cabeçalho `Dehashed-Api-Key`, corpo
`{"query":"domain:exemplo.com.br","page":1,"size":25,"wildcard":false,"regex":false,"de_dupe":true}`.
Uma busca gasta 1 crédito. Há cache por domínio em `output/.cache/dehashed/` (só o resultado já mascarado).
A conta de demonstração tem poucos créditos: não repita a busca à toa e não rode teste apontando para a API real.
Senha não é gravada; o campo vira `••••••••`. E-mail sai como `c***@dominio`. Erros 401/403/429 viram `failed`
sem ecoar a chave.

AbuseIPDB consulta no máximo 5 IPs públicos já descobertos. IP privado e `198.18.0.0/15` ficam de fora.

## Reputação, internet.nl e "intellix"

A saúde básica (DNS: A, MX, SPF, DMARC) roda sem conta.

internet.nl tem Batch API v2 (`https://batch.internet.nl/api/batch/v2/`) com HTTP Basic e consulta
assíncrona. Sem conta, o provedor fica `skipped`. Com conta, o ECHO espera `INTERNETNL_MAX_WAIT` segundos
(padrão 20). Se não terminar, o módulo registra que a consulta ainda processa e o raio-x segue.

"intellix" foi lido como **Intelligence X** (`intelx.io`), porque o nome bate com o produto e não há outra
API pública com esse nome no fluxo de pré-venda. O cliente é plugável (`REPUTATION_PROVIDER=auto|builtin|internetnl|intelx`).
Sem `INTELX_API_KEY`, fica `skipped`. A resposta guarda só a contagem, não o conteúdo bruto.

## Os 3 achados

No tier `initial`, os achados são ordenados pela soma de:

- severidade: critical 100, high 80, medium 50, low 20, info 5
- impacto do tipo, se aparecer no id, no nome ou na tag: takeover +50, TLS expirado +45, painel exposto +40,
  CVE +35, login padrão +35, expirado +30, exposição +25, misconfiguração +20

Os três primeiros são detalhados (evidência, descrição, correção). `findings_hidden` é o restante.
`summary.findings_total` continua sendo o total. No `full`, nada fica oculto. No `demo`, a lista detalhada
vai vazia e a contagem permanece.

Credenciais no `full`: `lifecycle` fica `nao_disponivel_nesta_coleta`, `triage` indica exportação para o
LUCID, e `vips` marca e-mails cuja parte local parece função crítica (ceo, cfo, admin, diretor, financeiro).
Não inventamos um ciclo de vida que a fonte não entrega.

## E-mail

SPF no TXT do domínio, DMARC em `_dmarc`, DKIM nos seletores `default`, `google`, `selector1`, `selector2`,
`k1`, `s1`, `s2`. DNSBL (só IPv4, no modo ao vivo): `zen.spamhaus.org`, `bl.spamcop.net`,
`b.barracudacentral.org`.

## Próximos passos

Os achados apontam para serviços descritos em `report/viva_catalog.json` (ofensiva, vulnerabilidades, SOC/MDR,
compliance, aplicações). O scan não acessa o site da VIVA. Contato: contato@vivasecurity.com.br e
+55 (11) 3589-0591.

## Validar no Docker Desktop (Windows)

PowerShell, na raiz, branch `echo-viva`. Não varre domínio de terceiro: o teste usa mocks e `example.com`
só no plano.

```powershell
docker build -t echo-scanner .
docker run --rm echo-scanner -d example.com -p demo --dry-run --no-banner
docker run --rm --entrypoint bash -v "${PWD}:/work" -w /work echo-scanner -lc "python3 tests/test_raiox.py && bash tests/test_port_targets.sh"
```

O plano do `demo` lista `dehashed`, `reputation`, `abuseipdb` e orçamento de 4 min.

Para um scan autorizado, suba a API com a chave só no ambiente:

```powershell
docker run --rm -p 127.0.0.1:8080:8080 -v "${PWD}/output:/app/output" -e DEHASHED_API_KEY -e ECHO_API_CORS=* echo-scanner serve
```

No PowerShell, `-e DEHASHED_API_KEY` repassa a variável já definida na sessão, sem escrevê-la no comando de
exemplo do git. Sem a variável, o módulo fica `skipped` e o raio-x segue.

```powershell
curl.exe -s -X POST http://127.0.0.1:8080/api/scans -H "Content-Type: application/json" -d "{\"domain\":\"SEU_DOMINIO\",\"profile\":\"demo\",\"format\":\"json\"}"
curl.exe -N http://127.0.0.1:8080/api/scans/ID/events
```

No `status.json`, `highlights` cresce conforme os módulos fecham. `ports` não deve ficar `failed` com
`no valid ipv4 or ipv6 targets`. O JSON final `report/report-pt-BR.json` do perfil `demo` tem
`schema` `echo-raiox`. O perfil `full` traz `import.ready: true` para o LUCID.

## Fontes rápidas adicionadas

Todas opcionais. Se a fonte não responde ou não tem chave, o módulo fica `skipped`, `empty` ou `failed` e o pipeline segue.

| Fonte | Onde | Chave |
|---|---|---|
| crt.sh | já estava no módulo `subdomains` (Certificate Transparency). No `demo` o timeout cai para 15 s. | não |
| Shodan InternetDB | `internetdb`, até 5 IPs públicos. Portas e CVEs. | não |
| Cabeçalhos HTTP | `headers`: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy. No scan ao vivo é um GET curto no domínio. | não |
| E-mail e DNS | SPF (contagem rasa de lookups; acima de 10 é aviso), DMARC `p=none`, MTA-STS, TLS-RPT, BIMI, DNSSEC, CAA, DNSBL. | não |
| RDAP | expiração do domínio, só com `ECHO_DNS_MODE=live` ou `RDAP_API_URL`. | não |
| Domínios parecidos | `typosquat`: omissão, troca de vizinhos, hífen e o/0, l/1, i/1. Só resolução DNS, no máximo 40 nomes. Sem HTTP. | não |
| Safe Browsing, URLhaus, VirusTotal | dentro de `reputation`. | sim |
| SSL Labs | só `presale` e `full`. Por padrão só o cache (`fromCache=on`). Sem resultado pronto, fica `empty`. `SSLLABS_START_NEW=1` dispara análise nova. | não |

Ficou de fora desta entrega, de propósito: contagem recursiva de lookups SPF (seguir cada `include`), STARTTLS e o certificado de cada MX (abre conexão na porta 25 e estoura o tempo do demo), e esperar o SSL Labs terminar uma análise nova.

## AbuseIPDB

Faz sentido como complemento, não como centro do raio-x: mostra se os IPs que o próprio domínio expõe já
têm relato público. Não mede credencial vazada nem substitui o internet.nl. Por isso é opcional, limitado a
5 IPs e ausente quando não há chave. Na pré-venda, um IP com relato reforça a conversa de SOC/MDR; zero
relatos não significa "ambiente saudável".
