# RAIO-X DE EXPOSIÇÃO — ECHO

Documento da pré-venda da VIVA Security. O site (vivasecurity.com.br) não é deste repositório: o orquestrador chama o container e lê os JSON. O perfil `standard` continua sendo o padrão.

A correção de portas do naabu, já nesta branch, permanece. O teste dela é `tests/test_port_targets.sh`.

## Fases

Cada fase é um JSON com `schema_version` `1.0`, `phase`, `domain`, `generated_at` (ISO 8601 com fuso), `status` (`running`, `complete` ou `failed`) e `modules` (`ok`, `empty`, `skipped` ou `failed`). Schemas em `docs/schemas/`, exemplos com `example.com` em `docs/examples/`.

| Fase | Quando sai | Arquivo vivo |
|---|---|---|
| A | perfil `quick`, ou `--raio-x quick` | `raio-x.json` (também `raio-x-a.json`) |
| B | perfil `standard`, ou `--raio-x initial` | `raio-x.json` (também `raio-x-b.json`) |
| C | perfil `deep`, ou `--raio-x full` | `raio-x.json` (também `raio-x-c.json`) |

`--report quick|initial|full|off` é atalho de `--raio-x` e não altera `--format`. `auto` (padrão) segue a tabela. O perfil `passive` não emite Raio-X. `--raio-x off` desliga.

A fase A é regravada a cada módulo, em arquivo temporário no mesmo diretório e `rename`. Enquanto corre, `status` é `running`. No fim, `complete`. O site pode ler o arquivo montado em `output/` ou `GET /api/scans/{id}/raio-x` (cabeçalho `Cache-Control: no-store`). HTML e PDF ficam em `<scan>/report/` e usam a identidade da VIVA: azul-marinho `#030d48`, destaques `#5808fd`, `#0f5af1` e `#9601f8`, Montserrat e Open Sans.

### Fase A — perfil `quick`

Meta de poucos minutos. `--max-minutes` nasce em 5 nesse perfil e pode ser alterado. Não há crawling, varredura de portas, Nuclei, Nikto nem ZAP. O único contato com o alvo é um handshake TLS e um GET simples no apex, mais a sonda de troca de chaves.

- Superfície: subdomínios pelo crt.sh e DNS (DoH, para não herdar o fake-IP do Docker Desktop), com os IPs.
- Portas e CVEs: Shodan InternetDB (`https://internetdb.shodan.io/<ip>`), sem chave e sem pacote de varredura.
- Credenciais: DeHashed, só contagem e resumo. Senha não entra neste JSON.
- Reputação: SPF/DMARC/DNSSEC em resumo, DNSBL e, se houver chave, Safe Browsing, URLhaus, VirusTotal. AbuseIPDB é reforço opcional.
- Indicador pós-quântico: `ready` (pronto), `partial` (parcial) ou `not_ready` (não pronto).
- Conclusão, metodologia e próximos passos, com serviços e contatos da VIVA lidos de `report/viva_catalog.json`.

### Fase B — relatório inicial

Reaproveita o scan do `standard` (a janela prática continua na casa de 20 a 30 minutos, limitada por `--max-minutes`) e o cache do mesmo domínio.

- Superfície e a tabela-resumo que o PDF do ECHO já usa (`summary` e `summary_table`).
- Aplicações e certificados.
- Diagnóstico SSL/TLS pela API do SSL Labs, só aqui, com timeout `SSLLABS_TIMEOUT_SEC` (padrão 120). RSA e tamanho de chave são informativos.
- Três achados com evidência, descrição e correção, e o texto `+N achados ocultos`.
- Total de credenciais e os dois ou três vazamentos mais recentes da página única. Senha sempre mascarada.
- E-mail e DNS: SPF (incluindo a falha de mais de 10 lookups da RFC 7208), DKIM nos seletores comuns, DMARC (`p=none` e `rua`), MTA-STS, TLS-RPT, BIMI, DNSSEC (presença de DS, sem validar a cadeia inteira), CAA, STARTTLS e certificado nos MX, DNSBL e expiração do domínio via RDAP.
- Cabeçalhos HTTP de segurança, domínios parecidos (dnstwist em modo `--registered`, só DNS; sem o binário, um gerador interno com o mesmo critério) e o pós-quântico por host.

### Fase C — export do LUCID

Todos os achados, credenciais com ciclo de vida, VIPs e triagem, e os alertas do ZAP. O campo `lucid.integrated` é `false`: o JSON é o contrato de importação, e o ECHO não chama o LUCID. Se a fase B já rodou dentro do TTL, o SSL Labs entra pelo cache; a fase C não dispara essa API.

As fases B e C não repetem a consulta do DeHashed. O cache fica em `output/.cache/<domínio>/` (ou `ECHO_CACHE_DIR`), com TTL `ECHO_CACHE_TTL_HOURS` (padrão 24).

## DeHashed

`POST https://api.dehashed.com/v2/search`, cabeçalho `Dehashed-Api-Key`, corpo `{query, page, size, wildcard, regex, de_dupe}`. Uma busca, uma página (`size` 100), `domain:<domínio>`, sem curinga e sem regex. O `total` da resposta é a contagem, mesmo quando passa de 100: outra página seria outro crédito. Erros 401, 403 (sem crédito) e 429 marcam o módulo `failed` e não gravam cache. Sem `DEHASHED_API_KEY`, fica `skipped`. A chave não vai para log, exceção, cache nem JSON. Senha e hash não são armazenados; a senha sai mascarada.

As outras integrações seguem a mesma regra: sem a chave, ou se a chamada falha, o módulo fica `skipped` ou `failed` e o pipeline continua. Os nomes estão em `.env.example`, sem valor.

## Pós-quântico

O risco de colher agora e decifrar depois está na troca de chaves, não na assinatura do certificado. O teste pede o grupo híbrido `X25519MLKEM768` (IANA `0x11EC`) com:

```text
openssl s_client -groups X25519MLKEM768 -tls1_3 -connect host:443 -servername host
```

Também medimos TLS 1.3, o algoritmo e o tamanho da chave do certificado (só informação) e o KEX do SSH exposto (`mlkem768x25519-sha256` ou `sntrup761x25519-sha512`). A recomendação no JSON é habilitar a troca híbrida e fazer o inventário criptográfico, com referência ao NIST FIPS 203.

O Ubuntu 24.04 entrega OpenSSL 3.0.13. Esse CLI não conhece o grupo, que entrou no OpenSSL 3.5. A imagem compila o **3.5.10** (patch de 1º de dezembro de 2026 da linha LTS 3.5, suporte até 2030) em `/opt/openssl` e aponta `ECHO_OPENSSL` para ele. A libssl do sistema não é trocada, para os outros pacotes continuarem linkados na 3.0. Sem OpenSSL 3.5 no `PATH` (instalação nativa), o módulo pós-quântico fica `skipped` em vez de derrubar o scan.

## internet.nl e AbuseIPDB

**internet.nl não entra.** A API deles dispara um teste ativo que leva vários minutos e estoura o orçamento do `quick`. O tráfego sai da infraestrutura deles, o que é outra conversa de autorização. A fase B já cobre o que o internet.nl é conhecido por mostrar nesse recorte (SPF acima de 10 lookups, DKIM, DMARC, DNSSEC, STARTTLS). Se um cliente quiser o selo independente, o caminho é uma flag explícita, desligada por padrão, só na fase B — não está implementada.

**AbuseIPDB fica opcional, como reforço.** O sinal padrão de reputação é DNSBL (Spamhaus ZEN e SpamCop), sem chave e sem cota. O AbuseIPDB repete parte disso e gasta cota; com `ABUSEIPDB_API_KEY` ele olha poucos IPs do apex e não segura o restante do Raio-X. Sem a chave, o bloco fica `skipped`.

## Validar no Docker Desktop (Windows)

Na raiz do repositório, branch `echo-viva`, no PowerShell. Estes comandos não varrem domínio de terceiro e não chamam DeHashed, Shodan, SSL Labs nem crt.sh. Os testes usam mocks e o endereço de documentação `example.com`.

```powershell
docker build -t echo-scanner .
docker run --rm --entrypoint /opt/openssl/bin/openssl echo-scanner version
docker run --rm --entrypoint /opt/openssl/bin/openssl echo-scanner list -tls1_3 -tls-groups
docker run --rm echo-scanner -d example.com -p quick --dry-run --no-banner
docker run --rm echo-scanner -d example.com --dry-run --no-banner
docker run --rm --entrypoint bash -v "${PWD}:/work" -w /work echo-scanner tests/test_quick_profile.sh
docker run --rm --entrypoint bash -v "${PWD}:/work" -w /work echo-scanner tests/test_port_targets.sh
docker run --rm --user 0 --entrypoint bash -v "${PWD}:/work" -w /work echo-scanner -lc "pip3 install --break-system-packages jsonschema && python3 -m unittest discover -s tests -p 'test_raiox*.py' && python3 tests/test_dehashed_cache.py"
```

O que precisa aparecer:

- `openssl version` mostra `OpenSSL 3.5`.
- A lista de grupos TLS 1.3 contém `X25519MLKEM768`.
- O dry-run do `quick` lista só o módulo `raiox`, orçamento de 5 min e `Raio-X: quick`. Não lista `ports`, `crawl`, `nuclei`, `nikto` nem `zap`.
- O dry-run sem `-p` continua `standard`, com `Raio-X: initial`.
- O teste de portas continua passando (a correção do naabu).

Um scan de verdade só em domínio autorizado, com `output/` montado em `/app/output` e a API em `127.0.0.1:8080`:

```powershell
docker run --rm -d --name echo-api -p 127.0.0.1:8080:8080 -v "${PWD}/output:/app/output" echo-scanner serve
```

`POST /api/scans` com `{"domain":"...","profile":"quick"}`. Enquanto `raio-x.json` estiver `running`, os números já podem ir para o site.

## Pendências

- internet.nl, se um dia for pedido, só com flag desligada por padrão.
- DeHashed não pagina: acima de 100 registros o `total` está certo e o ciclo de vida cobre a primeira página.
- DKIM olha seletores comuns, não um inventário do provedor.
- DNSSEC confere DS no pai e não valida a cadeia.
- SSL Labs pode estourar o timeout e ficar `failed` sem derrubar a fase B.
- VIP é heurística no local-part (e na lista `VIVA_VIP_EMAILS`), não um diretório de pessoas.
- Não há teste de integração contra alvo real no CI, de propósito.
