# Referência da API REST — ECHO

Documentação completa da API HTTP em Go (`api/main.go`), incluindo autenticação, payloads, **comportamento quando não há dados** e **catálogo de erros**.

## Execução e variáveis de ambiente

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -e ECHO_API_TOKEN="$(openssl rand -hex 24)" \
  -v "$PWD/output:/app/output" \
  echo-scanner serve
```

| Variável | Obrigatória | Padrão | Descrição |
|---|---|---|---|
| `ECHO_API_TOKEN` | **Sim** | — | Chave de API. O servidor se recusa a iniciar se estiver vazia ou só com espaços. |
| `ECHO_API_ADDR` | Não | `:<PORT>` | Endereço de escuta HTTP (ex.: `:8080`, `127.0.0.1:8080`). |
| `PORT` | Não | `8080` | Porta usada quando `ECHO_API_ADDR` não é definida. |
| `ECHO_MAX_CONCURRENT` | Não | `2` | Máximo de scans simultâneos (valores `< 1` ou inválidos voltam para `2`). |
| `OUTPUT_DIR` / `ECHO_OUTPUT_DIR` | Não | `/app/output` | Diretório raiz onde ficam as pastas `recon-*`. |
| `ECHO_RECON_SCRIPT` | Não | `/app/recon.sh` | Caminho do script `recon.sh`. |

> [!IMPORTANT]
> A API escuta apenas em **HTTP** puro. Em produção/internet, publique atrás de um proxy reverso com **HTTPS/TLS** (ex.: Caddy/Nginx) para proteger o token em trânsito.

## Autenticação

- **Público (sem token):** apenas `GET /api/health`.
- **Protegidos:** todos os endpoints `/api/scans*` exigem o token configurado em `ECHO_API_TOKEN` via um dos headers:
  - `Authorization: Bearer <token>` *(o prefixo `Bearer ` é obrigatório)*
  - `X-API-Key: <token>`

---

## Endpoints

### `GET /api/health`

Verifica disponibilidade da API e quantidade de scans em execução (sem autenticação).

**Resposta `200 OK`:**

```json
{ "status": "ok", "running": 0 }
```

---

### `POST /api/scans`

Inicia um scan assíncrono em background. O corpo JSON aceita no máximo **64 KiB** e **rejeita campos desconhecidos** (`400`).

| Campo | Obrigatório | Valores aceitos | Observações |
|---|---|---|---|
| `domain` | **Sim** | FQDN válido (até 253 chars, sem esquema/porta/caminho) | Normalizado para minúsculas; regex `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`. |
| `profile` | Não | `quick`, `passive`, `presales`, `standard`, `deep` | Padrão do `recon.sh` (`standard`). |
| `report_lang` | Não | `en`, `pt-BR`, `both` | Padrão do `recon.sh` (`pt-BR`). |
| `format` | Não | `pdf`, `json`, `both`, `none` | Padrão do `recon.sh` (`both`). |
| `raio_x` | Não | `auto`, `quick`, `initial`, `full`, `off` | Padrão do `recon.sh` (`auto`, que segue o `profile`). |
| `skip_dehashed` | Não | `true`, `false` | Booleano (padrão `false`). Quando `true`, repassa `--skip-dehashed` ao `recon.sh` para pular a consulta ao DeHashed mantendo o restante do Raio-X. |
| `title` | Não | Texto até 80 chars (`^[\p{L}\p{N} .,&()_'/-]{0,80}$`) | Não pode começar com `-`. |
| `client` | Não | Mesmo formato de `title` | Não pode começar com `-`. |
| `author` | Não | Mesmo formato de `title` | Não pode começar com `-`. |

```bash
curl -s -X POST "$API/api/scans" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com","profile":"quick","skip_dehashed":true}'
```

**Resposta `202 Accepted`:**

```json
{
  "id": "recon-example.com-2026-12-10-035000",
  "status": "running"
}
```

Se houver outro scan no mesmo segundo com o mesmo diretório/ID, a API acrescenta sufixo `-n1`, `-n2`, etc.

---

### `GET /api/scans`

Lista os IDs de scans existentes em `OUTPUT_DIR` (ordenados lexicograficamente). Apenas diretórios que seguem o padrão `recon-<domain>-YYYY-MM-DD[-HHMMSS][-nN]` são retornados.

**Resposta `200 OK`:**

```json
{
  "scans": [
    "recon-example.com-2026-12-10-035000"
  ]
}
```

**Quando não há scans:** retorna `200 OK` com array vazio `[]` (nunca `null`):

```json
{ "scans": [] }
```

---

### `GET /api/scans/{id}`

Retorna o andamento (enquanto `running`) ou o resumo consolidado após a conclusão.

**1. Logo após `POST /api/scans` (enquanto `status.json` ainda não existe ou não pôde ser lido):**

```json
{
  "id": "recon-example.com-2026-12-10-035000",
  "status": "running"
}
```

**2. Em execução (`status.json` com `"status": "running"`):**

```json
{
  "id": "recon-example.com-2026-12-10-035000",
  "status": "running",
  "started_at": "2026-12-10T03:50:00Z",
  "modules": [
    { "name": "subdomains", "status": "ok", "seconds": 12 }
  ]
}
```

*(Se ainda nenhum módulo tiver sido gravado, o campo `modules` é omitido.)*

**3. Finalizado (`status != "running"`):**

```json
{
  "id": "recon-example.com-2026-12-10-035000",
  "domain": "example.com",
  "profile": "standard",
  "status": "completed",
  "started_at": "2026-12-10T03:50:00Z",
  "finished_at": "2026-12-10T04:02:10Z",
  "modules": [ ... ],
  "subdomains": ["www.example.com"],
  "hosts": {
    "resolved": ["www.example.com"],
    "ports": ["www.example.com:443"],
    "alive": ["https://www.example.com"]
  },
  "urls": ["https://www.example.com/robots.txt"],
  "js": {
    "endpoints": ["/api/v1/status"],
    "urls": ["https://www.example.com/app.js"]
  },
  "vulns": [ ... ],
  "nikto": [ ... ],
  "zap": [ ... ],
  "report_files": ["report-pt-BR.pdf", "report-pt-BR.json"]
}
```

#### O que retorna quando NÃO há dados em uma consulta (`GET /api/scans/{id}`)

Quando um módulo foi pulado, não encontrou nada ou o arquivo correspondente não existe/está vazio, a API se comporta de duas formas distintas conforme a struct Go:

- **Retorna `null` (chave sempre presente no JSON):**
  - `subdomains` (quando `subdomains.txt` está vazio ou ausente — ex.: perfil `quick` sem módulo `subdomains`)
  - `hosts.resolved` (quando `hosts/resolved.txt` está vazio ou ausente)
  - `hosts.ports` (quando `hosts/ports.txt` está vazio ou ausente)
  - `hosts.alive` (quando `hosts/alive.txt` está vazio ou ausente)
  - `urls` (quando `urls.txt` está vazio ou ausente)
  - `js.endpoints` (quando `js/endpoints.txt` está vazio ou ausente)
  - `vulns` (quando `vulns/nuclei.json` está vazio ou ausente)
  - *Nota:* os objetos pais `hosts` e `js` **sempre** vêm presentes (`{"resolved": null, "ports": null, "alive": null}` e `{"endpoints": null}`).

- **Campo omitido do JSON (`omitempty`):**
  - `profile`, `error`, `modules` (quando vazios)
  - `js.urls` (quando `js/js_urls.txt` está vazio ou ausente)
  - `nikto` (quando não há arquivos `vulns/nikto_*.json`)
  - `zap` (quando não há arquivos `vulns/zap_*.json`)
  - `report_files` (quando a pasta `report/` não existe ou está vazia — ex.: `format: "none"` ou perfil `quick` se apenas `raio-x` foi gerado fora dela)

> [!TIP]
> Para integrações que consomem `GET /api/scans/{id}`, trate listas ausentes aceitando tanto `null` quanto chave omitida (ex.: `data.vulns ?? []`, `data.nikto ?? []`).

---

### `GET /api/scans/{id}/report`

Baixa o relatório gerado em `report/report-<lang>.<format>`.

- **Query params (opcionais):**
  - `format`: `pdf` *(padrão)* ou `json`
  - `lang`: `pt-BR` *(padrão)* ou `en`
- **Resposta `200 OK`:** stream do arquivo com `Content-Type: application/pdf` ou `application/json` e `Content-Disposition: attachment; filename="<id>-<lang>.<format>"`.
- **Quando não há relatório:** retorna **`404 Not Found`** (por exemplo, se o scan ainda está em execução, rodou com `format: "none"`, ou foi gerado apenas em outro `lang`/`format`).
- **Estrutura do JSON do relatório (`format=json`):** documentada em [`docs/REPORT_SCHEMA.md`](REPORT_SCHEMA.md) (nessa saída gerada pelo Python, listas vazias vêm como `[]`, `scan.error` e `diff` vêm como `null` quando ausentes).

---

### `GET /api/scans/{id}/raio-x`

Retorna o arquivo `raio-x.json` vivo (durante a execução do scan) ou final (após o término), com header `Cache-Control: no-store`.

- **Resposta `200 OK`:** JSON conforme o schema da fase correspondente ([Fase A](schemas/raio-x-fase-a-1.0.schema.json), [Fase B](schemas/raio-x-fase-b-1.0.schema.json), [Fase C](schemas/raio-x-fase-c-1.0.schema.json); detalhes em [`docs/RAIO-X.md`](RAIO-X.md)).
- **Quando não há `raio-x.json`:** retorna **`404 Not Found`** (ex.: scan recém-iniciado antes da primeira gravação, `raio_x: "off"`, ou perfil `passive`).

---

## Catálogo de erros

Todos os erros tratados pela API retornam `Content-Type: application/json` no formato:

```json
{ "error": "mensagem descritiva" }
```

*(Exceção: rotas ou métodos HTTP inexistentes no roteador padrão do Go retornam resposta padrão `404 page not found` ou `405 Method Not Allowed` em texto plano.)*

| HTTP | Endpoint(s) | Mensagem (`error`) | Causa |
|---|---|---|---|
| `400` | `POST /api/scans` | `invalid JSON body` | JSON malformado, corpo > 64 KiB ou campo desconhecido no JSON. |
| `400` | `POST /api/scans` | `domain is required` | `domain` ausente ou vazio. |
| `400` | `POST /api/scans` | `invalid domain` | Domínio inválido ou > 253 caracteres. |
| `400` | `POST /api/scans` | `invalid profile (quick\|passive\|presales\|standard\|deep)` | Valor inválido em `profile`. |
| `400` | `POST /api/scans` | `invalid report_lang (en\|pt-BR\|both)` | Valor inválido em `report_lang`. |
| `400` | `POST /api/scans` | `invalid format (pdf\|json\|both\|none)` | Valor inválido em `format`. |
| `400` | `POST /api/scans` | `invalid raio_x (auto\|quick\|initial\|full\|off)` | Valor inválido em `raio_x`. |
| `400` | `POST /api/scans` | `invalid report-title` / `invalid client` / `invalid author` | Caractere fora de `nameRe`, > 80 caracteres ou começando com `-`. |
| `400` | `GET /api/scans/{id}*` | `invalid scan id` | `{id}` não corresponde ao padrão `recon-...`. |
| `400` | `GET /api/scans/{id}/report` | `format must be pdf\|json and lang en\|pt-BR` | Query param `format` ou `lang` inválido. |
| `401` | Todos `/api/scans*` | `unauthorized` | Header `Authorization: Bearer <token>` ou `X-API-Key: <token>` ausente, vazio ou incorreto. |
| `404` | `GET /api/scans/{id}*` | `scan not found` | Diretório `{OUTPUT_DIR}/{id}` não existe. |
| `404` | `GET /api/scans/{id}/report` | `report not found (scan still running or generated with another lang/format)` | Arquivo `report/report-{lang}.{format}` inexistente. |
| `404` | `GET /api/scans/{id}/raio-x` | `raio-x not found` | Arquivo `raio-x.json` inexistente. |
| `409` | `POST /api/scans` | `a scan for this domain is already running: <id>` | Já existe um scan em execução para o mesmo `domain`. |
| `429` | `POST /api/scans` | `too many scans running` | Limite `ECHO_MAX_CONCURRENT` atingido. |
| `500` | `GET /api/scans`, `POST /api/scans` | `<detalhe do erro do SO>` | Falha ao ler `OUTPUT_DIR`, alocar `scan_id` único (100 colisões no mesmo segundo) ou iniciar `recon.sh`. |
