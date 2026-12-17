# syntax=docker/dockerfile:1
# ECHO - Advanced Scan Suite

# ---- Etapa 1: compila a API (Go, somente stdlib) ----
FROM golang:1.26-bookworm AS api-build
WORKDIR /src
COPY go.mod ./
COPY api/ ./api/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/api-server ./api

# ---- Etapa 1b: compila nuclei sem bytedance/sonic (-tags gofuzz) ----
# O binário oficial usa bytedance/sonic no amd64, que assume PCLMULQDQ quando
# SSE está presente e dispara SIGILL em CPUs Xeon Nehalem (ex.: E5504).
# `-tags gofuzz` seleciona o fallback oficial em Go puro (goccy/go-json).
FROM golang:1.26-bookworm AS nuclei-build
ARG TARGETARCH
COPY scripts/versions.env /src/versions.env
RUN set -eu; \
    . /src/versions.env; \
    arch="${TARGETARCH:-$(go env GOARCH)}"; \
    mkdir -p /out; \
    CGO_ENABLED=0 GOARCH="${arch}" go install -tags gofuzz -trimpath -ldflags="-s -w" \
        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v${NUCLEI_VERSION}"; \
    bin="$(go env GOPATH)/bin/nuclei"; \
    [ -f "$bin" ] || bin="$(go env GOPATH)/bin/linux_${arch}/nuclei"; \
    cp "$bin" /out/nuclei

# ---- Etapa 2: OpenSSL 3.5 só como CLI (a libssl do Ubuntu continua 3.0) ----
FROM ubuntu:24.04 AS openssl-build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl perl make \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/versions.env scripts/build_openssl.sh /src/
WORKDIR /src
RUN bash build_openssl.sh /tmp/openssl-src

# ---- Etapa 3: imagem final ----
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TZ=UTC \
    ECHO_OUTPUT_DIR=/app/output \
    ECHO_OPENSSL=/opt/openssl/bin/openssl \
    PATH="/opt/openssl/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

WORKDIR /app

# Ferramentas (versões fixadas em scripts/versions.env).
# waymore fica no venv compartilhado /opt/echo/venv (o container roda como `recon`).
COPY scripts/ /app/scripts/
RUN SKIP_TEMPLATES=1 OPT_DIR=/opt/echo /app/scripts/install.sh \
    && chmod -R a+rX /opt/echo \
    && apt-get clean && rm -rf /var/lib/apt/lists/* /root/.cache

COPY --from=nuclei-build /out/nuclei /usr/local/bin/nuclei
RUN chmod 0755 /usr/local/bin/nuclei

# Usuário sem privilégios (a imagem ubuntu:24.04 já traz o usuário "ubuntu" com UID 1000)
RUN (userdel -r ubuntu 2>/dev/null || true) && useradd -m -u 1000 recon \
    && mkdir -p /app/output && chown -R recon:recon /app \
    && chown -R recon:recon /opt/echo/venv/lib/python*/site-packages/waymore 2>/dev/null || true

# Templates do Nuclei no HOME do usuário `recon` (usa tarball se `api.github.com` limitar requisições)
RUN su -s /bin/bash recon -c 'for i in 1 2 3; do nuclei -ut -silent && [ -d /home/recon/nuclei-templates/http ] && break; rm -rf /home/recon/nuclei-templates; sleep 3; done; if [ ! -d /home/recon/nuclei-templates/http ]; then mkdir -p /home/recon/nuclei-templates && curl -fsSL https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C /home/recon/nuclei-templates; fi; [ -d /home/recon/nuclei-templates/http ]'

COPY --from=openssl-build /opt/openssl /opt/openssl
COPY --from=api-build /out/api-server /app/api-server
COPY --chown=recon:recon entrypoint.sh recon.sh /app/
COPY --chown=recon:recon report/ /app/report/
COPY --chown=recon:recon assets/ /app/assets/
RUN chmod +x /app/entrypoint.sh /app/recon.sh /app/report/echo_report.py

USER recon

EXPOSE 8080
VOLUME ["/app/output"]
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["--help"]
