FROM node:26-trixie-slim AS node-dependencies

WORKDIR /build

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

FROM python:3.12.16-slim-trixie

ARG APP_VERSION=dev

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FORWARDED_ALLOW_IPS=127.0.0.1 \
    APP_VERSION=${APP_VERSION}

WORKDIR /app

RUN addgroup --system kaya \
    && adduser --system --ingroup kaya kaya \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        debian-archive-keyring \
        ffmpeg \
        gosu \
        gpgv \
        iputils-ping \
        openssh-client \
        libpam-modules \
        libpam-modules-bin \
        libpam-runtime \
        libpam0g \
        libzstd1 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt package-lock.json Dockerfile ./
RUN python -m pip install --no-cache-dir "pip==26.2.2" \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip uninstall -y pip

COPY --from=node-dependencies /usr/local/bin/node /usr/local/bin/node
COPY --from=node-dependencies /build/node_modules /app/node_modules
COPY --from=node-dependencies /usr/local/LICENSE /app/licenses/node/LICENSE
COPY LICENSE THIRD_PARTY_NOTICES.md ./

COPY app ./app
ARG BUILD_COMMIT
ARG AGENT_REVISION
RUN --mount=type=bind,source=docker-compose.yml,target=/app/docker-compose.yml python -c "import json, os; from app.services.software_inventory import build_snapshot, BUILD; BUILD.write_text(json.dumps(build_snapshot(os.getenv('BUILD_COMMIT',''), os.getenv('AGENT_REVISION',''))))"

COPY scripts ./scripts
COPY migrations ./migrations
COPY alembic.ini ./alembic.ini
COPY ha_agent ./ha_agent
COPY docker-entrypoint.sh /usr/local/bin/kaya-entrypoint

RUN mkdir -p /app/data /app/uploads /app/data/secret-vault /app/data/secure-send \
    && chown -R kaya:kaya /app \
    && chmod 700 /app/data/secret-vault /app/data/secure-send \
    && sed -i 's/\r$//' /usr/local/bin/kaya-entrypoint \
    && chmod +x /usr/local/bin/kaya-entrypoint

EXPOSE 8080 8999

ENTRYPOINT ["/usr/local/bin/kaya-entrypoint"]
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port 8080 --no-proxy-headers"]
