# syntax=docker/dockerfile:1.7
# warscan-db:<AAAA-MM-DD> — la ÚNICA construcción que descarga bases. Ninguna entrega la ve.
# Construir con scripts/build.sh db (pasa BASE_IMAGE, DEPS_IMAGE y DB_DATE).
ARG BASE_IMAGE
ARG DEPS_IMAGE

# ---- Trivy DB + Java DB y Grype DB, descargadas con los mismos binarios verificados del análisis
FROM ${DEPS_IMAGE} AS vulndb
USER 10001:10001
RUN --mount=type=secret,id=build_ca,required=false,uid=10001 \
    if [ -s /run/secrets/build_ca ]; then export SSL_CERT_FILE=/run/secrets/build_ca; fi \
 && mkdir -p /tmp/db/trivy /tmp/db/grype \
 && trivy image --download-db-only --cache-dir /tmp/db/trivy --no-progress \
 && trivy image --download-java-db-only --cache-dir /tmp/db/trivy --no-progress \
 && GRYPE_DB_CACHE_DIR=/tmp/db/grype GRYPE_DB_AUTO_UPDATE=true grype db update \
 && GRYPE_DB_CACHE_DIR=/tmp/db/grype grype db status -o json > /tmp/db/grype/status.json

# ---- Firmas de Retire.js y snapshot de endoflife.date
FROM ${BASE_IMAGE} AS feeds
WORKDIR /src
COPY docker/common.sh docker/db_feeds.py docker/
COPY eol/products.txt eol/
RUN --mount=type=secret,id=build_ca,required=false \
    docker/common.sh python docker/db_feeds.py --out /tmp/db --eol-products eol/products.txt

# ---- Manifiesto con fechas y hashes de todo lo descargado
FROM ${BASE_IMAGE} AS manifest
ARG DB_DATE
COPY --from=vulndb /tmp/db/ /db/
COPY --from=feeds /tmp/db/ /db/
COPY docker/db_feeds.py /src/db_feeds.py
RUN python /src/db_feeds.py --manifest /db --tag "${DB_DATE}"

FROM ${BASE_IMAGE} AS final
ARG DB_DATE
LABEL org.opencontainers.image.title="warscan-db" \
      org.opencontainers.image.version="${DB_DATE}" \
      org.opencontainers.image.description="warscan: bases de vulnerabilidades congeladas (uso interno)"
COPY --from=manifest /db /db
CMD ["cat", "/db/db-manifest.json"]

# ---- Variante vacía para pruebas de humo de la cadena (sin bases reales)
FROM ${BASE_IMAGE} AS vacia
RUN mkdir -p /db && printf '{"tag": "vacia", "vacia": true, "bases": {}}\n' > /db/db-manifest.json
CMD ["cat", "/db/db-manifest.json"]
