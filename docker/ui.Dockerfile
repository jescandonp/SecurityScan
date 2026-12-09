# syntax=docker/dockerfile:1.7
# warscan-ui: consola web local (Fase 10). Sin socket de Docker, sin herramientas de análisis:
# solo lee informes/estados y escribe trabajos en cola/ y supresiones en config/.
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS fetch
WORKDIR /src
COPY docker/common.sh docker/
COPY docker/requirements/ui.txt docker/requirements/
RUN --mount=type=secret,id=build_ca,required=false \
    docker/common.sh python -m pip install --no-cache-dir --disable-pip-version-check \
      --require-hashes --only-binary=:all: --target /opt/warscan/site \
      -r docker/requirements/ui.txt

FROM ${BASE_IMAGE}
ARG WARSCAN_VERSION=dev
LABEL org.opencontainers.image.title="warscan-ui" \
      org.opencontainers.image.version="${WARSCAN_VERSION}" \
      org.opencontainers.image.description="warscan: consola web local, solo 127.0.0.1 (uso interno)"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/warscan/py:/opt/warscan/site \
    HOME=/tmp WARSCAN_IMAGE=warscan-ui
COPY --from=fetch /opt/warscan/site /opt/warscan/site
COPY src/warscan /opt/warscan/py/warscan
RUN groupadd -g 10001 scanner \
 && useradd -u 10001 -g 10001 -M -d /tmp -s /usr/sbin/nologin scanner \
 && mkdir -p /warscan_home /work/status /work/logs /db
USER 10001:10001
EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:8088/salud', headers={'Host': '127.0.0.1'}), timeout=2)"]
ENTRYPOINT ["python", "-m", "warscan.ui"]
