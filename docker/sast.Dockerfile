# syntax=docker/dockerfile:1.7
# warscan-sast: Semgrep CE (fijado, reglas locales), Node LTS + Retire.js.
# AVISO DE LICENCIA: cuando incluya las reglas comunitarias de Semgrep (Fase 3), esta imagen
# NO puede salir del registro privado del equipo (Semgrep Rules License: solo uso interno).
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS fetch
WORKDIR /src
COPY versions.lock ./
COPY docker/fetch_verify.py docker/common.sh docker/
COPY docker/sigstore docker/sigstore
COPY docker/requirements/sast.txt docker/requirements/
COPY docker/retire/package.json docker/retire/package-lock.json /opt/warscan/retire/
RUN --mount=type=secret,id=build_ca,required=false \
    docker/common.sh python docker/fetch_verify.py --lock versions.lock --dest /opt/warscan node
RUN --mount=type=secret,id=build_ca,required=false \
    docker/common.sh python -m venv /opt/warscan/semgrep \
 && docker/common.sh /opt/warscan/semgrep/bin/pip install --no-cache-dir --disable-pip-version-check \
      --require-hashes --only-binary=:all: -r docker/requirements/sast.txt
RUN --mount=type=secret,id=build_ca,required=false \
    cd /opt/warscan/retire \
 && PATH=/opt/warscan/node/bin:$PATH /src/docker/common.sh \
      npm ci --ignore-scripts --omit=dev --no-audit --no-fund --cache /tmp/npm-cache \
 && rm -rf /tmp/npm-cache /opt/warscan/node/lib/node_modules/npm /opt/warscan/node/lib/node_modules/corepack \
           /opt/warscan/node/bin/npm /opt/warscan/node/bin/npx /opt/warscan/node/bin/corepack \
           /opt/warscan/node/include /opt/warscan/node/share

FROM ${BASE_IMAGE}
ARG WARSCAN_VERSION=dev
LABEL org.opencontainers.image.title="warscan-sast" \
      org.opencontainers.image.version="${WARSCAN_VERSION}" \
      org.opencontainers.image.description="warscan: SAST y front (USO INTERNO, registro privado)"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/warscan/py HOME=/tmp \
    PATH=/opt/warscan/bin:/opt/warscan/node/bin:/opt/warscan/retire/node_modules/.bin:$PATH \
    WARSCAN_IMAGE=warscan-sast WARSCAN_TOOLS="semgrep node retire" \
    SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 \
    SEMGREP_RULES_LOCAL=/opt/warscan/rules
COPY --from=fetch /opt/warscan/node /opt/warscan/node
COPY --from=fetch /opt/warscan/semgrep /opt/warscan/semgrep
COPY --from=fetch /opt/warscan/retire /opt/warscan/retire
COPY --from=fetch /opt/warscan/manifest/ /opt/warscan/manifest/
COPY rules /opt/warscan/rules
COPY versions.lock /opt/warscan/versions.lock
COPY src/warscan /opt/warscan/py/warscan
RUN groupadd -g 10001 scanner \
 && useradd -u 10001 -g 10001 -M -d /tmp -s /usr/sbin/nologin scanner \
 && mkdir -p /work /out /db /opt/warscan/bin && chown 10001:10001 /work /out \
 && ln -s /opt/warscan/semgrep/bin/semgrep /opt/warscan/bin/semgrep \
 && ln -s /opt/warscan/semgrep/bin/pysemgrep /opt/warscan/bin/pysemgrep
USER 10001:10001
ENTRYPOINT ["python", "-m", "warscan"]
CMD ["version"]
