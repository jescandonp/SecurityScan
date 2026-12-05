# syntax=docker/dockerfile:1.7
# warscan-core: orquestador Python, enmascarador, canary-check, gate, Gitleaks, openpyxl.
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS fetch
WORKDIR /src
COPY versions.lock ./
COPY docker/fetch_verify.py docker/common.sh docker/
COPY docker/sigstore docker/sigstore
COPY docker/requirements/core.txt docker/requirements/
RUN --mount=type=secret,id=build_ca,required=false \
    docker/common.sh python docker/fetch_verify.py --lock versions.lock --dest /opt/warscan gitleaks
RUN --mount=type=secret,id=build_ca,required=false \
    docker/common.sh python -m pip install --no-cache-dir --disable-pip-version-check \
      --require-hashes --only-binary=:all: --target /opt/warscan/site \
      -r docker/requirements/core.txt

FROM ${BASE_IMAGE}
ARG WARSCAN_VERSION=dev
LABEL org.opencontainers.image.title="warscan-core" \
      org.opencontainers.image.version="${WARSCAN_VERSION}" \
      org.opencontainers.image.description="warscan: orquestador, enmascarador y reportes (uso interno)"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/warscan/py:/opt/warscan/site \
    PATH=/opt/warscan/bin:$PATH HOME=/tmp \
    WARSCAN_IMAGE=warscan-core WARSCAN_TOOLS="gitleaks"
COPY --from=fetch /opt/warscan/bin/gitleaks /opt/warscan/bin/
COPY --from=fetch /opt/warscan/site /opt/warscan/site
COPY --from=fetch /opt/warscan/manifest/ /opt/warscan/manifest/
COPY versions.lock /opt/warscan/versions.lock
COPY src/warscan /opt/warscan/py/warscan
RUN groupadd -g 10001 scanner \
 && useradd -u 10001 -g 10001 -M -d /tmp -s /usr/sbin/nologin scanner \
 && mkdir -p /work /out /db && chown 10001:10001 /work /out
USER 10001:10001
ENTRYPOINT ["python", "-m", "warscan"]
CMD ["version"]
