# syntax=docker/dockerfile:1.7
# warscan-deps: Syft, Trivy y Grype (binarios Go verificados por SHA-256 + firma sigstore).
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS fetch
WORKDIR /src
COPY versions.lock ./
COPY docker/fetch_verify.py docker/common.sh docker/
COPY docker/sigstore docker/sigstore
RUN --mount=type=secret,id=build_ca,required=false \
    docker/common.sh python docker/fetch_verify.py --lock versions.lock --dest /opt/warscan \
      cosign trivy grype syft

FROM ${BASE_IMAGE}
ARG WARSCAN_VERSION=dev
LABEL org.opencontainers.image.title="warscan-deps" \
      org.opencontainers.image.version="${WARSCAN_VERSION}" \
      org.opencontainers.image.description="warscan: SBOM y dependencias (uso interno)"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/warscan/py \
    PATH=/opt/warscan/bin:$PATH HOME=/tmp \
    WARSCAN_IMAGE=warscan-deps WARSCAN_TOOLS="trivy grype syft" \
    GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false
COPY --from=fetch /opt/warscan/bin/trivy /opt/warscan/bin/grype /opt/warscan/bin/syft /opt/warscan/bin/
COPY --from=fetch /opt/warscan/manifest/ /opt/warscan/manifest/
COPY versions.lock /opt/warscan/versions.lock
COPY src/warscan /opt/warscan/py/warscan
RUN groupadd -g 10001 scanner \
 && useradd -u 10001 -g 10001 -M -d /tmp -s /usr/sbin/nologin scanner \
 && mkdir -p /work /out /db && chown 10001:10001 /work /out
USER 10001:10001
ENTRYPOINT ["python", "-m", "warscan"]
CMD ["version"]
