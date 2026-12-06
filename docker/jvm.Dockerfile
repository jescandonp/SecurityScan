# syntax=docker/dockerfile:1.7
# warscan-jvm: Temurin JDK 21 (con jdeps), SpotBugs + Find Security Bugs, Vineflower, PMD,
# Dependency-Check (opcional; desactivado en el análisis por defecto).
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS fetch
ARG WITH_DEPENDENCY_CHECK=1
WORKDIR /src
COPY versions.lock ./
COPY docker/fetch_verify.py docker/common.sh docker/
COPY docker/sigstore docker/sigstore
RUN --mount=type=secret,id=build_ca,required=false \
    docker/common.sh python docker/fetch_verify.py --lock versions.lock --dest /opt/warscan \
      jdk spotbugs findsecbugs vineflower pmd \
 && if [ "$WITH_DEPENDENCY_CHECK" = "1" ]; then \
      docker/common.sh python docker/fetch_verify.py --lock versions.lock --dest /opt/warscan dependency-check; \
    else mkdir -p /opt/warscan/dependency-check; fi \
 && rm -rf /opt/warscan/jdk/lib/src.zip /opt/warscan/jdk/demo /opt/warscan/jdk/sample \
           /opt/warscan/jdk/man

FROM ${BASE_IMAGE}
ARG WARSCAN_VERSION=dev
LABEL org.opencontainers.image.title="warscan-jvm" \
      org.opencontainers.image.version="${WARSCAN_VERSION}" \
      org.opencontainers.image.description="warscan: análisis de bytecode, descompilación y PMD (uso interno)"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/warscan/py \
    JAVA_HOME=/opt/warscan/jdk HOME=/tmp \
    PATH=/opt/warscan/jdk/bin:/opt/warscan/spotbugs/bin:/opt/warscan/pmd/bin:/opt/warscan/dependency-check/bin:$PATH \
    WARSCAN_IMAGE=warscan-jvm WARSCAN_TOOLS="jdk spotbugs pmd dependency-check findsecbugs vineflower" \
    WARSCAN_FSB_JAR=/opt/warscan/lib/fsb.jar WARSCAN_PMD_RULESET=/opt/warscan/rules/pmd/warscan-pmd.xml WARSCAN_VINEFLOWER_JAR=/opt/warscan/lib/vineflower.jar \
    JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=/tmp"
COPY --from=fetch /opt/warscan/jdk /opt/warscan/jdk
COPY --from=fetch /opt/warscan/spotbugs /opt/warscan/spotbugs
COPY --from=fetch /opt/warscan/pmd /opt/warscan/pmd
COPY --from=fetch /opt/warscan/dependency-check /opt/warscan/dependency-check
COPY --from=fetch /opt/warscan/lib /opt/warscan/lib
COPY --from=fetch /opt/warscan/manifest/ /opt/warscan/manifest/
COPY versions.lock /opt/warscan/versions.lock
COPY rules/pmd /opt/warscan/rules/pmd
COPY src/warscan /opt/warscan/py/warscan
RUN groupadd -g 10001 scanner \
 && useradd -u 10001 -g 10001 -M -d /tmp -s /usr/sbin/nologin scanner \
 && mkdir -p /work /out /db && chown 10001:10001 /work /out
USER 10001:10001
ENTRYPOINT ["python", "-m", "warscan"]
CMD ["version"]
