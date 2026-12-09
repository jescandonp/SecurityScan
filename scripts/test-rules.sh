#!/bin/bash
# Pruebas de las reglas Semgrep propias (anotaciones ruleid:/ok: de tests/semgrep) dentro de
# warscan-sast, sin red. Rutas absolutas siempre: una relativa que empiece por r/ la toma el
# registro de Semgrep.
set -euo pipefail
cd "$(dirname "$0")/.."
docker run --rm --network none -v "$PWD:/w:ro" --entrypoint sh \
  "${REGISTRY:-local}/warscan-sast:${WARSCAN_VERSION:-0.10.0}" -c '
  mkdir -p /tmp/reglas && cp /w/rules/custom/*.yaml /w/tests/semgrep/* /tmp/reglas/ &&
  semgrep --test --metrics=off --disable-version-check /tmp/reglas 2>&1 | grep -E "tests|✖|missed|incorrect"'
