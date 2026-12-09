#!/bin/sh
# warscan (Linux / WSL). Único requisito en el host: Docker con el plugin compose.
#
#   ./warscan.sh scan <entrada> [--out DIR] [--project NOMBRE] [--delivery-version V]
#                      [--baseline findings.json] [--overrides DIR] [--db-tag AAAA-MM-DD]
#                      [--execution-target weblogic|external|embedded|unknown]
#   ./warscan.sh ui [up|down|logs]   consola web local en http://127.0.0.1:8088 (WARSCAN_HOME)
#   ./warscan.sh diff <base/findings.json> <actual/findings.json> [--out DIR]
#   ./warscan.sh doctor        versiones, IDs de imagen vs images.lock, red y compose
#   ./warscan.sh db-info       manifiesto de la imagen de bases en uso
#   ./warscan.sh clean         borra los volúmenes work y db (pide confirmación)
#   ./warscan.sh bundle [--out DIR]   paquete para un equipo sin internet (imágenes + bases + compose)
#   ./warscan.sh load <DIR>           en el destino: verifica SHA256SUMS, carga y compara con images.lock
#
# Códigos de salida (spec v2 §5.5): 5 confidencialidad · 3 etapa obligatoria · 2 uso
# · 1 umbral · 4 etapa opcional · 0 correcto.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
[ -f .env ] || { echo "warscan: falta .env (copie .env.example)" >&2; exit 2; }
# shellcheck disable=SC1091
set -a; . ./.env; set +a
REGISTRY=${REGISTRY:-local}
WARSCAN_VERSION=${WARSCAN_VERSION:-0.10.0}
CORE="$REGISTRY/warscan-core:$WARSCAN_VERSION"

die() { echo "warscan: $*" >&2; exit 2; }

compose_ok() {
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 no disponible"
  docker compose up --help 2>/dev/null | grep -q -- '--abort-on-container-failure' \
    || die "su Docker Compose no soporta --abort-on-container-failure; actualice a >= 2.30"
}

cmd_scan() {
  [ $# -ge 1 ] || die "uso: warscan.sh scan <entrada> [--out DIR] [--project NOMBRE]"
  input=$1; shift
  out="./out"; project="default"; baseline=""; DELIVERY_VERSION=""; EXECUTION_TARGET=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --delivery-version) DELIVERY_VERSION=$2; shift 2 ;;
      --overrides) [ -d "$2" ] || die "no existe la carpeta de overrides: $2"
                   OVERRIDES_DIR=$(cd "$2" && pwd); export OVERRIDES_DIR; shift 2 ;;
      --out) out=$2; shift 2 ;;
      --baseline) baseline=$2; shift 2 ;;
      --project) project=$2; shift 2 ;;
      --db-tag) case "$2" in ''|*[!A-Za-z0-9._-]*) die "etiqueta de bases inválida: $2" ;; esac
                docker image inspect "$REGISTRY/warscan-db:$2" >/dev/null 2>&1 || die "no existe $REGISTRY/warscan-db:$2"
                DB_TAG=$2; shift 2 ;;
      --execution-target) case "$2" in weblogic|external|embedded|unknown) EXECUTION_TARGET=$2 ;;
                            *) die "execution-target inválido: $2" ;; esac; shift 2 ;;
      *) die "opción desconocida: $1" ;;
    esac
  done
  [ -e "$input" ] || die "no existe la entrada: $input"
  compose_ok
  images_ok
  INPUT_DIR=$(cd "$(dirname "$input")" && pwd)/$(basename "$input")
  INPUT_ONLY=""
  if [ ! -d "$INPUT_DIR" ]; then              # un archivo: se monta su carpeta y se analiza solo él
    INPUT_ONLY=$(basename "$INPUT_DIR"); INPUT_DIR=$(dirname "$INPUT_DIR")
  fi
  mkdir -p "$out"
  chmod 2770 "$out" 2>/dev/null || true                         # grupo con escritura, sin "otros"
  OUT_DIR=$(cd "$out" && pwd)
  OUT_GID=$(stat -c %g "$OUT_DIR" 2>/dev/null || echo 10001)
  PROJECT=$project
  BASELINE_DIR=./overrides; WARSCAN_BASELINE=""
  if [ -n "$baseline" ]; then
    [ -f "$baseline" ] || die "no existe la corrida base: $baseline"
    BASELINE_DIR=$(cd "$(dirname "$baseline")" && pwd); WARSCAN_BASELINE="/baseline/$(basename "$baseline")"
  fi
  export BASELINE_DIR WARSCAN_BASELINE
  WARSCAN_IMAGE_IDS=""                        # para RunMeta: ID (digest) de cada imagen usada
  for img in core deps jvm sast; do
    WARSCAN_IMAGE_IDS="$WARSCAN_IMAGE_IDS$img=$(docker image inspect -f '{{.Id}}' "$REGISTRY/warscan-$img:$WARSCAN_VERSION" 2>/dev/null || echo ausente);"
  done
  WARSCAN_IMAGE_IDS="${WARSCAN_IMAGE_IDS}db=$(docker image inspect -f '{{.Id}}' "$REGISTRY/warscan-db:$DB_TAG" 2>/dev/null || echo ausente)"
  export INPUT_DIR INPUT_ONLY OUT_DIR OUT_GID PROJECT WARSCAN_IMAGE_IDS DELIVERY_VERSION DB_TAG EXECUTION_TARGET
  echo "warscan: entrada=$INPUT_DIR salida=$OUT_DIR proyecto=$PROJECT bases=$DB_TAG"
  rc=0
  docker compose up --abort-on-container-failure --remove-orphans report || rc=$?
  # Cualquier contenedor con código distinto de 0 es un fallo de infraestructura.
  failed=$(docker compose ps -a --format '{{.Service}} {{.ExitCode}}' | awk '$2 != 0 {print $1}')
  docker compose rm -f -s >/dev/null 2>&1 || true
  if [ "$rc" -ne 0 ] || [ -n "$failed" ]; then
    echo "warscan: fallo de infraestructura en: ${failed:-compose}" >&2
    exit 3
  fi
  docker compose --profile gate run --rm gate
}

cmd_doctor() {
  compose_ok
  bad=0
  echo "== Docker: $(docker version -f '{{.Server.Version}}') · Compose: $(docker compose version --short)"
  echo "== Imágenes vs images.lock"
  if [ ! -f images.lock ]; then echo "  [XX] falta images.lock"; bad=1; else
    while read -r ref id; do
      [ -n "$ref" ] || continue
      case "$ref" in                         # solo las imágenes de esta versión y la base en uso
        */warscan-db:"$DB_TAG"|*/warscan-*:"$WARSCAN_VERSION") ;;
        *) continue ;;
      esac
      have=$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null || echo "ausente")
      if [ "$have" = "$id" ]; then echo "  [OK] $ref"
      else echo "  [XX] $ref: esperado $id, encontrado $have"; bad=1; fi
    done < images.lock
  fi
  echo "== Versiones de herramientas dentro de cada imagen (sin red)"
  for img in core deps jvm sast; do
    docker run --rm --network none "$REGISTRY/warscan-$img:$WARSCAN_VERSION" version || bad=1
  done
  echo "== Aislamiento de red"
  docker run --rm --network none "$CORE" netcheck || bad=1
  echo "== compose.yaml efectivo"
  INPUT_DIR=${INPUT_DIR:-/nonexistent} OUT_DIR=${OUT_DIR:-/nonexistent} \
    docker compose --profile gate --profile ui config --format json \
    | docker run --rm -i --network none "$CORE" check-compose || bad=1
  if [ "$bad" -ne 0 ]; then echo "doctor: HAY PROBLEMAS; no ejecute análisis" >&2; exit 2; fi
  echo "doctor: todo en verde"
}

cmd_dbinfo() {
  docker run --rm --network none "$REGISTRY/warscan-db:$DB_TAG"
}

cmd_diff() {
  [ $# -ge 2 ] || die "uso: warscan.sh diff <base/findings.json> <actual/findings.json> [--out DIR]"
  a=$1; b=$2; shift 2; out="."
  [ "${1:-}" = "--out" ] && out=$2
  [ -f "$a" ] && [ -f "$b" ] || die "no existen los findings.json indicados"
  mkdir -p "$out"
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --user "10001:$(stat -c %g "$out" 2>/dev/null || echo 10001)" \
    -v "$(cd "$(dirname "$a")" && pwd)/$(basename "$a"):/in/base.json:ro" \
    -v "$(cd "$(dirname "$b")" && pwd)/$(basename "$b"):/in/actual.json:ro" \
    -v "$(cd "$out" && pwd):/out" "$CORE" diff-files /in/base.json /in/actual.json
}

images_ok() {
  # AC-T8: se niega a correr si una imagen de esta versión no coincide con images.lock.
  [ -f images.lock ] || die "falta images.lock: construya (scripts/build.sh) o cargue un paquete (load)"
  for img in core deps jvm sast; do
    ref="$REGISTRY/warscan-$img:$WARSCAN_VERSION"
    want=$(awk -v r="$ref" '$1 == r {print $2}' images.lock)
    have=$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null || echo ausente)
    [ -n "$want" ] || die "$ref no está en images.lock"
    [ "$want" = "$have" ] || die "$ref no coincide con images.lock (esperado $want, encontrado $have); ejecute doctor"
  done
}

# zstd si está y no se pidió gz (WARSCAN_BUNDLE_ZIP=gz para destinos Windows, que cargan .gz sin extras).
use_zstd() { [ "${WARSCAN_BUNDLE_ZIP:-}" != "gz" ] && command -v zstd >/dev/null 2>&1; }
zip_cmd() { if use_zstd; then echo "zstd -T0 -q -19"; else echo "gzip -6"; fi; }
zip_ext() { if use_zstd; then echo "zst"; else echo "gz"; fi; }

cmd_bundle() {
  out="./bundle"; [ "${1:-}" = "--out" ] && out=$2
  mkdir -p "$out"; out=$(cd "$out" && pwd)
  images_ok
  dbref="$REGISTRY/warscan-db:$DB_TAG"
  docker image inspect "$dbref" >/dev/null 2>&1 || die "no existe $dbref"
  ext=$(zip_ext); z=$(zip_cmd)
  refs=""; for img in core deps jvm sast; do refs="$refs $REGISTRY/warscan-$img:$WARSCAN_VERSION"; done
  # La consola (Fase 10) viaja si está construida.
  docker image inspect "$REGISTRY/warscan-ui:$WARSCAN_VERSION" >/dev/null 2>&1 && refs="$refs $REGISTRY/warscan-ui:$WARSCAN_VERSION"
  echo "== imágenes de herramientas"
  # shellcheck disable=SC2086
  docker save $refs | $z > "$out/warscan-$WARSCAN_VERSION-images.tar.$ext"
  echo "== bases ($DB_TAG)"
  docker save "$dbref" | $z > "$out/warscan-db-$DB_TAG.tar.$ext"
  echo "== compose, wrappers y candados"
  tmp=$(mktemp -d)
  mkdir -p "$tmp/warscan/overrides" "$tmp/warscan/docs"
  cp compose.yaml warscan.sh warscan.ps1 .env.example versions.lock README.md CHANGELOG.md "$tmp/warscan/"
  cp docs/CONFIG.md "$tmp/warscan/docs/"; cp -r ci bandeja "$tmp/warscan/" 2>/dev/null || true
  cp overrides/*.example* "$tmp/warscan/overrides/" 2>/dev/null || true
  for r in $refs "$dbref"; do echo "$r $(docker image inspect -f '{{.Id}}' "$r")"; done > "$tmp/warscan/images.lock"
  sed -e "s/^WARSCAN_VERSION=.*/WARSCAN_VERSION=$WARSCAN_VERSION/" -e "s/^DB_TAG=.*/DB_TAG=$DB_TAG/" \
    .env.example > "$tmp/warscan/.env.example"
  tar -C "$tmp" -czf "$out/warscan-$WARSCAN_VERSION-compose.tar.gz" warscan
  rm -rf "$tmp"
  (cd "$out" && sha256sum "warscan-$WARSCAN_VERSION-images.tar.$ext" "warscan-db-$DB_TAG.tar.$ext" \
     "warscan-$WARSCAN_VERSION-compose.tar.gz" > SHA256SUMS)
  echo "== paquete listo en $out"; cat "$out/SHA256SUMS"
}

cmd_load() {
  [ $# -ge 1 ] && [ -f "$1/SHA256SUMS" ] || die "uso: warscan.sh load <carpeta del paquete con SHA256SUMS>"
  dir=$(cd "$1" && pwd)
  (cd "$dir" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS no coincide: paquete alterado o incompleto"
  for f in "$dir"/warscan-*-images.tar.* "$dir"/warscan-db-*.tar.*; do
    case "$f" in *.zst) zstd -dcq "$f" ;; *.gz) gzip -dc "$f" ;; esac | docker load -q
  done
  lock=$(tar -xzf "$dir"/warscan-*-compose.tar.gz -O warscan/images.lock)
  bad=0
  echo "$lock" | while read -r ref id; do
    have=$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null || echo ausente)
    if [ "$have" = "$id" ]; then echo "  [OK] $ref"; else echo "  [XX] $ref: $have"; exit 1; fi
  done || bad=1
  [ "$bad" = 0 ] || die "las imágenes cargadas no coinciden con images.lock del paquete"
  echo "load: imágenes verificadas. Siguiente paso: ./warscan.sh doctor"
}

cmd_clean() {
  printf "Esto borra los volúmenes work y db de warscan (material confidencial). ¿Continuar? [s/N] "
  read -r ans
  case "$ans" in
    s|S|si|sí|SI) INPUT_DIR=/nonexistent OUT_DIR=/nonexistent \
                    docker compose --profile gate --profile ui down -v --remove-orphans ;;
    *) echo "cancelado" ;;
  esac
}

# Consola web local (Fase 10). Corre como servicio `ui` del compose, publicada solo en 127.0.0.1.
# No lanza análisis: los deja en WARSCAN_HOME/cola/ y los toma el ejecutor del host
# (bandeja/analizar.sh --consola, que `consola.sh` arranca junto con este servicio).
cmd_ui() {
  action=${1:-up}
  export INPUT_DIR=/nonexistent OUT_DIR=/nonexistent       # no se usan; compose los exige
  case "$action" in
    up)
      WARSCAN_HOME=${WARSCAN_HOME:-$HOME/warscan}
      [ -d "$WARSCAN_HOME/bandeja" ] || die "no existe $WARSCAN_HOME/bandeja (ejecute: bandeja/analizar.sh init)"
      WARSCAN_HOME=$(cd "$WARSCAN_HOME" && pwd)
      for d in cola config .estado informes; do mkdir -p "$WARSCAN_HOME/$d"; done
      chmod 2770 "$WARSCAN_HOME/cola" "$WARSCAN_HOME/config" 2>/dev/null || true   # el contenedor escribe por grupo
      HOME_GID=$(stat -c %g "$WARSCAN_HOME/cola" 2>/dev/null || echo 10001)
      ref="$REGISTRY/warscan-ui:$WARSCAN_VERSION"
      have=$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null || echo ausente)
      [ "$have" != ausente ] || die "no existe $ref (scripts/build.sh ui, o cargue un paquete que la traiga)"
      want=$(awk -v r="$ref" '$1 == r {print $2}' images.lock 2>/dev/null)
      [ -z "$want" ] || [ "$want" = "$have" ] || die "$ref no coincide con images.lock; ejecute doctor"
      export WARSCAN_HOME HOME_GID
      docker compose --profile ui up -d ui
      echo "consola: http://127.0.0.1:${UI_PORT:-8088}  (WARSCAN_HOME=$WARSCAN_HOME)"
      echo "consola: los análisis los ejecuta '$WARSCAN_HOME/consola.sh' o 'bandeja/analizar.sh --consola'"
      ;;
    down) docker compose --profile ui rm -f -s ui ui-init ;;
    logs) docker compose --profile ui logs --tail 200 ui ;;
    *) die "uso: warscan.sh ui [up|down|logs]" ;;
  esac
}

sub=${1:-}; [ $# -gt 0 ] && shift
case "$sub" in
  scan) cmd_scan "$@" ;;
  diff) cmd_diff "$@" ;;
  bundle) cmd_bundle "$@" ;;
  load) cmd_load "$@" ;;
  doctor) cmd_doctor ;;
  db-info) cmd_dbinfo ;;
  clean) cmd_clean ;;
  ui) cmd_ui "$@" ;;
  *) sed -n '2,17p' "$0"; exit 2 ;;
esac
