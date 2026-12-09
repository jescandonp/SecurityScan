#!/bin/sh
# Construye las imágenes de warscan desde cero a partir de versions.lock y actualiza images.lock.
#
#   scripts/build.sh [all|core|deps|jvm|sast|ui|db|db-vacia] ...
#
# Variables:
#   REGISTRY          prefijo de imagen (por defecto: local)
#   WARSCAN_VERSION   etiqueta de las imágenes de herramientas (por defecto: la del paquete)
#   DB_DATE           etiqueta de warscan-db (por defecto: fecha UTC de hoy, AAAA-MM-DD)
#   BUILD_CA          bundle COMPLETO de CA (sistema + proxy corporativo) si hay inspección TLS.
#                     Se monta como secreto de BuildKit: nunca queda en la imagen.
#   NO_CACHE=1        construir sin caché (verificación "desde cero")
#   WITH_DEPENDENCY_CHECK=0  omite Dependency-Check en warscan-jvm
set -eu
cd "$(dirname "$0")/.."

REGISTRY=${REGISTRY:-local}
WARSCAN_VERSION=${WARSCAN_VERSION:-$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/warscan/__init__.py)}
DB_DATE=${DB_DATE:-$(date -u +%Y-%m-%d)}
BASE_IMAGE=$(awk '/^\[base\]/{b=1;next} /^\[/{b=0} b && /^image *=/{gsub(/.*= *"|"$/,"");print;exit}' versions.lock)
[ -n "$BASE_IMAGE" ] || { echo "build: no encuentro [base].image en versions.lock" >&2; exit 2; }
case "$BASE_IMAGE" in *@sha256:*) ;; *) echo "build: la imagen base debe ir fijada por digest" >&2; exit 2;; esac

set -- "${@:-all}"
[ "$1" = all ] && set -- core deps jvm sast ui

common_args() {
  printf '%s\n' --build-arg "BASE_IMAGE=$BASE_IMAGE" --build-arg "WARSCAN_VERSION=$WARSCAN_VERSION"
  [ "${NO_CACHE:-0}" = 1 ] && printf '%s\n' --no-cache --pull
  if [ -n "${BUILD_CA:-}" ]; then printf '%s\n' --secret "id=build_ca,src=$BUILD_CA"; fi
  if [ -n "${HTTPS_PROXY:-${https_proxy:-}}" ]; then
    # proxy en el host (p. ej. 127.0.0.1): la construcción usa la red del host
    printf '%s\n' --network host --build-arg "HTTPS_PROXY=${HTTPS_PROXY:-$https_proxy}" \
      --build-arg "https_proxy=${HTTPS_PROXY:-$https_proxy}" \
      --build-arg "NO_PROXY=${NO_PROXY:-${no_proxy:-}}"
  fi
}

build() { # nombre dockerfile etiqueta [args extra...]
  name=$1 file=$2 tag=$3; shift 3
  echo "== construyendo $tag"
  # shellcheck disable=SC2046
  IFS='
' ; set -- $(common_args) "$@"; unset IFS
  DOCKER_BUILDKIT=1 docker build -f "docker/$file" -t "$tag" "$@" .
}

record() { # etiqueta
  id=$(docker image inspect -f '{{.Id}}' "$1")
  touch images.lock
  grep -v "^$1 " images.lock > images.lock.tmp || true
  echo "$1 $id" >> images.lock.tmp
  sort images.lock.tmp > images.lock && rm -f images.lock.tmp
}

for target in "$@"; do
  case "$target" in
    core|deps|jvm|sast|ui)
      tag="$REGISTRY/warscan-$target:$WARSCAN_VERSION"
      extra=""
      [ "$target" = jvm ] && extra="WITH_DEPENDENCY_CHECK=${WITH_DEPENDENCY_CHECK:-1}"
      if [ -n "$extra" ]; then build "$target" "$target.Dockerfile" "$tag" --build-arg "$extra"
      else build "$target" "$target.Dockerfile" "$tag"; fi
      record "$tag" ;;
    db)
      tag="$REGISTRY/warscan-db:$DB_DATE"
      build db db.Dockerfile "$tag" --target final \
        --build-arg "DEPS_IMAGE=$REGISTRY/warscan-deps:$WARSCAN_VERSION" --build-arg "DB_DATE=$DB_DATE"
      record "$tag" ;;
    db-vacia)
      tag="$REGISTRY/warscan-db:vacia"
      build db db.Dockerfile "$tag" --target vacia --build-arg "DEPS_IMAGE=unused" ;;
    *) echo "build: objetivo desconocido $target" >&2; exit 2 ;;
  esac
done
echo "== images.lock"; cat images.lock 2>/dev/null || true
