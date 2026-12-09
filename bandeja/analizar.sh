#!/bin/sh
# Bandeja de entrada de warscan (spec v2 §13.4-13.5, niveles 1 y 2), Linux / WSL.
#
#   bandeja/analizar.sh init [WARSCAN_HOME]   crea la estructura y deja analizar.sh y consola.sh
#   bandeja/analizar.sh [--vigilar]           analiza cada entrega lista de bandeja/ (y la cola)
#   bandeja/analizar.sh --consola             ejecutor de la consola web: solo toma trabajos de cola/
#
# WARSCAN_HOME (por defecto ~/warscan):
#   bandeja/<proyecto>-<version>/   una carpeta (o un .war/.zip) por entrega
#   en-proceso/                     la entrega mientras se analiza
#   informes/<proyecto>/<version>_<AAAA-MM-DD_HHMM>/   PDF, HTML, Excel, findings.json, run.log
#   procesadas/                     la entrega original, intacta (WARSCAN_BORRAR_PROCESADAS=1 la borra)
#   config/                         overrides por proyecto, supresiones, umbrales (se monta en /overrides)
#   cola/                           trabajos que deja la consola web (Fase 10)
#
# Una entrega está lista con un archivo LISTO vacío o cuando no cambia en WARSCAN_ESTABLE_S (60 s).
# La corrida anterior del mismo proyecto se usa como base del diff automáticamente.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)            # carpeta de warscan (donde está warscan.sh)
WARSCAN=${WARSCAN_SH:-$HERE/warscan.sh}
ESTABLE_S=${WARSCAN_ESTABLE_S:-60}
PAUSA_S=${WARSCAN_PAUSA_S:-30}

say() { echo "analizar: $*"; }
die() { echo "analizar: $*" >&2; exit 2; }

layout() {
  for d in bandeja en-proceso informes procesadas config cola .estado; do mkdir -p "$1/$d"; done
  chmod 2770 "$1/informes" "$1/cola" "$1/config" 2>/dev/null || true
}

cmd_init() {
  home=${1:-${WARSCAN_HOME:-$HOME/warscan}}
  layout "$home"
  home=$(cd "$home" && pwd)
  cat > "$home/analizar.sh" <<FIN
#!/bin/sh
# Acceso directo generado por 'bandeja/analizar.sh init'.
WARSCAN_HOME="$home" exec "$HERE/bandeja/analizar.sh" "\$@"
FIN
  chmod +x "$home/analizar.sh"
  cat > "$home/consola.sh" <<FIN
#!/bin/sh
# Consola web local (generado por 'bandeja/analizar.sh init'): arranca el servicio ui en
# 127.0.0.1 y deja este ejecutor tomando la cola. Ctrl+C detiene el ejecutor; la consola sigue
# arriba hasta '$HERE/warscan.sh ui down'.
set -e
export WARSCAN_HOME="$home"
"$HERE/warscan.sh" ui up
if command -v xdg-open >/dev/null 2>&1; then xdg-open "http://127.0.0.1:\${UI_PORT:-8088}" >/dev/null 2>&1 & fi
exec "$HERE/bandeja/analizar.sh" --consola
FIN
  chmod +x "$home/consola.sh"
  say "config/ se monta como /overrides (warscan.yaml, <proyecto>.yaml; ver docs/CONFIG.md)"
  say "listo: deje cada entrega en $home/bandeja/ y ejecute $home/analizar.sh"
  say "consola web: $home/consola.sh (http://127.0.0.1:8088)"
}

# Firma barata del contenido: número de archivos, bytes y última modificación.
firma() {
  find "$1" -type f -printf '%s %T@\n' 2>/dev/null | awk '{n++; b+=$1; if ($2>m) m=$2} END {printf "%d:%d:%s", n, b, m}'
}

# 0 = lista; 1 = todavía cambiando (o recién vista).
lista() {
  e=$1; name=$(basename "$e")
  [ -f "$e/LISTO" ] && return 0
  f=$(firma "$e"); st="$HOME_DIR/.estado/$name.firma"; now=$(date +%s)
  if [ -f "$st" ]; then
    read -r old_f old_t < "$st" || true
    if [ "$old_f" = "$f" ]; then
      [ $((now - old_t)) -ge "$ESTABLE_S" ] && return 0
      return 1
    fi
  fi
  printf '%s %s\n' "$f" "$now" > "$st"
  return 1
}

# <proyecto>-<version> con versión que empieza por dígito: SICobertura-1.9.24, app-web-2.0.1-RC1.
proyecto_de() { echo "$1" | sed -E 's/\.(war|zip)$//; s/-[0-9][0-9A-Za-z._-]*$//'; }
version_de() { echo "$1" | sed -E 's/\.(war|zip)$//' | sed -nE 's/^.+-([0-9][0-9A-Za-z._-]*)$/\1/p'; }

# Archivo clave=valor atómico en .estado/ (la consola lo lee; nadie lo evalúa).
kv_write() {
  f=$1; shift
  printf '%s\n' "$@" > "$f.tmp" && mv -f "$f.tmp" "$f"
}

# Latido para la consola: modo, bases disponibles y versión (la consola no puede consultar Docker).
latido() {
  tags=$(docker image ls --format '{{.Tag}}' "$REGISTRY/warscan-db" 2>/dev/null | grep -v '^<none>$' | tr '\n' ' ' || true)
  kv_write "$HOME_DIR/.estado/ejecutor.txt" "latido=$(date +%s)" "modo=$MODO" "pausa=$PAUSA_S" \
    "db_tag=$DB_TAG" "db_tags=$tags" "warscan=$WARSCAN_VERSION"
}

# J_* = opciones de un trabajo de la consola (vacías en el flujo de bandeja).
J_PROYECTO=""; J_VERSION=""; J_DB=""; J_TARGET=""; J_BASE="auto"; J_ORIGEN="bandeja"

analizar() {
  e=$1; name=$(basename "$e")
  proyecto=$(proyecto_de "$name"); version=$(version_de "$name")
  [ -n "$J_PROYECTO" ] && proyecto=$J_PROYECTO
  [ -n "$J_VERSION" ] && version=$J_VERSION
  if [ -z "$version" ] && [ "$VIGILAR" = 0 ] && [ -t 0 ]; then
    printf 'analizar: no se pudo leer proyecto-version de "%s".\n  Proyecto [%s]: ' "$name" "$proyecto"
    read -r p; [ -n "$p" ] && proyecto=$p
    printf '  Versión: '; read -r version
  fi
  [ -n "$version" ] || version="sin-version"
  safe() { echo "$1" | tr -c 'A-Za-z0-9._-' '_' | sed 's/_*$//'; }
  proyecto=$(safe "$proyecto"); version=$(safe "$version")
  stamp=$(date +%Y-%m-%d_%H%M)
  trabajo="$HOME_DIR/en-proceso/$name"
  mv "$e" "$trabajo"
  rm -f "$HOME_DIR/.estado/$name.firma"
  out="$HOME_DIR/informes/$proyecto/${version}_$stamp"
  # La corrida más reciente del mismo proyecto (antes de crear la carpeta de la actual).
  case "$J_BASE" in
    auto) base=$(ls -1t "$HOME_DIR/informes/$proyecto"/*/findings.json 2>/dev/null | head -n1 || true) ;;
    ninguna) base="" ;;
    *) base="$HOME_DIR/informes/$proyecto/$J_BASE/findings.json"; [ -f "$base" ] || base="" ;;
  esac
  mkdir -p "$out"
  say "$name → proyecto=$proyecto versión=$version${base:+ base=$(basename "$(dirname "$base")")}"
  set -- "$trabajo" --out "$out" --project "$proyecto" --delivery-version "$version" --overrides "$HOME_DIR/config"
  [ -n "$base" ] && set -- "$@" --baseline "$base"
  [ -n "$J_DB" ] && set -- "$@" --db-tag "$J_DB"
  [ -n "$J_TARGET" ] && set -- "$@" --execution-target "$J_TARGET"
  kv_write "$HOME_DIR/.estado/en_curso.txt" "entrega=$name" "proyecto=$proyecto" "version=$version" \
    "salida=informes/$proyecto/${version}_$stamp" "inicio=$(date +%s)" "origen=$J_ORIGEN"
  # Toda la salida va a la terminal; a ejecutor.log (que la consola puede ofrecer) solo las líneas
  # propias de warscan y de la compuerta, nunca la salida de las herramientas.
  rcf="$HOME_DIR/.estado/rc.$$"
  { rc=0; "$WARSCAN" scan "$@" 2>&1 || rc=$?; echo "$rc" > "$rcf"; } \
    | tee /dev/stderr | grep -E '^(warscan|gate): ' > "$out/ejecutor.log" || true
  rc=$(cat "$rcf" 2>/dev/null || echo 3); rm -f "$rcf"
  rm -f "$HOME_DIR/.estado/en_curso.txt"
  echo "$rc" > "$out/codigo_salida.txt"
  if [ "${WARSCAN_BORRAR_PROCESADAS:-0}" = 1 ]; then
    rm -rf "$trabajo"
  else
    dest="$HOME_DIR/procesadas/$name"; [ -e "$dest" ] && dest="${dest}_$stamp"
    mv "$trabajo" "$dest"
  fi
  case $rc in
    0) say "$name: correcto" ;;
    1) say "$name: supera el umbral de la política (código 1)" ;;
    4) say "$name: falló una etapa opcional (código 4); el informe lo indica" ;;
    5) say "$name: control de confidencialidad bloqueó la publicación (código 5)" ;;
    *) say "$name: la corrida no terminó bien (código $rc); ver $out/run.log" ;;
  esac
  pdf=$(ls -1 "$out"/*.pdf 2>/dev/null | head -n1 || true)
  if [ -n "$pdf" ]; then
    say "informe: $pdf"
    if [ "$VIGILAR" = 0 ] && [ "${WARSCAN_ABRIR_PDF:-1}" = 1 ] && command -v xdg-open >/dev/null 2>&1; then
      xdg-open "$pdf" >/dev/null 2>&1 &
    fi
  fi
}

# Trabajos de la consola: cola/<id>.trabajo con líneas clave=valor. Cada valor se valida con el
# mismo alfabeto que usa la consola y nunca se evalúa. Si la entrega aún se copia (y el trabajo no
# pide forzar), el trabajo espera a la siguiente pasada.
procesar_cola() {
  for t in "$HOME_DIR"/cola/*.trabajo; do
    [ -f "$t" ] || continue
    entrega=""; J_PROYECTO=""; J_VERSION=""; J_DB=""; J_TARGET=""; J_BASE="auto"; forzar=0; malo=""
    while IFS='=' read -r k v || [ -n "$k" ]; do
      case "$v" in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) malo=$k ;; esac
      case "$k" in
        entrega) entrega=$v ;; proyecto) J_PROYECTO=$v ;; version) J_VERSION=$v ;; db_tag) J_DB=$v ;;
        execution_target) J_TARGET=$v ;; base) J_BASE=$v ;; forzar) forzar=$v ;;
        *) malo=$k ;;
      esac
    done < "$t"
    e="$HOME_DIR/bandeja/$entrega"
    if [ -n "$malo" ] || [ -z "$entrega" ] || [ -z "$J_PROYECTO" ] || [ -z "$J_VERSION" ] || [ -L "$e" ] || [ ! -e "$e" ]; then
      say "trabajo $(basename "$t") descartado (campo '${malo:-entrega}' inválido o la entrega ya no está)"
      mv -f "$t" "$HOME_DIR/.estado/$(basename "$t").descartado" 2>/dev/null || rm -f "$t"
      continue
    fi
    if [ -f "$e" ]; then                       # .war/.zip suelto: a su carpeta, como en la pasada
      d="${e%.*}"
      if [ -e "$d" ]; then say "trabajo $(basename "$t"): ya existe $d"; rm -f "$t"; continue; fi
      mkdir "$d"; mv "$e" "$d/"; e=$d
    fi
    if [ "$forzar" != 1 ] && ! lista "$e"; then
      say "$entrega: esperando a que termine de copiarse (trabajo en cola)"
      continue
    fi
    rm -f "$t"
    J_ORIGEN=consola
    analizar "$e"
    J_PROYECTO=""; J_VERSION=""; J_DB=""; J_TARGET=""; J_BASE="auto"; J_ORIGEN="bandeja"
    latido
  done
}

# Una pasada: analiza las listas; devuelve en PENDIENTES cuántas siguen cambiando.
pasada() {
  PENDIENTES=0
  for e in "$HOME_DIR"/bandeja/* ; do
    [ -e "$e" ] || continue
    case $(basename "$e") in .*|LISTO) continue ;; esac
    if [ -f "$e" ]; then
      case "$e" in *.war|*.zip|*.WAR|*.ZIP) ;; *) continue ;; esac
      # Un archivo suelto: se mete en su carpeta para tratarlo igual que el resto.
      d="${e%.*}"; [ -e "$d" ] && continue
      mkdir "$d"; mv "$e" "$d/"; e=$d
    fi
    if lista "$e"; then
      analizar "$e"
    else
      PENDIENTES=$((PENDIENTES + 1))
      say "$(basename "$e"): esperando a que termine de copiarse (o cree un archivo LISTO)"
    fi
  done
}

# Valor de una clave de .env (solo para el latido; no se evalúa ni se exporta).
env_de() {
  [ -f "$HERE/.env" ] || return 0
  sed -n "s/^$1=\([A-Za-z0-9._:/-]*\)[[:space:]]*$/\1/p" "$HERE/.env" | tail -n1
}

case "${1:-}" in
  init) shift; cmd_init "$@"; exit 0 ;;
  -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
esac
VIGILAR=0; MODO=pasada
case "${1:-}" in
  --vigilar) VIGILAR=1; MODO=vigilar ;;
  --consola) VIGILAR=1; MODO=consola; PAUSA_S=${WARSCAN_PAUSA_S:-5} ;;
  "") ;;
  *) die "opción desconocida: $1 (use --vigilar, --consola o init)" ;;
esac
HOME_DIR=${WARSCAN_HOME:-$HOME/warscan}
[ -d "$HOME_DIR/bandeja" ] || die "no existe $HOME_DIR/bandeja (ejecute: bandeja/analizar.sh init)"
HOME_DIR=$(cd "$HOME_DIR" && pwd)
[ -x "$WARSCAN" ] || die "no se encuentra warscan.sh en $WARSCAN"
layout "$HOME_DIR"
REGISTRY=$(env_de REGISTRY); REGISTRY=${REGISTRY:-local}
DB_TAG=$(env_de DB_TAG)
WARSCAN_VERSION=$(env_de WARSCAN_VERSION)
# Un solo ejecutor a la vez (doble clic repetido, o --vigilar más una pasada manual).
LOCK="$HOME_DIR/.estado/ejecutor.lock"
mkdir "$LOCK" 2>/dev/null || die "ya hay un análisis en curso ($LOCK); si no es así, borre esa carpeta"
trap 'rmdir "$LOCK" 2>/dev/null || true; rm -f "$HOME_DIR/.estado/ejecutor.txt" "$HOME_DIR/.estado/en_curso.txt"' EXIT
trap 'exit 130' INT TERM
rm -f "$HOME_DIR/.estado/en_curso.txt"           # restos de una corrida interrumpida

case "$MODO" in
  consola)
    say "ejecutor de la consola: tomando trabajos de $HOME_DIR/cola (cada $PAUSA_S s; Ctrl+C para salir)"
    while :; do latido; procesar_cola; sleep "$PAUSA_S"; done ;;
  vigilar)
    say "vigilando $HOME_DIR/bandeja y cola/ (cada $PAUSA_S s; Ctrl+C para salir)"
    while :; do latido; procesar_cola; pasada; sleep "$PAUSA_S"; done ;;
esac
pasada
while [ "$PENDIENTES" -gt 0 ]; do       # doble clic: espera las que aún se están copiando
  sleep 10; pasada
done
