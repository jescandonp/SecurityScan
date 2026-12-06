#!/bin/sh
# Bandeja de entrada de warscan (spec v2 §13.4-13.5, nivel 1), Linux / WSL.
#
#   bandeja/analizar.sh init [WARSCAN_HOME]   crea la estructura y deja un acceso directo
#   bandeja/analizar.sh [--vigilar]           analiza cada entrega lista de bandeja/
#
# WARSCAN_HOME (por defecto ~/warscan):
#   bandeja/<proyecto>-<version>/   una carpeta (o un .war/.zip) por entrega
#   en-proceso/                     la entrega mientras se analiza
#   informes/<proyecto>/<version>_<AAAA-MM-DD_HHMM>/   PDF, HTML, Excel, findings.json, run.log
#   procesadas/                     la entrega original, intacta (WARSCAN_BORRAR_PROCESADAS=1 la borra)
#   config/                         overrides por proyecto, supresiones, umbrales (se monta en /overrides)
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
  for d in bandeja en-proceso informes procesadas config .estado; do mkdir -p "$1/$d"; done
  chmod 2770 "$1/informes" 2>/dev/null || true
}

cmd_init() {
  home=${1:-${WARSCAN_HOME:-$HOME/warscan}}
  layout "$home"
  home=$(cd "$home" && pwd)
  cat > "$home/analizar.sh" <<EOF
#!/bin/sh
# Acceso directo generado por 'bandeja/analizar.sh init'.
WARSCAN_HOME="$home" exec "$HERE/bandeja/analizar.sh" "\$@"
EOF
  chmod +x "$home/analizar.sh"
  say "config/ se monta como /overrides (warscan.yaml, <proyecto>.yaml; ver docs/CONFIG.md)"
  say "listo: deje cada entrega en $home/bandeja/ y ejecute $home/analizar.sh"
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

analizar() {
  e=$1; name=$(basename "$e")
  proyecto=$(proyecto_de "$name"); version=$(version_de "$name")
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
  mkdir -p "$out"
  # La corrida más reciente del mismo proyecto (la actual aún no tiene findings.json).
  base=$(ls -1t "$HOME_DIR/informes/$proyecto"/*/findings.json 2>/dev/null | head -n1 || true)
  say "$name → proyecto=$proyecto versión=$version${base:+ base=$(basename "$(dirname "$base")")}"
  set -- "$trabajo" --out "$out" --project "$proyecto" --delivery-version "$version" --overrides "$HOME_DIR/config"
  [ -n "$base" ] && set -- "$@" --baseline "$base"
  rc=0
  "$WARSCAN" scan "$@" || rc=$?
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

case "${1:-}" in
  init) shift; cmd_init "$@"; exit 0 ;;
  -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
esac
VIGILAR=0
[ "${1:-}" = "--vigilar" ] && VIGILAR=1
HOME_DIR=${WARSCAN_HOME:-$HOME/warscan}
[ -d "$HOME_DIR/bandeja" ] || die "no existe $HOME_DIR/bandeja (ejecute: bandeja/analizar.sh init)"
HOME_DIR=$(cd "$HOME_DIR" && pwd)
[ -x "$WARSCAN" ] || die "no se encuentra warscan.sh en $WARSCAN"
layout "$HOME_DIR"
# Un solo ejecutor a la vez (doble clic repetido, o --vigilar más una pasada manual).
LOCK="$HOME_DIR/.estado/ejecutor.lock"
mkdir "$LOCK" 2>/dev/null || die "ya hay un análisis en curso ($LOCK); si no es así, borre esa carpeta"
trap 'rmdir "$LOCK" 2>/dev/null || true' EXIT INT TERM

if [ "$VIGILAR" = 1 ]; then
  say "vigilando $HOME_DIR/bandeja (cada $PAUSA_S s; Ctrl+C para salir)"
  while :; do pasada; sleep "$PAUSA_S"; done
fi
pasada
while [ "$PENDIENTES" -gt 0 ]; do       # doble clic: espera las que aún se están copiando
  sleep 10; pasada
done
