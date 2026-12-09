#!/bin/bash
# Prueba de canarios DENTRO de los contenedores (Fase 0, AC-T1).
#  1. corrida limpia sobre un WAR sintético → canary-check ok, gate 0;
#  2. se siembran canarios en /work y se fugan a /out (texto, UTF-16, xlsx, JWT y una llave
#     PEM que solo detecta Gitleaks/patrón) → canary-check borra lo contaminado, gate 5.
# Requiere imágenes construidas y Python en el host solo para generar el WAR sintético.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
tmp=$(mktemp -d)
trap '[ "${KEEP:-0}" = 1 ] || rm -rf "$tmp"' EXIT
mkdir -p "$tmp/entrega"
CANARIES="$tmp/canaries.json"
"$PY" - "$tmp/entrega/sintetico-1.0.war" "$CANARIES" <<'P'
import json, sys
from pathlib import Path
sys.path.insert(0, "tests/integration")
from synthwar import build_war, make_canaries
c = make_canaries()
build_war(Path(sys.argv[1]), c)
Path(sys.argv[2]).write_text(json.dumps(c))
P

echo "== 1) corrida limpia"
rc=0; ./warscan.sh scan "$tmp/entrega" --out "$tmp/out1" --project canario >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 3 ]; then
  # Con una warscan-db incompleta (p. ej. "vacia" o sin Grype) la etapa deps falla por bases
  # faltantes; eso no afecta a esta prueba. Cualquier otra etapa fallida sí es un error.
  "$PY" - "$tmp/out1/estado" <<'P' || { echo "FALLO: corrida limpia devolvió 3"; exit 1; }
import json, sys
from pathlib import Path
bad = [f.stem for f in Path(sys.argv[1]).glob("*.json")
       if json.loads(f.read_text())["resultado"] == "fallo"
       and not (f.stem == "deps" and json.loads(f.read_text())["detalles"].get("bases_faltantes"))]
sys.exit(1 if bad else 0)
P
  echo "   (deps falló solo por bases faltantes en warscan-db: se acepta en esta prueba)"
elif [ "$rc" -ne 0 ]; then echo "FALLO: corrida limpia devolvió $rc"; exit 1; fi
if grep -rqF -f <("$PY" -c "import json,sys;print('\n'.join(json.load(open('$CANARIES')).values()))") "$tmp/out1" 2>/dev/null; then
  echo "FALLO: canario en la salida limpia"; exit 1; fi
echo "   ok (gate 0, sin canarios)"

echo "== 2) fuga deliberada"
mkdir -p "$tmp/out2"; chmod 2770 "$tmp/out2"
export INPUT_DIR="$tmp/entrega" OUT_DIR="$tmp/out2" OUT_GID=$(stat -c %g "$tmp/out2")
docker compose run --rm --no-deps -T -v "$CANARIES:/tmp/canaries.json:ro" --entrypoint python report - <<'P'
import json, openpyxl
from pathlib import Path
c = json.load(open("/tmp/canaries.json"))
Path("/work/secrets").mkdir(parents=True, exist_ok=True)
Path("/work/secrets/canaries.json").write_text(json.dumps([c["db_password"], c["default_secret"], c["yaml_api_key"]]))
Path("/out/fuga-texto.txt").write_text("password=" + c["db_password"])
Path("/out/fuga-utf16.bin").write_bytes(c["default_secret"].encode("utf-16-le"))
wb = openpyxl.Workbook(); wb.active.append([c["yaml_api_key"]]); wb.save("/out/fuga.xlsx")
Path("/out/fuga-jwt.txt").write_text(c["jwt_token"])
Path("/out/fuga-pem.txt").write_text("-----BEGIN PRIVATE KEY-----\n" + c["pem_body"] + "\n-----END PRIVATE KEY-----\n")
Path("/out/legitimo.md").write_text("# informe sin secretos\n")
P
docker compose run --rm --no-deps -T report canary-check >/dev/null 2>&1
rc=0; docker compose --profile gate run --rm -T gate || rc=$?
docker compose rm -f -s >/dev/null 2>&1 || true
docker run --rm --network none --group-add "$OUT_GID" -v "$tmp/out2:/out:ro" --entrypoint python \
  "${REGISTRY:-local}/warscan-core:${WARSCAN_VERSION:-0.10.0}" -c '
import json; s=json.load(open("/out/estado/canary-check.json")); print(json.dumps(s["detalles"], indent=1))'
for f in fuga-texto.txt fuga-utf16.bin fuga.xlsx fuga-jwt.txt fuga-pem.txt; do
  [ ! -e "$tmp/out2/$f" ] || { echo "FALLO: $f no fue borrado"; exit 1; }
done
[ -e "$tmp/out2/legitimo.md" ] || { echo "FALLO: se borró un archivo legítimo"; exit 1; }
[ "$rc" -eq 5 ] || { echo "FALLO: gate devolvió $rc, se esperaba 5"; exit 1; }
echo "   ok (5 fugas detectadas y borradas, archivo legítimo intacto, gate 5)"
echo "PRUEBA DE CANARIOS EN CONTENEDORES: OK"
