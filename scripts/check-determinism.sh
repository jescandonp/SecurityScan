#!/bin/bash
# AC-T3: dos corridas con la misma entrada y las mismas bases dan el mismo findings.json, salvo
# metadatos (fecha de generación, duraciones y proyecto). Uso: scripts/check-determinism.sh <entrada>
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -eq 1 ] || { echo "uso: $0 <entrada>"; exit 2; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for i in 1 2; do
  mkdir -p "$tmp/o$i"; ./warscan.sh scan "$1" --out "$tmp/o$i" --project determinismo >/dev/null 2>&1 || true
done
python3 - "$tmp/o1/findings.json" "$tmp/o2/findings.json" <<'P'
import json, sys
def norm(p):
    d = json.load(open(p)); rm = d["run_meta"]; rm.pop("generado", None)
    for v in rm["etapas"].values():
        v.pop("duracion_s", None)
    return d
a, b = norm(sys.argv[1]), norm(sys.argv[2])
if a != b:
    print("DIFIERE en:", [k for k in a if a[k] != b.get(k)]); sys.exit(1)
print(f"AC-T3 OK: findings.json idéntico salvo metadatos ({len(a['findings'])} hallazgos)")
P
