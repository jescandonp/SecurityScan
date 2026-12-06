"""Inventario de librerías del front compilado (spec v2 §5.3.4; v1.0 paso 14 de la revisión).

Un bundle de Angular no trae package-lock. Se reconstruye la lista así:
1. `3rdpartylicenses.txt` (Angular CLI): nombres de paquetes incluidos.
2. Source maps (`*.js.map`): rutas `node_modules/<paquete>/…` en `sources`.
3. Sondas de versión sobre los bundles: banners `/*! <lib> v1.2.3` y sondas por librería.

Con eso se escribe un `package-lock.json` SINTÉTICO por WAR en /work/front_synth/<war>/ que
`deps` analiza con `trivy fs` sin red. Las filas resultantes se marcan como heurísticas.
Solo biblioteca estándar.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

MAX_READ = 30_000_000
_PKG = r"(@[a-z0-9][\w.\-]*/)?[a-z0-9][\w.\-]*"
# Sondas específicas: paquete → regex con un grupo de versión (sobre bytes del bundle).
PROBES: dict[str, list[re.Pattern]] = {
    "xlsx": [re.compile(rb"SheetJS[^\n]{0,200}?version\W{1,4}(\d+\.\d+\.\d+)", re.I),
             re.compile(rb"XLSX\.version\s*=\s*[\"'](\d+\.\d+\.\d+)"),
             re.compile(rb"\bversion\s*[:=]\s*[\"'](\d+\.\d+\.\d+)[\"'][^\n]{0,200}?\bSheetJS")],
    "lodash": [re.compile(rb"\bVERSION\s*=\s*[\"'](4\.\d+\.\d+)[\"'][^\n]{0,400}?lodash", re.I),
               re.compile(rb"lodash[^\n]{0,80}?\bv?(4\.\d+\.\d+)", re.I)],
    "moment": [re.compile(rb"\.version\s*=\s*[\"'](2\.\d+\.\d+)[\"'][^\n]{0,300}?moment", re.I)],
    "jquery": [re.compile(rb"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)")],
    "bootstrap": [re.compile(rb"Bootstrap v(\d+\.\d+\.\d+)")],
    "chart.js": [re.compile(rb"Chart\.js v(\d+\.\d+\.\d+)")],
    "crypto-js": [re.compile(rb"crypto-js[^\n]{0,40}?v?(\d+\.\d+\.\d+)", re.I)],
}
_BANNER = re.compile(rb"/\*[!*]?\s*(" + _PKG.encode() + rb")\s+v(\d+\.\d+\.\d+)\b", re.I)
_MAP_SOURCE = re.compile(r"node_modules/(" + _PKG + r")/")


def front_root(war_dir: Path) -> Path | None:
    js = [p for p in war_dir.rglob("*.js") if "WEB-INF" not in p.parts and "META-INF" not in p.parts]
    if not js:
        return None
    return war_dir


def licenses_packages(root: Path) -> set[str]:
    names = set()
    for f in root.rglob("3rdpartylicenses.txt"):
        text = f.read_text(encoding="utf-8", errors="replace")
        # Formato del CLI de Angular: bloques separados por línea en blanco; la primera línea
        # de cada bloque es el nombre del paquete (versiones antiguas) o "Package: <nombre>".
        for block in re.split(r"\n\s*\n", text):
            first = block.strip().splitlines()[0].strip() if block.strip() else ""
            m = re.match(r"^(?:Package:\s*)?(" + _PKG + r")$", first)
            if m and not first.lower().startswith(("mit", "apache", "bsd", "isc", "copyright", "license")):
                names.add(m.group(1))
    return names


def sourcemap_packages(root: Path) -> set[str]:
    names = set()
    for f in root.rglob("*.js.map"):
        try:
            doc = json.loads(f.read_text(encoding="utf-8", errors="replace")[:MAX_READ])
        except ValueError:
            continue
        for s in doc.get("sources") or []:
            m = _MAP_SOURCE.search(s or "")
            if m:
                names.add(m.group(1))
    return names


def probe_versions(root: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for f in sorted(p for p in root.rglob("*.js") if "WEB-INF" not in p.parts):
        data = f.read_bytes()[:MAX_READ]
        for name, pats in PROBES.items():
            if name in found:
                continue
            for pat in pats:
                m = pat.search(data)
                if m:
                    found[name] = m.group(1).decode()
                    break
        for m in _BANNER.finditer(data):
            name = m.group(1).decode().lower()
            if name not in found and not name.startswith("@license"):
                found[name] = m.group(len(m.groups())).decode()
    return found


def inventory(root: Path, angular: str | None = None) -> dict:
    lic = licenses_packages(root)
    maps = sourcemap_packages(root)
    versions = probe_versions(root)
    if angular and angular != "desconocida":
        versions.setdefault("@angular/core", angular)
    pkgs = sorted(lic | maps | set(versions))
    return {"paquetes": pkgs, "versiones": dict(sorted(versions.items())),
            "sin_version": sorted(p for p in pkgs if p not in versions),
            "fuentes": {"3rdpartylicenses": sorted(lic), "source_maps": sorted(maps),
                        "sondas": sorted(versions)}}


def write_synthetic(dest: Path, war: str, versions: dict[str, str]) -> Path | None:
    """package.json + package-lock.json (v3) con SOLO los paquetes de versión conocida."""
    if not versions:
        return None
    dest.mkdir(parents=True, exist_ok=True)
    deps = dict(sorted(versions.items()))
    (dest / "package.json").write_text(json.dumps(
        {"name": f"warscan-front-{war}".lower()[:200], "version": "0.0.0", "private": True,
         "dependencies": deps}, indent=2) + "\n", encoding="utf-8")
    lock = {"name": f"warscan-front-{war}".lower()[:200], "version": "0.0.0", "lockfileVersion": 3,
            "requires": True,
            "packages": {"": {"name": f"warscan-front-{war}".lower()[:200], "version": "0.0.0",
                              "dependencies": deps},
                         **{f"node_modules/{n}": {"version": v} for n, v in deps.items()}}}
    (dest / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    return dest
