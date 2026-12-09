"""Acceso de la consola a WARSCAN_HOME y al volumen de trabajo (spec v2 §13.5, nivel 2).

La consola solo LEE bandeja, informes, estados y logs; solo ESCRIBE trabajos en `cola/` y
supresiones en `config/<proyecto>.supresiones.yaml`. Nunca ejecuta Docker ni procesos: el
ejecutor en el host (bandeja/analizar.sh --consola) toma los trabajos de la cola.

Rutas dentro del contenedor (sobreescribibles por entorno para pruebas):
  UI_HOME   = /warscan_home (bandeja/ informes/ ro · cola/ config/ rw · .estado/ ro)
  UI_WORK   = /work      (status/ logs/ ro, subrutas del volumen work)
  UI_DB     = /db        (db-manifest.json, ro)
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import secrets
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ..masking import sanitize_text

# Un solo alfabeto para todo lo que viaja entre la consola y el ejecutor (nombres de entrega,
# proyecto, versión, base de CVE): el script del host lo vuelve a validar y nunca lo evalúa.
SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
JOB_ID = re.compile(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$")
FINGERPRINT = re.compile(r"^[0-9a-f]{16}$")
CVE = re.compile(r"^(CVE|GHSA|GO|PYSEC|RUSTSEC)-[A-Za-z0-9-]{4,40}$")
TARGETS = ("", "weblogic", "external", "embedded", "unknown")
SEVERITIES = ("critica", "alta", "media", "baja", "informativa")
SEV_LABEL = {"critica": "Crítica", "alta": "Alta", "media": "Media", "baja": "Baja", "informativa": "Informativa"}
# Archivos de un informe que la consola puede servir (y con qué tipo).
DOWNLOADS = {".pdf": "application/pdf", ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
             ".html": "text/html; charset=utf-8", ".md": "text/markdown; charset=utf-8",
             ".json": "application/json", ".sarif": "application/sarif+json", ".log": "text/plain; charset=utf-8"}
# Etapas en el orden del pipeline (cli.PIPELINE_STAGES) agrupadas por contenedor.
STAGES = ("prepare", "deps", "iac", "bytecode", "decompile", "pmd", "sast", "frontend", "correspondence",
          "config", "secrets", "sql", "license", "consolidate", "diff", "report", "canary-check")
DB_MAX_AGE_DAYS = 7
HEARTBEAT_GRACE_S = 120


class UiError(ValueError):
    """Entrada inválida desde un formulario (se muestra al usuario, código 400)."""


def _env_path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


@dataclass
class Home:
    root: Path = field(default_factory=lambda: _env_path("UI_HOME", "/warscan_home"))
    work: Path = field(default_factory=lambda: _env_path("UI_WORK", "/work"))
    db: Path = field(default_factory=lambda: _env_path("UI_DB", "/db"))

    # ------------------------------------------------------------------ utilidades
    @property
    def bandeja(self) -> Path:
        return self.root / "bandeja"

    @property
    def informes(self) -> Path:
        return self.root / "informes"

    @property
    def cola(self) -> Path:
        return self.root / "cola"

    @property
    def config(self) -> Path:
        return self.root / "config"

    @property
    def estado(self) -> Path:
        return self.root / ".estado"

    @staticmethod
    def _kv(path: Path) -> dict[str, str]:
        """Archivo clave=valor del ejecutor (sin evaluar nada)."""
        out: dict[str, str] = {}
        try:
            for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in ln and not ln.startswith("#"):
                    k, v = ln.split("=", 1)
                    out[k.strip()] = v.strip()
        except OSError:
            pass
        return out

    @staticmethod
    def _json(path: Path):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    @staticmethod
    def _inside(base: Path, p: Path) -> bool:
        try:
            p.resolve().relative_to(base.resolve())
            return True
        except (OSError, ValueError):
            return False

    # ------------------------------------------------------------------ bandeja
    def entregas(self) -> list[dict]:
        out = []
        if not self.bandeja.is_dir():
            return out
        queued = {j["entrega"] for j in self.trabajos()}
        for e in sorted(self.bandeja.iterdir(), key=lambda p: p.name.lower()):
            if e.name.startswith(".") or e.name == "LISTO" or e.is_symlink():
                continue
            if e.is_file() and e.suffix.lower() not in (".war", ".zip"):
                continue
            info = _scan_tree(e)
            proyecto, version = split_name(e.name)
            out.append({"nombre": e.name, "seguro": bool(SAFE.match(e.name)), "tipo": info["tipo"],
                        "bytes": info["bytes"], "archivos": info["archivos"], "listo": info["listo"],
                        "quieta_s": int(time.time() - info["mtime"]) if info["mtime"] else None,
                        "proyecto": proyecto, "version": version, "en_cola": e.name in queued})
        return out

    # ------------------------------------------------------------------ cola
    def trabajos(self) -> list[dict]:
        out = []
        if not self.cola.is_dir():
            return out
        for t in sorted(self.cola.glob("*.trabajo")):
            if not JOB_ID.match(t.stem):
                continue
            d = self._kv(t)
            d["id"] = t.stem
            out.append(d)
        return out

    def encolar(self, *, entrega: str, proyecto: str, version: str, db_tag: str = "",
                execution_target: str = "", base: str = "auto", forzar: bool = True) -> str:
        if not SAFE.match(entrega or ""):
            raise UiError("nombre de entrega no válido: use letras, números, punto, guion y guion bajo")
        src = self.bandeja / entrega
        if not src.exists() or src.is_symlink() or not self._inside(self.bandeja, src):
            raise UiError(f"la entrega {entrega} ya no está en la bandeja")
        if any(j.get("entrega") == entrega for j in self.trabajos()):
            raise UiError(f"la entrega {entrega} ya está en la cola")
        for name, val in (("proyecto", proyecto), ("versión", version)):
            if not SAFE.match(val or ""):
                raise UiError(f"{name} no válido: letras, números, punto, guion y guion bajo (máx. 120)")
        if db_tag and not SAFE.match(db_tag):
            raise UiError("etiqueta de base de CVE no válida")
        if execution_target not in TARGETS:
            raise UiError("destino de ejecución no válido")
        if base not in ("auto", "ninguna") and not self.run_exists(proyecto, base):
            raise UiError("la corrida base indicada no existe para ese proyecto")
        job_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        lines = [f"entrega={entrega}", f"proyecto={proyecto}", f"version={version}", f"base={base}",
                 f"forzar={'1' if forzar else '0'}"]
        if db_tag:
            lines.append(f"db_tag={db_tag}")
        if execution_target:
            lines.append(f"execution_target={execution_target}")
        self.cola.mkdir(parents=True, exist_ok=True)
        tmp = self.cola / f".{job_id}.tmp"
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        tmp.replace(self.cola / f"{job_id}.trabajo")   # atómico: el ejecutor nunca ve uno a medias
        return job_id

    def cancelar(self, job_id: str) -> bool:
        if not JOB_ID.match(job_id or ""):
            raise UiError("trabajo no válido")
        p = self.cola / f"{job_id}.trabajo"
        try:
            p.unlink()
            return True
        except FileNotFoundError:
            return False

    # ------------------------------------------------------------------ ejecutor y corrida en curso
    def ejecutor(self) -> dict:
        d = self._kv(self.estado / "ejecutor.txt")
        try:
            latido = int(d.get("latido", "0"))
            pausa = int(d.get("pausa", "30"))
        except ValueError:
            latido, pausa = 0, 30
        edad = int(time.time()) - latido if latido else None
        d["activo"] = edad is not None and edad <= max(HEARTBEAT_GRACE_S, 3 * pausa)
        d["edad_s"] = edad
        d["db_tags_lista"] = [t for t in d.get("db_tags", "").split() if SAFE.match(t)]
        return d

    def en_curso(self) -> dict | None:
        d = self._kv(self.estado / "en_curso.txt")
        if not d.get("entrega"):
            return None
        try:
            d["transcurrido_s"] = int(time.time()) - int(d.get("inicio", "0"))
        except ValueError:
            d["transcurrido_s"] = None
        d["etapas"] = self.etapas()
        return d

    def etapas(self) -> list[dict]:
        sdir = self.work / "status"
        out = []
        for name in STAGES:
            st = self._json(sdir / f"{name}.json") if sdir.is_dir() else None
            out.append({"etapa": name, "resultado": (st or {}).get("resultado", "en espera"),
                        "duracion_s": (st or {}).get("duracion_s"),
                        "obligatoria": (st or {}).get("obligatoria", True)})
        return out

    def log(self, limit: int = 200) -> list[dict]:
        """Últimas líneas de /work/logs (JSON por línea, ya saneadas al escribirse); se vuelven a
        pasar por el saneador genérico y solo se muestran hora, nivel, etapa y mensaje."""
        ldir = self.work / "logs"
        rows = []
        if not ldir.is_dir():
            return rows
        for f in sorted(ldir.glob("*.log")):
            try:
                lines = f.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
            except OSError:
                continue
            for ln in lines:
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                rows.append({"ts": str(r.get("ts", ""))[:20], "nivel": str(r.get("nivel", "")),
                             "etapa": str(r.get("etapa", f.stem)),
                             "msg": sanitize_text(str(r.get("msg", "")))[:500]})
        rows.sort(key=lambda r: r["ts"])
        return rows[-limit:]

    # ------------------------------------------------------------------ historial
    def proyectos(self) -> list[str]:
        if not self.informes.is_dir():
            return []
        return sorted(p.name for p in self.informes.iterdir()
                      if p.is_dir() and not p.is_symlink() and SAFE.match(p.name))

    def run_dir(self, proyecto: str, run: str) -> Path:
        if not SAFE.match(proyecto or "") or not RUN_ID.match(run or ""):
            raise UiError("corrida no válida")
        d = self.informes / proyecto / run
        if not d.is_dir() or d.is_symlink() or not self._inside(self.informes, d):
            raise UiError("la corrida no existe")
        return d

    def run_exists(self, proyecto: str, run: str) -> bool:
        try:
            return (self.run_dir(proyecto, run) / "findings.json").is_file()
        except UiError:
            return False

    def corridas(self, proyecto: str | None = None) -> list[dict]:
        out = []
        for p in ([proyecto] if proyecto else self.proyectos()):
            pdir = self.informes / p
            if not SAFE.match(p) or not pdir.is_dir():
                continue
            for r in pdir.iterdir():
                if not r.is_dir() or r.is_symlink() or not RUN_ID.match(r.name):
                    continue
                out.append(self._run_summary(p, r))
        out.sort(key=lambda x: x["mtime"], reverse=True)
        return out

    def _run_summary(self, proyecto: str, r: Path) -> dict:
        fj = r / "findings.json"
        doc = self._json(fj) if fj.is_file() else None
        rc = (r / "codigo_salida.txt").read_text(encoding="utf-8").strip() if (r / "codigo_salida.txt").is_file() else ""
        resumen = (doc or {}).get("resumen") or {}
        meta = (doc or {}).get("run_meta") or {}
        files = sorted(f.name for f in r.iterdir() if f.is_file() and f.suffix.lower() in DOWNLOADS)
        diff = self._json(r / "diff.json") if (r / "diff.json").is_file() else None
        return {"proyecto": proyecto, "run": r.name, "mtime": r.stat().st_mtime,
                "fecha": dt.datetime.fromtimestamp(r.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
                "version": meta.get("version_entrega") or r.name.rsplit("_", 2)[0],
                "tipo": meta.get("tipo_entrega"), "bases": (meta.get("bases") or {}).get("etiqueta"),
                "codigo": rc, "tiene_findings": doc is not None,
                "por_severidad": resumen.get("por_severidad") or {}, "hallazgos": resumen.get("hallazgos"),
                "cve_distintos": resumen.get("cve_distintos"), "kev": resumen.get("cve_kev"),
                "archivos": files, "pdf": next((f for f in files if f.endswith(".pdf")), None),
                "xlsx": next((f for f in files if f.endswith(".xlsx")), None),
                "html": next((f for f in files if f.endswith(".html")), None),
                "diff_totales": (diff or {}).get("totales")}

    def findings(self, proyecto: str, run: str) -> dict:
        doc = self._json(self.run_dir(proyecto, run) / "findings.json")
        if not isinstance(doc, dict):
            raise UiError("la corrida no tiene findings.json")
        return doc

    def finding(self, proyecto: str, run: str, fid: str) -> dict:
        for f in self.findings(proyecto, run).get("findings") or []:
            if f.get("id") == fid:
                return f
        raise UiError("hallazgo no encontrado")

    def anterior(self, proyecto: str, run: str) -> str | None:
        """Corrida inmediatamente anterior (por fecha) del mismo proyecto, con findings.json."""
        runs = [r for r in self.corridas(proyecto) if r["tiene_findings"]]
        names = [r["run"] for r in runs]
        if run not in names:
            return None
        i = names.index(run)
        return names[i + 1] if i + 1 < len(names) else None

    def download(self, proyecto: str, run: str, name: str) -> tuple[Path, str]:
        d = self.run_dir(proyecto, run)
        if "/" in name or "\\" in name or name.startswith("."):
            raise UiError("archivo no válido")
        p = d / name
        ctype = DOWNLOADS.get(p.suffix.lower())
        if not ctype or not p.is_file() or p.is_symlink() or not self._inside(d, p):
            raise UiError("archivo no disponible")
        return p, ctype

    # ------------------------------------------------------------------ supresiones
    def _sup_file(self, proyecto: str) -> Path:
        if not SAFE.match(proyecto or ""):
            raise UiError("proyecto no válido")
        return self.config / f"{proyecto}.supresiones.yaml"

    def supresiones(self, proyecto: str) -> list[dict]:
        p = self._sup_file(proyecto)
        if not p.is_file():
            return []
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            return []
        items = doc.get("suppress") if isinstance(doc, dict) else None
        today = dt.date.today()
        out = []
        for i, s in enumerate(items or []):
            if isinstance(s, dict):
                exp = str(s.get("expires", ""))
                out.append({**s, "indice": i, "expires": exp, "vencida": bool(exp) and exp < today.isoformat()})
        return out

    def suprimir(self, proyecto: str, *, fid: str, fingerprint: str, reason: str, expires: str,
                 cve: str = "") -> None:
        reason = " ".join((reason or "").split())
        if len(reason) < 10:
            raise UiError("la justificación es obligatoria (mínimo 10 caracteres)")
        if len(reason) > 500:
            raise UiError("la justificación es demasiado larga (máximo 500 caracteres)")
        try:
            exp = dt.date.fromisoformat(expires or "")
        except ValueError:
            raise UiError("el vencimiento es obligatorio (AAAA-MM-DD)") from None
        today = dt.date.today()
        if exp <= today:
            raise UiError("el vencimiento debe ser posterior a hoy")
        if exp > today + dt.timedelta(days=366):
            raise UiError("el vencimiento no puede pasar de un año")
        entry: dict = {}
        if cve:
            if not CVE.match(cve):
                raise UiError("identificador de CVE no válido")
            entry["cve"] = cve
        elif fingerprint:
            if not FINGERPRINT.match(fingerprint):
                raise UiError("huella no válida")
            entry["fingerprint"] = fingerprint
        else:
            raise UiError("falta la huella del hallazgo")
        if fid and SAFE.match(fid):
            entry["nota_id"] = fid          # informativo: la compuerta usa huella o CVE
        entry.update({"reason": reason, "expires": exp.isoformat(), "creado": today.isoformat(),
                      "origen": "consola"})
        items = [{k: v for k, v in s.items() if k not in ("indice", "vencida")} for s in self.supresiones(proyecto)]
        items = [s for s in items if not (s.get("fingerprint") and s.get("fingerprint") == entry.get("fingerprint"))
                 and not (s.get("cve") and s.get("cve") == entry.get("cve"))]
        items.append(entry)
        self._write_sup(proyecto, items)

    def quitar_supresion(self, proyecto: str, indice: int) -> None:
        items = [{k: v for k, v in s.items() if k not in ("indice", "vencida")} for s in self.supresiones(proyecto)]
        if not 0 <= indice < len(items):
            raise UiError("supresión no encontrada")
        del items[indice]
        self._write_sup(proyecto, items)

    def _write_sup(self, proyecto: str, items: list[dict]) -> None:
        p = self._sup_file(proyecto)
        p.parent.mkdir(parents=True, exist_ok=True)
        head = ("# Supresiones escritas por la consola de warscan. Solo afectan a la compuerta (gate);\n"
                "# el informe sigue mostrando el hallazgo. Se pueden editar a mano.\n")
        body = yaml.safe_dump({"suppress": items}, allow_unicode=True, sort_keys=False, default_flow_style=False)
        tmp = p.with_name(f".{p.name}.tmp")
        tmp.write_text(head + body, encoding="utf-8")
        tmp.replace(p)

    # ------------------------------------------------------------------ estado
    def estado_sistema(self) -> dict:
        dbm = self._json(self.db / "db-manifest.json") or {}
        tag = dbm.get("tag")
        edad = None
        try:
            edad = (dt.date.today() - dt.date.fromisoformat(str(tag))).days
        except ValueError:
            pass
        try:
            du = shutil.disk_usage(self.root / "informes" if (self.root / "informes").exists() else self.root)
            disco = {"libre": du.free, "total": du.total}
        except OSError:
            disco = None
        last = next((r for r in self.corridas() if r["tiene_findings"]), None)
        herramientas = {}
        if last:
            meta = (self.findings(last["proyecto"], last["run"]).get("run_meta") or {})
            herramientas = meta.get("herramientas") or {}
        return {"db_tag": tag, "db_vacia": bool(dbm.get("vacia")), "db_edad_dias": edad,
                "db_alerta": edad is None or edad > DB_MAX_AGE_DAYS, "db_construida": dbm.get("construida_utc"),
                "db_bases": sorted((dbm.get("bases") or {}).keys()), "disco": disco,
                "herramientas": herramientas, "herramientas_de": last, "ejecutor": self.ejecutor()}


def split_name(name: str) -> tuple[str, str]:
    """<proyecto>-<versión> con versión que empieza por dígito (igual que analizar.sh)."""
    stem = re.sub(r"\.(war|zip)$", "", name, flags=re.I)
    m = re.match(r"^(.+)-([0-9][0-9A-Za-z._-]*)$", stem)
    if m:
        return _safe(m.group(1)), _safe(m.group(2))
    return _safe(stem), ""


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", s).rstrip("_")


def _scan_tree(e: Path, max_entries: int = 200_000) -> dict:
    """Tamaño, archivos, última modificación y tipo (binario / fuente / mixta) sin leer contenido."""
    if e.is_file():
        st = e.stat()
        return {"bytes": st.st_size, "archivos": 1, "mtime": st.st_mtime, "listo": False, "tipo": "binario"}
    total = n = 0
    mtime = 0.0
    wars = src = False
    for root, dirs, files in os.walk(e):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "target", "build", "dist")]
        for f in files:
            n += 1
            low = f.lower()
            if low.endswith((".war", ".ear", ".jar")):
                wars = True
            elif low in ("pom.xml", "build.gradle", "package.json") or low.endswith((".java", ".ts")):
                src = True
            try:
                st = os.lstat(os.path.join(root, f))
            except OSError:
                continue
            total += st.st_size
            mtime = max(mtime, st.st_mtime)
            if n >= max_entries:
                break
        if n >= max_entries:
            break
    tipo = "mixta" if wars and src else "binario" if wars else "fuente" if src else "desconocido"
    return {"bytes": total, "archivos": n, "mtime": mtime, "listo": (e / "LISTO").is_file(), "tipo": tipo}
