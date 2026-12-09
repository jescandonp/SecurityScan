"""Etapa `prepare`: ingesta, desempaquetado seguro, stack por WAR y fin de soporte (Fase 1).

Salidas en /work: manifest.json, stack.json, findings/prepare.json, wars/<id>/, jars/<id>/.
Configuración opcional en /overrides/warscan.yaml (ver docs/CONFIG.md).
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import time
from collections import defaultdict
from pathlib import Path

from . import findings, frontinv, ingest, paths, safezip, stack, status
from .eol import DEFAULT_JAVA_PRODUCT, LABELS, PRODUCTS, EolDb, reference_date
from .findings import Finding

log = logging.getLogger("warscan.prepare")
VALID_TARGETS = {"weblogic", "external", "embedded", "unknown"}


def load_config(overrides: Path) -> dict:
    f = overrides / "warscan.yaml"
    if not f.is_file():
        return {}
    import yaml

    data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError("warscan.yaml debe ser un mapa")
    return data


def _extract_own_jars(rec: stack.StackRecord, war_dir: Path, jars_root: Path,
                      limits: safezip.Limits) -> list[str]:
    """RF-04: JAR internos de la organización a /work/jars/<war>/<jar>/ (código y propiedades)."""
    problems = []
    for j in rec.librerias_propias:
        src = war_dir / "WEB-INF" / j["ubicacion"] / j["archivo"]
        try:
            safezip.extract(src, jars_root / rec.war / j["archivo"][:-4], limits)
        except safezip.UnsafeArchive as exc:
            problems.append(f"{j['archivo']}: {exc.reason}")
    return problems


def eol_findings(records: list[stack.StackRecord], db: EolDb, java_product: str) -> tuple[list[Finding], list[dict]]:
    by_key: dict[tuple, dict] = {}
    table = []
    for r in records:
        checks = [(c, PRODUCTS[c], v) for c, v in sorted(r.componentes.items()) if c in PRODUCTS]
        if r.front and r.front.get("angular") not in (None, "desconocida"):
            checks.append(("angular", "angular", r.front["angular"]))
        if r.java:
            checks.append(("java", java_product, r.java))
        for comp, product, version in checks:
            st = db.status(comp, product, version)
            table.append({"war": r.war, **st.__dict__})
            if st.eol:
                k = (comp, st.linea)
                e = by_key.setdefault(k, {"st": st, "wars": set(), "versions": set()})
                e["wars"].add(r.war)
                e["versions"].add(version)
    out = []
    for (comp, line), e in sorted(by_key.items()):
        st = e["st"]
        label = LABELS.get(comp, comp)
        extra = (f" Soporte extendido de pago hasta {st.soporte_extendido_hasta}."
                 if st.soporte_extendido_hasta else "")
        latest = f" Última versión de la línea: {st.ultima_de_la_linea}." if st.ultima_de_la_linea else ""
        out.append(Finding(
            id=f"ARQ-EOL-{comp}-{line}",
            category="ARQ",
            severity_raw="media",
            title=f"{label} {line} sin soporte",
            description=(f"{label} {line} terminó su soporte el {st.eol_desde or 'fecha no publicada'} "
                         f"según {st.fuente} ({st.producto}).{extra}{latest} "
                         f"Versiones encontradas: {', '.join(sorted(e['versions']))}."),
            components=sorted(e["wars"]),
            evidence=[{"war": w, "componente": comp} for w in sorted(e["wars"])],
            recommendation=f"Planear la migración a una línea de {label} con soporte vigente.",
            sources=["stack", "endoflife.date"],
        ))
    return out, table


def run() -> int:
    t0 = time.time()
    work, inp, db_dir = paths.work(), Path(os.environ.get("WARSCAN_INPUT", "/input")), paths.db()
    overrides = Path(os.environ.get("WARSCAN_OVERRIDES", "/overrides"))
    try:
        cfg = load_config(overrides)
    except Exception as exc:  # noqa: BLE001
        log.error("configuración inválida en warscan.yaml: %s", exc)
        status.write("prepare", status.FALLO, started=t0, details={"error": "warscan.yaml inválido",
                                                                     "uso": True})
        return 0
    limits = safezip.Limits.from_dict(cfg.get("limits"))
    parallelism = int(os.environ.get("PARALLELISM", cfg.get("parallelism", 2)))
    only = os.environ.get("INPUT_ONLY") or None
    if not inp.is_dir():
        status.write("prepare", status.FALLO, started=t0, details={"error": "no hay /input"})
        return 0

    try:
        inv, war_files = ingest.build_inventory(inp, work, limits, only)
        inv.wars = ingest.unpack_wars(war_files, work, limits, parallelism)
    except safezip.UnsafeArchive as exc:     # sin espacio
        log.error("preparación detenida: %s", exc.reason)
        status.write("prepare", status.FALLO, started=t0, details={"error": exc.reason})
        return 0
    ingest.copy_sql(inv, work)
    src_records, src_warnings = ingest.copy_sources(
        inv, work, int(os.environ.get("WARSCAN_MAX_SOURCE_MB", "4096")) * 1024 * 1024)
    (work / "fuentes.json").write_text(json.dumps(src_records, ensure_ascii=False, indent=2) + "\n",
                                       encoding="utf-8")
    deploy = work / "despliegue"
    shutil.rmtree(deploy, ignore_errors=True)
    index = {}
    for i, (dp, shown) in enumerate(inv.despliegue_paths):
        (deploy / f"{i:03d}").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(dp, deploy / f"{i:03d}" / dp.name)
        index[f"{i:03d}/{dp.name}"] = shown
    if index:   # para que `iac` muestre la ruta de la entrega, no la copia
        (work / "despliegue_indice.json").write_text(json.dumps(index, ensure_ascii=False, indent=2,
                                                                sort_keys=True) + "\n", encoding="utf-8")
    ok_wars = [w for w in inv.wars if w.estado == "desempaquetado"]
    rejected = [w for w in inv.wars if w.estado == "rechazado"] + inv.rechazados
    log.info("entrega %s: %d WAR desempaquetados, %d rechazados, %d raíces de fuente, %d SQL",
             inv.tipo, len(ok_wars), len(rejected), len(inv.fuentes), len(inv.sql))

    # Prefijo de paquete propio (RF-06)
    prefix, prefix_src = cfg.get("org_prefix"), "configuración"
    if not prefix:
        counters = [stack.own_packages(work / "wars" / w.id / "WEB-INF" / "classes") for w in ok_wars]
        prefix, prefix_src = stack.infer_org_prefix(counters), "inferido (paquete con más clases)"
    if prefix is None:
        prefix_src = "sin clases propias"

    # Stack por WAR
    records = []
    # La consola (Fase 10) puede fijarlo por corrida: EXECUTION_TARGET manda sobre warscan.yaml.
    target_override = os.environ.get("EXECUTION_TARGET", "").strip() or cfg.get("execution_target")
    if target_override and target_override not in VALID_TARGETS:
        status.write("prepare", status.FALLO, started=t0,
                     details={"error": f"execution_target inválido: {target_override}", "uso": True})
        return 0
    jars_root = work / "jars"
    if jars_root.exists():
        shutil.rmtree(jars_root)
    notes = list(src_warnings)
    for w in ok_wars:
        wdir = work / "wars" / w.id
        rec = stack.detect(wdir, w.id, w.nombre, w.sha256, prefix)
        if target_override:
            rec.execution_target = target_override
            rec.notas.append("execution_target fijado por configuración")
        notes += [f"{w.id}: {p}" for p in _extract_own_jars(rec, wdir, jars_root, limits)]
        records.append(rec)

    # Inventario del front (spec v2 §5.3.4) → package-lock sintético para `deps`
    synth = work / "front_synth"
    if synth.exists():
        shutil.rmtree(synth)
    front_inv = {}
    for rec in records:
        if rec.front:
            fi = frontinv.inventory(work / "wars" / rec.war, rec.front.get("angular"))
            front_inv[rec.war] = fi
            frontinv.write_synthetic(synth / rec.war, rec.war, fi["versiones"])
    (work / "front_inventario.json").write_text(
        json.dumps(front_inv, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # EOL (RF-18)
    ref, ref_src = reference_date(db_dir)
    db = EolDb(db_dir, ref)
    found: list[Finding] = []
    eol_table: list[dict] = []
    if db.available:
        found, eol_table = eol_findings(records, db, cfg.get("java_eol_product", DEFAULT_JAVA_PRODUCT))
    else:
        notes.append("warscan-db sin snapshot de endoflife.date: no se evaluó fin de soporte")

    # Librerías internas en SNAPSHOT
    snap = defaultdict(set)
    for r in records:
        for j in r.librerias_propias:
            if j["version"] and "SNAPSHOT" in j["version"].upper():
                snap[f"{j['artifact']} {j['version']}"].add(r.war)
    if snap:
        found.append(Finding(
            id="ARQ-SNAPSHOT", category="ARQ", severity_raw="baja",
            title="Librería interna con versión SNAPSHOT en la entrega",
            description=("Una versión SNAPSHOT no es inmutable: el mismo número puede corresponder a "
                         "binarios distintos, lo que impide reproducir y auditar la entrega. Encontradas: "
                         + "; ".join(f"{k} ({len(v)} WAR)" for k, v in sorted(snap.items())) + "."),
            components=sorted({w for v in snap.values() for w in v}),
            evidence=[{"libreria": k, "wars": sorted(v)} for k, v in sorted(snap.items())],
            recommendation="Exigir al proveedor versiones liberadas (sin -SNAPSHOT) en las entregas.",
            sources=["stack"]))

    # Archivos rechazados (zip-slip, bomba, corrupto…)
    if rejected:
        items = [{"archivo": getattr(w, "origen", None) or w.get("ruta"),
                  "motivo": getattr(w, "motivo", None) or w.get("motivo")} for w in rejected]
        found.append(Finding(
            id="ARQ-ARCHIVO-RECHAZADO", category="ARQ", severity_raw="alta",
            title="Archivo de la entrega rechazado por desempaquetado inseguro",
            description=("La herramienta se negó a desempaquetar uno o más archivos por estructura "
                         "maliciosa o corrupta (zip-slip, bomba de compresión, enlaces o límites). "
                         "Esos archivos NO fueron analizados."),
            components=sorted(i["archivo"] for i in items), evidence=items,
            recommendation="Pedir al proveedor una entrega íntegra y verificar su origen.",
            sources=["prepare"], needs_confirmation=True))

    findings.write(work, "prepare", found)
    (work / "stack.json").write_text(
        json.dumps([r.as_dict() for r in records], ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    (work / "eol.json").write_text(json.dumps(eol_table, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                   encoding="utf-8")
    ingest.write_manifest(work, inv, {
        "org_prefix": prefix, "org_prefix_origen": prefix_src,
        "eol_fecha_referencia": ref.isoformat(), "eol_fecha_origen": ref_src,
        "limites": limits.__dict__, "notas": notes,
    })

    details = {"tipo_entrega": inv.tipo, "wars": len(ok_wars), "rechazados": len(rejected),
               "fuentes": len(inv.fuentes), "sql": len(inv.sql), "hallazgos": len(found),
               "advertencias": notes}
    if rejected:
        result = status.FALLO
        details["error"] = "archivos rechazados por desempaquetado inseguro"
    elif inv.tipo == "vacia":
        result = status.FALLO
        details["error"] = "la entrega no contiene WAR ni código fuente"
        details["uso"] = True
    else:
        result = status.OK
    status.write("prepare", result, started=t0, details=details)
    for r in records:
        log.info("%s: %s, Java %s, servidor %s, BD prod %s", r.war, r.framework or r.tipo,
                 r.java or "-", r.servidor, r.bd_prod or "-")
    return 0
