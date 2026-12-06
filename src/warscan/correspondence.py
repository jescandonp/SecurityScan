"""Etapa `correspondence` (spec v2 §13.1/§13.3): ¿el binario corresponde al fuente entregado?

Compara, por WAR, las clases propias de WEB-INF/classes con las de src/main/java del fuente, y
las librerías propias de la organización (WEB-INF/lib) con los módulos y dependencias declarados
en los pom.xml. Lo que está en el WAR y no en el fuente es ARQ-CORRESPONDENCIA (Alta): para una
entidad que recibe software de un tercero es la verificación más valiosa del modo fuente.
Se descuentan clases generadas habituales (metamodelo JPA X_, MapStruct XImpl, QueryDSL QX,
JAXB ObjectFactory/package-info). Sin compilar ni red.
"""
from __future__ import annotations

import json
import logging
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from . import findings, paths, status
from .findings import Finding

log = logging.getLogger("warscan.correspondence")
_GENERATED_NAMES = {"ObjectFactory", "package-info", "module-info"}


def war_classes(war_dir: Path) -> set[str]:
    base = war_dir / "WEB-INF" / "classes"
    if not base.is_dir():
        return set()
    out = set()
    for p in base.rglob("*.class"):
        rel = p.relative_to(base).with_suffix("").as_posix()
        if "$" in rel.rsplit("/", 1)[-1]:
            continue
        out.add(rel.replace("/", "."))
    return out


def source_classes(src_root: Path) -> set[str]:
    out = set()
    for java_dir in src_root.rglob("src/main/java"):
        if ".git" in java_dir.parts:
            continue
        for p in java_dir.rglob("*.java"):
            out.add(p.relative_to(java_dir).with_suffix("").as_posix().replace("/", "."))
    return out


def _generated(cls: str, known: set[str]) -> bool:
    pkg, _, name = cls.rpartition(".")
    if name in _GENERATED_NAMES or ".generated" in f".{pkg}.":
        return True
    q = lambda n: f"{pkg}.{n}" if pkg else n  # noqa: E731
    if name.endswith("_") and q(name[:-1]) in known:
        return True
    if name.endswith("Impl") and q(name[:-4]) in known:
        return True
    return bool(name.startswith("Q") and len(name) > 1 and q(name[1:]) in known)


def _ns(tag: str) -> str:
    return tag.split("}", 1)[-1]


def pom_artifacts(src_root: Path) -> tuple[set[str], set[str]]:
    """(artifactId de los módulos del fuente, artifactId de todas las dependencias declaradas)."""
    modules, deps = set(), set()
    for pom in src_root.rglob("pom.xml"):
        if ".git" in pom.parts:
            continue
        try:
            root = ET.parse(pom).getroot()   # pom.xml del proveedor: sin DTD externos en ElementTree
        except ET.ParseError:
            continue
        for child in root:
            if _ns(child.tag) == "artifactId" and child.text:
                modules.add(child.text.strip())
        for el in root.iter():
            if _ns(el.tag) == "dependency":
                for c in el:
                    if _ns(c.tag) == "artifactId" and c.text:
                        deps.add(c.text.strip())
    return modules, deps


def _jar_artifact(name: str) -> str:
    return re.sub(r"-\d[\w.\-]*$", "", name[:-4] if name.endswith(".jar") else name)


def run() -> int:
    t0 = time.time()
    work = paths.work()
    src_records = json.loads((work / "fuentes.json").read_text(encoding="utf-8")) \
        if (work / "fuentes.json").is_file() else []
    stack_ = json.loads((work / "stack.json").read_text(encoding="utf-8")) \
        if (work / "stack.json").is_file() else []
    backends = [r for r in stack_ if (work / "wars" / r["war"] / "WEB-INF" / "classes").is_dir()]
    java_src = [r for r in src_records if "fuente-java" in r.get("tipos", [])]
    if not java_src or not backends:
        findings.write(work, "correspondence", [])
        status.write("correspondence", status.OMITIDA, started=t0,
                     details={"nota": "hace falta fuente Java y WAR en la misma entrega"})
        return 0
    src_cls: set[str] = set()
    modules: set[str] = set()
    declared: set[str] = set()
    for r in java_src:
        root = work / "src" / r["id"]
        src_cls |= source_classes(root)
        m, d = pom_artifacts(root)
        modules |= m
        declared |= d
    evidence, summary = [], {}
    for rec in backends:
        war = rec["war"]
        wc = war_classes(work / "wars" / war)
        extra = sorted(c for c in wc - src_cls if not _generated(c, wc | src_cls))
        libs = [j.get("archivo", "") for j in rec.get("librerias_propias") or []]
        extra_libs = sorted(j for j in libs if _jar_artifact(j) not in modules | declared)
        summary[war] = {"clases_war": len(wc), "solo_en_war": len(extra), "librerias_propias": len(libs),
                        "librerias_no_declaradas": len(extra_libs),
                        "cobertura_fuente": round(len(wc & src_cls) / len(wc), 3) if wc else None}
        evidence += [{"war": war, "clase": c, "detalle": "clase en el WAR sin fuente"} for c in extra[:200]]
        evidence += [{"war": war, "archivo": f"WEB-INF/lib/{j}", "detalle": "librería propia no declarada en pom.xml"}
                     for j in extra_libs]
    items = []
    if evidence:
        wars = sorted({e["war"] for e in evidence})
        n_cls = sum(s["solo_en_war"] for s in summary.values())
        n_lib = sum(s["librerias_no_declaradas"] for s in summary.values())
        items.append(Finding(
            id="ARQ-CORRESPONDENCIA", category="ARQ", severity_raw="alta",
            title="El binario no corresponde al fuente entregado",
            description=f"{n_cls} clases y {n_lib} librerías propias están en el WAR pero no en el fuente "
                        "entregado. El código desplegado no se puede revisar ni reconstruir desde lo entregado.",
            components=wars, evidence=evidence,
            recommendation="Pedir al proveedor el fuente exacto del commit que generó el WAR (o un WAR "
                           "compilado desde el fuente entregado) y repetir el análisis.",
            sources=["correspondence"], needs_confirmation=True))
    findings.write(work, "correspondence", items)
    (work / "correspondencia.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True)
                                               + "\n", encoding="utf-8")
    status.write("correspondence", status.OK, started=t0, details={"wars": summary, "clases_fuente": len(src_cls)})
    log.info("correspondence: %s", ", ".join(f"{w}: {s['solo_en_war']} clases solo en WAR" for w, s in summary.items()))
    return 0
