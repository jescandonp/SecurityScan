"""Detección de stack por WAR (RF-10…RF-17).

Trabaja sobre el WAR ya desempaquetado en /work/wars/<id>/. Lee metadatos de los JAR
anidados sin extraerlos (zipfile en memoria) y nunca ejecuta nada. No emite valores de
configuración: de las URL de BD solo conserva el proveedor (oracle, mysql…).
"""
from __future__ import annotations

import re
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from xml.etree import ElementTree as ET

from .props import parse_config

# Componentes que se reportan y cruzan con EOL: clave → (groupId, artifactId) que fija su versión.
COMPONENTS = {
    "spring-boot": ("org.springframework.boot", "spring-boot"),
    "spring-framework": ("org.springframework", "spring-core"),
    "spring-security": ("org.springframework.security", "spring-security-core"),
    "tomcat": ("org.apache.tomcat.embed", "tomcat-embed-core"),
    "jackson-databind": ("com.fasterxml.jackson.core", "jackson-databind"),
    "hibernate": ("org.hibernate", "hibernate-core"),
}
DRIVERS = {  # prefijo de artifactId → proveedor
    "ojdbc": "oracle", "mysql-connector": "mysql", "postgresql": "postgresql",
    "mssql-jdbc": "sqlserver", "mariadb-java-client": "mariadb", "h2": "h2", "db2jcc": "db2",
}
_JAR_NAME = re.compile(r"^(?P<a>.+?)-(?P<v>\d[\w.\-+]*)\.jar$")
_JDBC = re.compile(r"jdbc:(?P<v>[a-z0-9]+)", re.I)
_DIALECT = re.compile(r"(oracle|mysql|postgre|sqlserver|mariadb|h2|db2)", re.I)
_CONFIG = re.compile(r"^(application|bootstrap)(-(?P<p>[\w.\-]+))?\.(properties|ya?ml)$")
_NG_VERSION = re.compile(rb"new\s+[\w$]{1,6}\(\s*[\"'](\d{1,2}\.\d{1,3}\.\d{1,3}(?:-[\w.]+)?)[\"']\s*\)")
_BOOT_INIT = b"org/springframework/boot/web/servlet/support/SpringBootServletInitializer"
_BOOT_INIT_OLD = b"org/springframework/boot/context/web/SpringBootServletInitializer"


@dataclass
class JarInfo:
    archivo: str
    ubicacion: str            # lib | lib-provided
    group: str | None
    artifact: str
    version: str | None
    propio: bool = False      # librería interna de la organización


@dataclass
class StackRecord:
    war: str
    nombre: str
    sha256: str
    tipo: str = "backend"                     # backend | front | mixto | desconocido
    context_root: str | None = None
    framework: str | None = None
    java_class_major: int | None = None
    java: str | None = None
    clases_por_major: dict[str, int] = field(default_factory=dict)
    clases_propias: int = 0
    servidor: str = "desconocido"             # weblogic | externo | embebido | desconocido
    execution_target: str = "unknown"         # weblogic | external | embedded | unknown
    perfil_por_defecto: str | None = None
    perfiles: list[str] = field(default_factory=list)
    bd_prod: str | None = None
    bd_por_perfil: dict[str, list[str]] = field(default_factory=dict)
    drivers: list[str] = field(default_factory=list)
    componentes: dict[str, str] = field(default_factory=dict)
    weblogic: dict | None = None
    front: dict | None = None
    librerias: int = 0
    librerias_provided: int = 0
    librerias_propias: list[dict] = field(default_factory=list)
    notas: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- utilidades

def class_major(head: bytes) -> int | None:
    if len(head) >= 8 and head[:4] == b"\xca\xfe\xba\xbe":
        return int.from_bytes(head[6:8], "big")
    return None


def java_of(major: int | None) -> str | None:
    if major is None or major < 45:
        return None
    return {45: "1.1", 46: "1.2", 47: "1.3", 48: "1.4"}.get(major, str(major - 44))


def _strip_ns(root: ET.Element) -> None:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]


def parse_weblogic(xml: bytes) -> dict:
    """RF-11 / RF-17: context-root, JNDI de datasources y preferencias de carga de clases."""
    root = ET.fromstring(xml)
    _strip_ns(root)
    pkgs = [e.text.strip() for e in root.iter("package-name") if e.text]
    res = [n.text.strip() for pr in root.iter("prefer-application-resources")
           for n in pr.iter("resource-name") if n.text]
    jndi = sorted({e.text.strip() for e in root.iter("jndi-name") if e.text})
    pwic = next((e.text.strip().lower() for e in root.iter("prefer-web-inf-classes") if e.text), None)
    ctx = next((e.text.strip() for e in root.iter("context-root") if e.text), None)
    return {"context_root": ctx, "prefer_web_inf_classes": pwic == "true" if pwic else None,
            "prefer_application_packages": sorted(pkgs), "prefer_application_resources": sorted(res),
            "jndi": jndi}


def jar_info(path: Path, location: str) -> JarInfo:
    group = artifact = version = None
    try:
        with zipfile.ZipFile(path) as zf:
            poms = [n for n in zf.namelist()
                    if n.startswith("META-INF/maven/") and n.endswith("/pom.properties")]
            props_by_art = {}
            for n in poms:
                kv = dict(parse_config("pom.properties", zf.read(n).decode("utf-8", "replace")))
                if kv.get("artifactId"):
                    props_by_art[kv["artifactId"]] = kv
            stem = path.name[:-4]
            chosen = None
            for art, kv in props_by_art.items():
                if stem.startswith(art):
                    if chosen is None or len(art) > len(chosen["artifactId"]):
                        chosen = kv
            if chosen is None and len(props_by_art) == 1:
                chosen = next(iter(props_by_art.values()))
            if chosen:
                group, artifact, version = chosen.get("groupId"), chosen["artifactId"], chosen.get("version")
            elif "META-INF/MANIFEST.MF" in zf.namelist():
                mf = zf.read("META-INF/MANIFEST.MF").decode("utf-8", "replace")
                m = re.search(r"^(?:Implementation-Version|Bundle-Version):\s*(\S+)", mf, re.M)
                if m:
                    version = m.group(1)
    except (zipfile.BadZipFile, OSError):
        pass
    if artifact is None or version is None:
        m = _JAR_NAME.match(path.name)
        if m:
            artifact = artifact or m.group("a")
            version = version or m.group("v")
        else:
            artifact = artifact or path.name[:-4]
    return JarInfo(path.name, location, group, artifact, version)


def own_packages(classes_dir: Path) -> Counter:
    """Cuenta clases por prefijo de paquete de hasta 3 segmentos (insumo de RF-06)."""
    c: Counter = Counter()
    if not classes_dir.is_dir():
        return c
    for f in classes_dir.rglob("*.class"):
        parts = f.relative_to(classes_dir).parts[:-1]
        if parts:
            c[".".join(parts[:3])] += 1
    return c


def infer_org_prefix(counters: list[Counter]) -> str | None:
    total: Counter = Counter()
    for c in counters:
        total.update(c)
    if not total:
        return None
    best = max(total.items(), key=lambda kv: (kv[1], -len(kv[0]), kv[0]))
    return best[0]


def _profile_of(name: str) -> str | None:
    m = _CONFIG.match(name)
    if not m:
        return None
    return m.group("p") or "default"


def _default_profile(value: str | None) -> str | None:
    if value is None:
        return None
    v = value.strip()
    m = re.fullmatch(r"\$\{[^:}]+(?::([^}]*))?\}", v)
    if m:
        return m.group(1).split(",")[0].strip() if m.group(1) else "por-variable"
    return v.split(",")[0].strip() or None


def _scan_front(root: Path) -> dict | None:
    js = sorted(p for p in root.rglob("*.js") if "WEB-INF" not in p.parts)
    if not js:
        return None
    mains = [p for p in js if p.name.startswith("main")]
    angular = None
    for p in mains or js[:20]:
        data = p.read_bytes()
        if b"ng-version" in data:
            m = _NG_VERSION.search(data)
            angular = m.group(1).decode() if m else "desconocida"
            break
    return {
        "angular": angular,
        "primeng": any(b"primeng" in p.read_bytes()[:2_000_000] for p in mains),
        "chunks": sum(1 for p in js if p.name.startswith("chunk-")),
        "source_maps": sum(1 for _ in root.rglob("*.js.map")),
        "licencias_3p": (root / "3rdpartylicenses.txt").is_file()
        or any(root.rglob("3rdpartylicenses.txt")),
    }


# ---------------------------------------------------------------- detección por WAR

def detect(war_dir: Path, war_id: str, name: str, sha: str, org_prefix: str | None) -> StackRecord:
    r = StackRecord(war=war_id, nombre=name, sha256=sha)
    web_inf = war_dir / "WEB-INF"
    classes = web_inf / "classes"

    # Bytecode propio (RF-10)
    majors: Counter = Counter()
    boot_initializer = False
    if classes.is_dir():
        for f in classes.rglob("*.class"):
            with open(f, "rb") as fh:
                head = fh.read(8)
            mj = class_major(head)
            if mj:
                majors[mj] += 1
            if not boot_initializer:
                data = f.read_bytes()
                boot_initializer = _BOOT_INIT in data or _BOOT_INIT_OLD in data
    r.clases_propias = sum(majors.values())
    r.clases_por_major = {str(k): v for k, v in sorted(majors.items())}
    if majors:
        r.java_class_major = max(majors.items(), key=lambda kv: (kv[1], kv[0]))[0]
        r.java = java_of(r.java_class_major)
        if len(majors) > 1:
            r.notas.append("clases propias compiladas para más de una versión de Java")

    # Librerías (RF-04, RF-10)
    jars: list[JarInfo] = []
    for loc in ("lib", "lib-provided"):
        d = web_inf / loc
        if d.is_dir():
            jars += [jar_info(p, loc) for p in sorted(d.glob("*.jar"))]
    r.librerias = sum(1 for j in jars if j.ubicacion == "lib")
    r.librerias_provided = sum(1 for j in jars if j.ubicacion == "lib-provided")
    for key, (grp, art) in COMPONENTS.items():
        found = [j for j in jars if j.artifact == art and (j.group in (None, grp))]
        if found:
            r.componentes[key] = sorted({j.version or "?" for j in found})[0]
    for j in jars:
        for pref, vendor in DRIVERS.items():
            if j.artifact.startswith(pref) and vendor not in r.drivers:
                r.drivers.append(vendor)
        if org_prefix and (j.group or "").startswith(org_prefix):
            j.propio = True
    r.drivers.sort()
    if org_prefix:
        path_prefix = org_prefix.replace(".", "/") + "/"
        for j in jars:
            if j.propio:
                continue
            try:
                with zipfile.ZipFile(web_inf / j.ubicacion / j.archivo) as zf:
                    j.propio = any(n.startswith(path_prefix) and n.endswith(".class")
                                   for n in zf.namelist())
            except (zipfile.BadZipFile, OSError):
                pass
    r.librerias_propias = [{"archivo": j.archivo, "artifact": j.artifact, "version": j.version,
                            "ubicacion": j.ubicacion} for j in jars if j.propio]

    # Servidor objetivo (RF-11, RF-17)
    wl = web_inf / "weblogic.xml"
    manifest = war_dir / "META-INF" / "MANIFEST.MF"
    mf = manifest.read_text("utf-8", "replace") if manifest.is_file() else ""
    launcher = "org.springframework.boot.loader" in mf
    if wl.is_file():
        try:
            r.weblogic = parse_weblogic(wl.read_bytes())
            r.context_root = r.weblogic["context_root"]
        except ET.ParseError:
            r.notas.append("weblogic.xml ilegible")
        r.servidor, r.execution_target = "weblogic", "weblogic"
    elif (web_inf / "jboss-web.xml").is_file():
        r.servidor, r.execution_target = "externo", "external"
    elif launcher and r.librerias_provided:
        r.servidor, r.execution_target = "embebido", "embedded"
        r.notas.append("WAR ejecutable de Spring Boot; también desplegable en contenedor externo")
    elif boot_initializer or (web_inf / "web.xml").is_file():
        r.servidor, r.execution_target = "externo", "external"

    # Perfiles y BD (RF-12, RF-13)
    configs = sorted(p for p in classes.glob("*") if p.is_file() and _CONFIG.match(p.name)) \
        if classes.is_dir() else []
    profile_props: dict[str, list[tuple[str, str]]] = {}
    for p in configs:
        prof = _profile_of(p.name)
        try:
            pairs = parse_config(p.name, p.read_text("utf-8", "replace"))
        except Exception:  # noqa: BLE001 - YAML inválido no detiene el análisis
            r.notas.append(f"{p.name}: configuración ilegible")
            continue
        profile_props.setdefault(prof, []).extend(pairs)
        # perfiles definidos dentro de YAML multi-documento
        for k, v in pairs:
            if k in ("spring.config.activate.on-profile", "spring.profiles") and v and prof == "default":
                for sub in v.split(","):
                    profile_props.setdefault(sub.strip(), [])
    r.perfiles = sorted(k for k in profile_props if k != "default")
    defaults = dict(profile_props.get("default", []))
    r.perfil_por_defecto = _default_profile(defaults.get("spring.profiles.active")) or "default"
    for prof, pairs in profile_props.items():
        vendors = set()
        for k, v in pairs:
            lk = k.lower()
            if lk.endswith(("datasource.url", "datasource.jdbc-url", "datasource.jdbcurl")):
                m = _JDBC.search(v or "")
                if m:
                    vendors.add(m.group("v").lower())
            elif lk.endswith(("database-platform", "hibernate.dialect", "datasource.driver-class-name")):
                m = _DIALECT.search(v or "")
                if m:
                    vendors.add(m.group(1).lower().replace("postgre", "postgresql"))
        if vendors:
            r.bd_por_perfil[prof] = sorted(vendors)
    for cand in ("prod", "produccion", "production", r.perfil_por_defecto, "default"):
        if cand in r.bd_por_perfil:
            r.bd_prod = ",".join(r.bd_por_perfil[cand])
            break
    if r.bd_prod is None and r.weblogic and r.weblogic.get("jndi"):
        r.bd_prod = "jndi (servidor)"

    # Front (RF-14) y tipo
    r.front = _scan_front(war_dir)
    is_front = bool(r.front and r.front.get("angular"))
    if is_front and r.clases_propias:
        r.tipo = "mixto"
    elif is_front:
        r.tipo = "front"
    elif not r.clases_propias and not jars:
        r.tipo = "desconocido"

    # Framework (RF-15)
    if "spring-boot" in r.componentes:
        r.framework = f"Spring Boot {r.componentes['spring-boot']}"
    elif "spring-framework" in r.componentes:
        r.framework = f"Spring {r.componentes['spring-framework']}"
    elif is_front:
        r.framework = f"Angular {r.front['angular']}"
    if is_front and r.framework and not r.framework.startswith("Angular"):
        r.framework += f" + Angular {r.front['angular']}"
    if r.context_root is None and r.tipo != "desconocido":
        r.context_root = "/" + re.sub(r"-\d[\w.\-]*$", "", name[:-4] if name.endswith(".war") else name)
    return r
