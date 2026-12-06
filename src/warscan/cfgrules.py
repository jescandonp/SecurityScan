"""Reglas de configuración (v1.0 §5.4.2, spec v2 §5.3.5) sobre propiedades ya leídas.

Entrada: por WAR, la lista de archivos de configuración con su perfil y pares (clave, valor).
Los valores se leen solo para decidir; nunca se copian a la salida (la evidencia es archivo,
clave y perfil). Salida: hallazgos CFG-* fusionados entre WAR y controles positivos.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .masking import _parse, _Ref  # noqa: PLC2701 - mismo paquete

NON_RELEASE_PROFILES = re.compile(r"^(dev|desa|desarrollo|local|test|qa|pruebas|debug)([\-_.].*)?$", re.I)
PROD_PROFILES = ("prod", "produccion", "production", "prd")


@dataclass
class ConfigFile:
    war: str
    archivo: str          # ruta relativa dentro del WAR (o jar interno)
    perfil: str           # default | <perfil>
    pares: list[tuple[str, str]]


@dataclass
class Hit:
    regla: str
    war: str
    archivo: str
    clave: str
    perfil: str
    detalle: str = ""


@dataclass
class RuleDef:
    id: str
    severity: str
    title: str
    description: str
    recommendation: str
    positive: bool = False


RULES = {
    "CFG-SEC-OFF": RuleDef(
        "CFG-SEC-OFF", "alta", "Seguridad desactivable por propiedad o perfil",
        "Hay propiedades que apagan la autenticación/autorización (o lo hacen por defecto si falta "
        "una variable) en configuración empaquetada.",
        "Eliminar el interruptor del release o fijarlo en verdadero sin valor por defecto inseguro."),
    "CFG-PROFILES": RuleDef(
        "CFG-PROFILES", "baja", "Perfiles de desarrollo empaquetados en el release",
        "El WAR incluye archivos de perfiles dev/local/test, que suelen traer credenciales, "
        "logging detallado o seguridad relajada.",
        "Excluir esos perfiles del empaquetado de producción."),
    "CFG-CRED-LITERAL": RuleDef(
        "CFG-CRED-LITERAL", "media", "Credenciales literales en configuración",
        "Usuario o contraseña escritos como literal (o como valor por defecto de una variable) en "
        "archivos de configuración empaquetados.",
        "Leer credenciales de variables de entorno o del servidor (JNDI) sin valores por defecto."),
    "CFG-CORS": RuleDef(
        "CFG-CORS", "baja", "CORS con origen comodín por defecto",
        "La configuración de CORS admite cualquier origen («*»), directamente o como valor por defecto.",
        "Fijar la lista de orígenes del front por ambiente, sin comodín."),
    "CFG-ACTUATOR": RuleDef(
        "CFG-ACTUATOR", "baja", "Endpoints de Actuator expuestos",
        "Spring Boot Actuator expone endpoints por web.",
        "Exponer solo health (y info sin datos del entorno) y protegerlos; nunca env, heapdump, "
        "beans, configprops, mappings ni loggers sin autenticación."),
    "CFG-SWAGGER": RuleDef(
        "CFG-SWAGGER", "baja", "Swagger/OpenAPI habilitado por defecto",
        "La documentación de la API queda habilitada en la configuración por defecto.",
        "Deshabilitar springdoc/swagger en producción o protegerlo con autenticación."),
    "CFG-LOGGING": RuleDef(
        "CFG-LOGGING", "baja", "Logging detallado o SQL visible en perfiles empaquetados",
        "Niveles DEBUG/TRACE, `show-sql` o trazas de binding de Hibernate pueden escribir datos "
        "personales y parámetros SQL en los logs.",
        "Dejar INFO/WARN y `show-sql=false` en los perfiles que se despliegan."),
    "CFG-TLS": RuleDef(
        "CFG-TLS", "media", "Verificación TLS desactivada por configuración",
        "Una propiedad desactiva la verificación de certificado o de nombre de host.",
        "Mantener la verificación; usar un almacén de confianza con la CA requerida."),
    "CFG-PROD-DEFAULTS": RuleDef(
        "CFG-PROD-DEFAULTS", "informativa", "Controles positivos de producción",
        "Comprobaciones que el perfil de producción cumple.", "", positive=True),
}

_SEC_OFF_KEYS = re.compile(r"(^|[._\-])security[._\-]?enabled$|^security\.basic\.enabled$|"
                           r"^management\.security\.enabled$|(^|[._\-])(auth|authentication|seguridad)[._\-]?enabled$",
                           re.I)
_DB_CRED = re.compile(r"(datasource|db|database|jdbc|bd)[\w.\-]*\.(password|username|user|pwd|clave|usuario)$", re.I)
_CORS = re.compile(r"cors", re.I)
_ORIGINS = re.compile(r"origin", re.I)
_EXPOSURE = re.compile(r"^management\.endpoints\.web\.exposure\.include$", re.I)
_SENSITIVE_ENDPOINTS = {"*", "env", "heapdump", "threaddump", "beans", "configprops", "mappings",
                        "loggers", "shutdown", "jolokia", "logfile", "httpexchanges", "httptrace",
                        "sessions", "scheduledtasks", "flyway", "liquibase", "caches"}
_SWAGGER_KEYS = re.compile(r"^(springdoc\.(api-docs|swagger-ui)\.enabled|swagger\.enabled|"
                           r"springfox\.documentation\.(swagger-ui\.)?enabled)$", re.I)
_LOG_DEBUG = re.compile(r"^logging\.level\.(root|org\.hibernate\.(sql|type|orm\.jdbc\.bind)[\w.]*|"
                        r"org\.springframework[\w.]*|[\w.]+)$", re.I)
_SHOW_SQL = re.compile(r"(^|\.)show[-_]?sql$|^spring\.jpa\.properties\.hibernate\.(show_sql|format_sql)$", re.I)
_TLS_OFF = re.compile(r"(verify[-_]?hostname|hostname[-_]?verification|ssl[-_.]?verify|verify[-_]?ssl|"
                      r"trust[-_]?all|insecure)$", re.I)


def resolved(value: str | None) -> tuple[str | None, bool]:
    """Valor efectivo por defecto: el literal, o el default de ${VAR:def}. El bool indica si
    depende de una variable (True) o es literal (False). Sin default → (None, True)."""
    if value is None:
        return None, False
    parts = _parse(value)
    if len(parts) == 1 and isinstance(parts[0], _Ref):
        return parts[0].default, True
    if any(isinstance(p, _Ref) for p in parts):
        return None, True
    return value.strip(), False


def _truthy(v: str | None) -> bool | None:
    if v is None:
        return None
    return {"true": True, "false": False, "on": True, "off": False, "yes": True, "no": False,
            "1": True, "0": False}.get(v.strip().lower())


def evaluate(files: list[ConfigFile], default_profiles: dict[str, str | None],
             has_swagger_lib: dict[str, bool]) -> tuple[list[Hit], list[Hit]]:
    """Devuelve (hallazgos, controles_positivos)."""
    hits: list[Hit] = []
    for f in files:
        if NON_RELEASE_PROFILES.match(f.perfil):
            hits.append(Hit("CFG-PROFILES", f.war, f.archivo, "-", f.perfil, "perfil no productivo empaquetado"))
        for k, v in f.pares:
            eff, by_var = resolved(v)
            low = (eff or "").lower()
            if _SEC_OFF_KEYS.search(k) and _truthy(eff) is False:
                hits.append(Hit("CFG-SEC-OFF", f.war, f.archivo, k, f.perfil,
                                "por defecto de variable" if by_var else "literal"))
            if k.lower() == "spring.autoconfigure.exclude" and "securityautoconfiguration" in (v or "").lower():
                hits.append(Hit("CFG-SEC-OFF", f.war, f.archivo, k, f.perfil, "autoconfiguración de seguridad excluida"))
            if _DB_CRED.search(k) and eff and k.lower().split(".")[-1] in ("password", "pwd", "clave"):
                hits.append(Hit("CFG-CRED-LITERAL", f.war, f.archivo, k, f.perfil,
                                "por defecto de variable" if by_var else "literal"))
            if _CORS.search(k) and _ORIGINS.search(k) and eff is not None and \
                    any(o.strip() == "*" for o in eff.split(",")):
                hits.append(Hit("CFG-CORS", f.war, f.archivo, k, f.perfil,
                                "por defecto de variable" if by_var else "literal"))
            if _EXPOSURE.match(k) and eff:
                exposed = {e.strip().lower() for e in eff.split(",") if e.strip()}
                risky = sorted(exposed & _SENSITIVE_ENDPOINTS)
                hits.append(Hit("CFG-ACTUATOR", f.war, f.archivo, k, f.perfil,
                                ("expone " + ", ".join(risky)) if risky else "expone " + ", ".join(sorted(exposed))))
            if k.lower() == "management.info.env.enabled" and _truthy(eff):
                hits.append(Hit("CFG-ACTUATOR", f.war, f.archivo, k, f.perfil, "info expone variables del entorno"))
            if _SWAGGER_KEYS.match(k) and _truthy(eff) and f.perfil in ("default", *PROD_PROFILES):
                hits.append(Hit("CFG-SWAGGER", f.war, f.archivo, k, f.perfil, "habilitado"))
            if _LOG_DEBUG.match(k) and low in ("debug", "trace", "all"):
                hits.append(Hit("CFG-LOGGING", f.war, f.archivo, k, f.perfil, f"nivel {low.upper()}"))
            if _SHOW_SQL.search(k) and _truthy(eff):
                hits.append(Hit("CFG-LOGGING", f.war, f.archivo, k, f.perfil, "SQL en logs"))
            if _TLS_OFF.search(k.lower()):
                name = k.lower()
                bad = _truthy(eff) is True if ("trust" in name or "insecure" in name) else _truthy(eff) is False
                if bad:
                    hits.append(Hit("CFG-TLS", f.war, f.archivo, k, f.perfil, "verificación desactivada"))
    # Swagger por defecto: la librería está y nada lo apaga en default/prod.
    for war, has in has_swagger_lib.items():
        if not has:
            continue
        keys = [(f, k, v) for f in files if f.war == war and f.perfil in ("default", *PROD_PROFILES)
                for k, v in f.pares if _SWAGGER_KEYS.match(k)]
        if not any(_truthy(resolved(v)[0]) is False for _, k, v in keys) and \
                not any(h.regla == "CFG-SWAGGER" and h.war == war for h in hits):
            hits.append(Hit("CFG-SWAGGER", war, "WEB-INF/lib", "springdoc/springfox", "default",
                            "librería presente sin deshabilitar en default/prod"))
    return hits, positives(files, default_profiles, hits)


def positives(files: list[ConfigFile], default_profiles: dict[str, str | None], hits: list[Hit]) -> list[Hit]:
    out = []
    for war in sorted({f.war for f in files}):
        dp = default_profiles.get(war)
        if dp in PROD_PROFILES:
            out.append(Hit("CFG-PROD-DEFAULTS", war, "application.*", "spring.profiles.active", "default",
                           f"perfil por defecto: {dp}"))
        war_hits = {h.regla for h in hits if h.war == war and h.perfil in ("default", *PROD_PROFILES)}
        if "CFG-SWAGGER" not in war_hits:
            out.append(Hit("CFG-PROD-DEFAULTS", war, "-", "swagger", "prod", "Swagger no habilitado en default/prod"))
        if "CFG-LOGGING" not in war_hits:
            out.append(Hit("CFG-PROD-DEFAULTS", war, "-", "show-sql/logging", "prod",
                           "sin SQL ni DEBUG en default/prod"))
        act = [h for h in hits if h.war == war and h.regla == "CFG-ACTUATOR"]
        if not any("expone" in h.detalle and set(h.detalle[7:].split(", ")) & _SENSITIVE_ENDPOINTS for h in act):
            out.append(Hit("CFG-PROD-DEFAULTS", war, "-", "management.endpoints", "prod",
                           "Actuator limitado (sin endpoints sensibles expuestos)"))
    return out


@dataclass
class Merged:
    rule: RuleDef
    hits: list[Hit] = field(default_factory=list)

    @property
    def wars(self) -> list[str]:
        return sorted({h.war for h in self.hits})


def merge(hits: list[Hit]) -> list[Merged]:
    """v1.0 §5.6.5: un hallazgo por regla con todos los WAR afectados."""
    by: dict[str, Merged] = {}
    for h in hits:
        by.setdefault(h.regla, Merged(RULES[h.regla])).hits.append(h)
    order = {"critica": 0, "alta": 1, "media": 2, "baja": 3, "informativa": 4}
    return sorted(by.values(), key=lambda m: (order[m.rule.severity], m.rule.id))
