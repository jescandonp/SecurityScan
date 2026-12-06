"""Entregas sintéticas para la Fase 1 (sin material de la SED): WAR backend Spring Boot,
WAR front Angular, librería interna SNAPSHOT, zip contenedor y archivos maliciosos."""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

ORG = "org/ejemplo/app"


def class_bytes(major: int, extra: bytes = b"") -> bytes:
    return b"\xca\xfe\xba\xbe" + (0).to_bytes(2, "big") + major.to_bytes(2, "big") + extra


def fake_jar(group: str, artifact: str, version: str, classes: dict[str, bytes] | None = None,
             files: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", f"Manifest-Version: 1.0\nImplementation-Version: {version}\n")
        zf.writestr(f"META-INF/maven/{group}/{artifact}/pom.properties",
                    f"groupId={group}\nartifactId={artifact}\nversion={version}\n")
        for n, b in (classes or {}).items():
            zf.writestr(n, b)
        for n, t in (files or {}).items():
            zf.writestr(n, t)
    return buf.getvalue()


def backend_war(path: Path, *, weblogic: bool = True, major: int = 52, boot: str = "2.7.18",
                snapshot_lib: bool = True) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF",
                    "Manifest-Version: 1.0\nMain-Class: org.springframework.boot.loader.WarLauncher\n")
        for i in range(5):
            zf.writestr(f"WEB-INF/classes/{ORG}/servicio/Clase{i}.class", class_bytes(major))
        zf.writestr(f"WEB-INF/classes/{ORG}/Inicio.class",
                    class_bytes(major, b"org/springframework/boot/web/servlet/support/SpringBootServletInitializer"))
        zf.writestr("WEB-INF/classes/otra/libreria/Util.class", class_bytes(major))
        zf.writestr("WEB-INF/classes/application.properties",
                    "spring.profiles.active=${PERFIL:prod}\nserver.port=8080\n")
        zf.writestr("WEB-INF/classes/application-prod.properties",
                    "spring.datasource.url=jdbc:oracle:thin:@servidor-bd:1521/X\n")
        zf.writestr("WEB-INF/classes/application-dev.yml",
                    "spring:\n  datasource:\n    url: jdbc:mysql://localhost:3306/x\n")
        libs = {
            "spring-boot": ("org.springframework.boot", boot),
            "spring-core": ("org.springframework", "5.3.31"),
            "spring-security-core": ("org.springframework.security", "5.7.11"),
            "jackson-databind": ("com.fasterxml.jackson.core", "2.13.5"),
            "ojdbc8": ("com.oracle.database.jdbc", "21.5.0.0"),
            "mysql-connector-j": ("com.mysql", "8.0.33"),
        }
        for art, (grp, ver) in libs.items():
            zf.writestr(f"WEB-INF/lib/{art}-{ver}.jar", fake_jar(grp, art, ver))
        zf.writestr("WEB-INF/lib-provided/tomcat-embed-core-9.0.83.jar",
                    fake_jar("org.apache.tomcat.embed", "tomcat-embed-core", "9.0.83"))
        if snapshot_lib:
            zf.writestr("WEB-INF/lib/ejemplo-comun-1.4.0-SNAPSHOT.jar",
                        fake_jar("org.ejemplo", "ejemplo-comun", "1.4.0-SNAPSHOT",
                                 classes={f"{ORG}/comun/Base.class": class_bytes(major)},
                                 files={"application-comun.properties": "x=1\n"}))
        if weblogic:
            zf.writestr("WEB-INF/weblogic.xml", """<?xml version="1.0"?>
<weblogic-web-app xmlns="http://xmlns.oracle.com/weblogic/weblogic-web-app">
  <context-root>/app-ejemplo</context-root>
  <container-descriptor>
    <prefer-application-packages><package-name>org.slf4j.*</package-name>
    <package-name>com.fasterxml.*</package-name></prefer-application-packages>
  </container-descriptor>
  <resource-description><res-ref-name>jdbc/x</res-ref-name><jndi-name>jdbc/EjemploDS</jndi-name></resource-description>
</weblogic-web-app>""")
    return path


def front_war(path: Path, angular: str = "17.3.12", extras: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        if extras:   # Fase 4: SheetJS, token en localStorage, CSP con unsafe-inline
            zf.writestr("index.html", '<html><head><meta http-equiv="Content-Security-Policy" '
                        "content=\"default-src 'self'; script-src 'self' 'unsafe-inline'\"></head>"
                        "<body><app-root></app-root></body></html>")
            zf.writestr("chunk-XL55.js", '/*! xlsx.js (C) 2013-present SheetJS -- http://sheetjs.com */'
                        'var XLSX={};XLSX.version="0.18.5";')
            zf.writestr("chunk-AU77.js", 'login(t){localStorage.setItem("access_token",t.token);'
                        'localStorage.setItem("idioma","es")}')
            zf.writestr("scripts.jq.js", "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */var jq=1;")
            zf.writestr("3rdpartylicenses.txt", "@angular/core\nMIT\n\nxlsx\nApache-2.0\n")
        else:
            zf.writestr("index.html", "<html><body><app-root></app-root></body></html>")
        zf.writestr("main.4f3a.js", f'var a="ng-version";const Ve=new Ce("{angular}");primeng;')
        zf.writestr("chunk-AB12.js", "x")
        zf.writestr("main.4f3a.js.map", "{}")
        if not extras:
            zf.writestr("3rdpartylicenses.txt", "@angular/core\nMIT\n")
        zf.writestr("WEB-INF/web.xml", "<web-app/>")
    return path


def zipslip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("WEB-INF/ok.txt", "ok")
        zf.writestr("../../../tmp/escapa.txt", "x")
    return path


def bomb(path: Path, mib: int = 24) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("WEB-INF/classes/ceros.bin", b"\0" * (mib << 20))
    return path


def eol_db(db: Path, tag: str = "2026-12-03") -> Path:
    import json
    (db / "eol").mkdir(parents=True, exist_ok=True)
    (db / "db-manifest.json").write_text(json.dumps({"tag": tag}))

    def rel(name, eol, eoes=None, latest=None):
        return {"name": name, "eolFrom": eol, "eoesFrom": eoes, "isEol": None,
                "latest": {"name": latest} if latest else None}
    data = {
        "spring-boot": [rel("3.5", "2026-06-30"), rel("2.7", "2023-06-30", "2026-12-31", "2.7.18")],
        "spring-framework": [rel("6.2", "2026-06-30"), rel("5.3", "2024-08-31", "2026-12-31")],
        "spring-security": [rel("5.7", "2023-05-31")],
        "tomcat": [rel("9.0", "2027-03-31"), rel("10.1", None)],
        "angular": [rel("17", "2025-05-15"), rel("20", "2026-11-28")],
        "oracle-jdk": [rel("8", "2022-03-31", "2030-12-31"), rel("21", "2028-09-30")],
        "eclipse-temurin": [rel("8", "2032-12-31"), rel("17", "2029-01-31"), rel("21", "2031-09-30"),
                            rel("20", "2023-09-19")],
    }
    for product, releases in data.items():
        (db / "eol" / f"{product}.json").write_text(json.dumps({"result": {"releases": releases}}))
    return db


def compiled_war(path: Path, classes_dir: Path) -> Path:
    """WAR con clases REALES (compiladas de tests/fixtures/java) y las librerías ficticias de
    backend_war. Lo usan las pruebas en contenedores de la Fase 3 (SpotBugs, Vineflower, jdeps)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("WEB-INF/web.xml", "<web-app/>")
        for f in sorted(classes_dir.rglob("*.class")):
            zf.write(f, "WEB-INF/classes/" + f.relative_to(classes_dir).as_posix())
        zf.writestr("WEB-INF/classes/application.properties",
                    "spring.datasource.url=jdbc:oracle:thin:@servidor-bd:1521/X\n")
        for art, grp, ver in (("jackson-databind", "com.fasterxml.jackson.core", "2.13.5"),
                              ("mysql-connector-j", "com.mysql", "8.0.33")):
            zf.writestr(f"WEB-INF/lib/{art}-{ver}.jar", fake_jar(grp, art, ver))
    return path


SECRET_LITERAL = "S3cr3to-Canario-9f8e7d6c"     # nunca debe aparecer en /out


def config_war(path: Path) -> Path:
    """WAR con configuración riesgosa para las reglas CFG-* y la etapa secrets (Fase 4)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + "A" * 60
           + "\n-----END PRIVATE KEY-----\n")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("WEB-INF/web.xml", "<web-app/>")
        zf.writestr("WEB-INF/classes/application.properties",
                    "spring.profiles.active=${PERFIL:prod}\n"
                    "app.security.enabled=${SECURITY_ENABLED:false}\n"
                    "app.cors.allowed-origins=${CORS_ORIGINS:*}\n"
                    "management.endpoints.web.exposure.include=health,info\n"
                    "springdoc.swagger-ui.enabled=true\n"
                    "spring.datasource.password=${DB_PASSWORD}\n")
        zf.writestr("WEB-INF/classes/application-prod.properties",
                    "spring.jpa.show-sql=false\nlogging.level.root=INFO\n")
        zf.writestr("WEB-INF/classes/application-local.properties",
                    f"spring.datasource.username=sistema\nspring.datasource.password={SECRET_LITERAL}\n"
                    "spring.jpa.show-sql=true\nlogging.level.org.hibernate.SQL=DEBUG\n"
                    "app.ssl.verify-hostname=false\n")
        zf.writestr("WEB-INF/classes/certs/servidor.p12", b"\x30\x82\x01\x00binario")
        zf.writestr("WEB-INF/classes/certs/llave.pem", pem)
        zf.writestr("WEB-INF/lib/springdoc-openapi-ui-1.7.0.jar", fake_jar("org.springdoc", "springdoc-openapi-ui", "1.7.0"))
    return path
