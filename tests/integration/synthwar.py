"""WAR sintético con secretos canario generados al vuelo (sin material de la SED).

Los valores se generan aleatoriamente en cada corrida: no hay secretos fijos en el repositorio.
"""
from __future__ import annotations

import base64
import json
import secrets
import zipfile
from pathlib import Path


def make_canaries() -> dict[str, str]:
    tok = secrets.token_hex(6)
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps({"sub": tok}).encode()).rstrip(b"=").decode()
    return {
        "db_password": f"CANARIO-pass-{tok}",
        "default_secret": f"CANARIO-def-{tok}",
        "jwt_secret": f"CANARIO-jwt-{tok}",
        "mix_default": f"CANARIO-mix-{tok}",
        "db_host": f"10.{secrets.randbelow(200) + 20}.{secrets.randbelow(250)}.{secrets.randbelow(250) + 1}",
        "jwt_token": f"{hdr}.{body}.{secrets.token_urlsafe(24)}",
        "pem_body": base64.b64encode(secrets.token_bytes(48)).decode(),
        "yaml_api_key": f"CANARIO-api-{tok}",
    }


def build_war(path: Path, c: dict[str, str]) -> Path:
    props = "\n".join([
        "server.port=8080",
        "spring.profiles.active=dev",
        f"spring.datasource.url=jdbc:oracle:thin:@{c['db_host']}:1521/ORCL",
        "spring.datasource.username=app_user_canario",
        f"spring.datasource.password={c['db_password']}",
        f"app.jwt.secret=${{JWT_SECRET:{c['default_secret']}}}",
        "app.jwt.expiration=3600",
        f"app.signing.token={c['jwt_secret']}",
        f"app.mixed.auth=pre-${{AUTH_X:{c['mix_default']}}}-post",
        f"app.bearer.token={c['jwt_token']}",
        "security.enabled=false",
        "",
    ])
    yml = "\n".join([
        "spring:",
        "  profiles: dev",
        "integracion:",
        f"  api-key: {c['yaml_api_key']}",
        "  timeout: 30",
        "",
    ])
    pem = f"-----BEGIN PRIVATE KEY-----\n{c['pem_body']}\n-----END PRIVATE KEY-----\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("WEB-INF/classes/application.properties", props)
        zf.writestr("WEB-INF/classes/application-dev.yml", yml)
        zf.writestr("WEB-INF/classes/keys/firma.pem", pem)
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    return path
