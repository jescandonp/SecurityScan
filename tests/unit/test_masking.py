"""Casos obligatorios de la v1.0 §5.4.1 / §11.2-4."""
import pytest

from warscan.masking import (
    EMPTY,
    SecretRegistry,
    display_value,
    is_sensitive_key,
    mask_for_sheet,
    mask_value,
    sanitize_text,
)


@pytest.mark.parametrize("key", [
    "spring.datasource.password", "db.pwd", "app.jwt.secret", "security.token",
    "api.key", "spring.datasource.username", "spring.datasource.url", "ldap.uri",
    "keystore.private", "hash.salt", "auth.client", "apiClientId", "mail.credentials",
    "DB_PASSWORD", "server.ssl.key-store",
])
def test_sensitive_keys(key):
    assert is_sensitive_key(key)


@pytest.mark.parametrize("key", [
    "server.port", "logging.level.root", "app.jwt.expiration", "security.enabled",
    "token.timeout", "auth.header", "api.prefix", "password.length", "key.size",
    "keystore.alias", "session.expire", "jwtTokenTime", "spring.jpa.show-sql",
])
def test_non_sensitive_keys(key):
    assert not is_sensitive_key(key)


def test_empty():
    assert mask_value("") == EMPTY
    assert mask_value("   ") == EMPTY
    assert mask_value(None) == EMPTY


def test_pure_reference():
    assert mask_value("${DB_PASS}") == "ref:${DB_PASS}"


def test_reference_with_default_never_prints_default():
    out = mask_value("${DB_PASS:superSecreto123}")
    assert out == "ref:${DB_PASS} <default len=15>"
    assert "superSecreto123" not in out


def test_nested_default():
    out = mask_value("${A:${B:clave-anidada}}")
    assert out.startswith("ref:${A} <default len=")
    assert "clave-anidada" not in out


def test_partial_mix():
    out = mask_value("prefijo-${TOKEN:valorX}-sufijo")
    assert out == "<literal len=8>${TOKEN:<…>}<literal len=7>"
    for frag in ("prefijo", "valorX", "sufijo"):
        assert frag not in out


def test_literal_with_length():
    assert mask_value("hunter2xyz") == "<literal len=10>"


def test_sheet_asterisks_and_db_url():
    assert mask_for_sheet("abcdefghi") == "********* (len 9)"
    assert mask_for_sheet("jdbc:mysql://10.1.2.3:3306/app") == "jdbc:mysql://***"
    assert mask_for_sheet("jdbc:oracle:thin:@db.interno:1521/ORCL") == "jdbc:oracle:thin:@***"
    assert mask_for_sheet("${X}") == "ref:${X}"


def test_display_value_non_sensitive_is_sanitized():
    assert display_value("server.port", "8080") == "8080"
    assert display_value("eureka.host", "10.20.30.40") == "***"
    assert display_value("spring.datasource.password", "abc12345") == "<literal len=8>"


def test_sanitize_patterns():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    # Valores sintéticos armados en tiempo de ejecución para no dejar "secretos" en el repo.
    jwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcdefghijklmnop"
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    text = (f"k={pem} t={jwt} url=https://intranet.sed.local/x ip 192.168.0.10 "
            f"v6 fe80::1ff:fe23:4567:890a aws {aws} "
            "jdbc:oracle:thin:@srv-bd:1521/X password=claveLiteral1")
    out = sanitize_text(text)
    for leak in ("MIIEow", jwt, "intranet.sed.local", "192.168.0.10", "fe80::1ff",
                 aws, "srv-bd", "claveLiteral1"):
        assert leak not in out, leak
    assert "https://***" in out
    assert "password=<literal len=13>" in out


def test_sanitize_keeps_versions_and_times():
    text = "Spring Boot 2.7.18, java 21.0.13, 12:30:45, port=8080"
    assert sanitize_text(text) == text


def test_registry_redacts_and_ignores_short():
    reg = SecretRegistry()
    reg.add("abc")  # demasiado corto: no se registra
    reg.add_property("app.password", "${P:defaultSecreto}")
    reg.add_property("app.secret", "literalSecreto")
    reg.add_property("server.port", "porNoSensible")
    assert reg.values == {"defaultSecreto", "literalSecreto"}
    assert "literalSecreto" not in sanitize_text("error con literalSecreto en X", reg)


def test_registry_roundtrip(tmp_path):
    reg = SecretRegistry({"valor-1234"})
    f = tmp_path / "s" / "registry.json"
    reg.save(f)
    assert oct(f.stat().st_mode & 0o777) == "0o600"
    assert SecretRegistry.load(f).values == {"valor-1234"}


def test_sanitize_keeps_json_valid():
    import json as _json
    doc = {"security": 9, "security_por_tipo": {"SQL_INJECTION_JDBC": 1},
           "datasource_url": 5, "apiKey": [1, 2], "token": True}
    out = sanitize_text(_json.dumps(doc, indent=2))
    back = _json.loads(out)                       # sigue siendo JSON válido
    assert back["security"] == 9 and back["security_por_tipo"] == {"SQL_INJECTION_JDBC": 1}
    # Escalares JSON (contadores) se conservan aunque la clave suene sensible (S-42).
    assert back["datasource_url"] == 5 and back["token"] is True


def test_security_is_not_sensitive_but_uri_is():
    from warscan.masking import is_sensitive_key
    assert not is_sensitive_key("spring.security.filter.order")
    assert is_sensitive_key("spring.security.user.password")
    assert is_sensitive_key("app.redirect-uri")


def test_passed_is_not_sensitive():
    from warscan.masking import is_sensitive_key
    assert not is_sensitive_key("SQL_NONCONSTANT_STRING_PASSED_TO_EXECUTE")
    assert is_sensitive_key("db.pass") and is_sensitive_key("passedPassword")


def test_url_inside_json_string_keeps_escape():
    import json as _json
    txt = _json.dumps({"mensaje": 'activar "http://apache.org/x/disallow" y "jdbc:oracle:thin:@h:1521/X"'})
    back = _json.loads(sanitize_text(txt))
    assert "apache.org" not in back["mensaje"] and "h:1521" not in back["mensaje"]


def test_json_counters_with_sensitive_words_are_kept():
    text = '{"filas_config_secretos": 3, "heuristica_front": 2, "token_ok": true, "password": "abc123"}'
    out = sanitize_text(text)
    assert '"filas_config_secretos": 3' in out and '"heuristica_front": 2' in out and '"token_ok": true' in out
    assert "abc123" not in out
    # En properties (clave sin comillas) un número sigue enmascarándose.
    assert "1234" not in sanitize_text("db.password=1234")


def test_jdbc_oracle_inline_credentials():
    out = sanitize_text("conexión jdbc:oracle:thin:scott/tiger@db.interna:1521/ORCL lista")
    assert "tiger" not in out and "scott" not in out and out.endswith(" lista")
