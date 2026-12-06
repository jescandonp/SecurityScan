"""Reglas CFG-* (Fase 4) sobre pares ya leídos."""
from warscan import cfgrules
from warscan.cfgrules import ConfigFile, evaluate, merge, resolved


def _ids(hits):
    return sorted({h.regla for h in hits})


def test_resolved():
    assert resolved("abc") == ("abc", False)
    assert resolved("${X:false}") == ("false", True)
    assert resolved("${X}") == (None, True)
    assert resolved("pre-${X:1}") == (None, True)
    assert resolved(None) == (None, False)


def test_rules_fire():
    f = ConfigFile("app", "WEB-INF/classes/application.properties", "default", [
        ("app.security.enabled", "${SEC:false}"),
        ("spring.autoconfigure.exclude", "org.x.SecurityAutoConfiguration"),
        ("spring.datasource.password", "${DB_PASS:clave123}"),
        ("app.cors.allowed-origins", "https://a.gov.co, *"),
        ("management.endpoints.web.exposure.include", "health,env"),
        ("springdoc.swagger-ui.enabled", "true"),
        ("logging.level.org.hibernate.SQL", "DEBUG"),
        ("spring.jpa.show-sql", "true"),
        ("app.ssl.verify-hostname", "false"),
        ("http.client.trust-all", "true"),
    ])
    dev = ConfigFile("app", "WEB-INF/classes/application-dev.properties", "dev", [])
    hits, pos = evaluate([f, dev], {"app": "prod"}, {"app": False})
    assert _ids(hits) == ["CFG-ACTUATOR", "CFG-CORS", "CFG-CRED-LITERAL", "CFG-LOGGING",
                          "CFG-PROFILES", "CFG-SEC-OFF", "CFG-SWAGGER", "CFG-TLS"]
    sec = [h for h in hits if h.regla == "CFG-SEC-OFF"]
    assert {h.detalle for h in sec} == {"por defecto de variable", "autoconfiguración de seguridad excluida"}
    assert len([h for h in hits if h.regla == "CFG-TLS"]) == 2
    # Solo queda el control positivo de perfil por defecto (swagger/logging/actuator fallan).
    assert [h.detalle for h in pos] == ["perfil por defecto: prod"]


def test_values_never_in_hits():
    f = ConfigFile("app", "a.properties", "default", [("spring.datasource.password", "Sup3rS3cret")])
    hits, _ = evaluate([f], {}, {})
    text = repr(hits)
    assert "Sup3rS3cret" not in text and "CFG-CRED-LITERAL" in text


def test_safe_config_gives_positives_only():
    f = ConfigFile("app", "application.properties", "default", [
        ("app.security.enabled", "true"), ("spring.datasource.password", "${DB_PASS}"),
        ("management.endpoints.web.exposure.include", "health,info"),
        ("springdoc.swagger-ui.enabled", "false"), ("logging.level.root", "INFO"),
    ])
    hits, pos = evaluate([f], {"app": "prod"}, {"app": True})
    # Actuator con health,info se reporta en baja, sin endpoints sensibles.
    assert _ids(hits) == ["CFG-ACTUATOR"]
    assert len(pos) == 4
    m = merge(hits + pos)
    assert [x.rule.id for x in m] == ["CFG-ACTUATOR", "CFG-PROD-DEFAULTS"]


def test_swagger_library_without_disable():
    f = ConfigFile("app", "application.properties", "default", [])
    hits, _ = evaluate([f], {"app": None}, {"app": True})
    assert [(h.regla, h.clave) for h in hits] == [("CFG-SWAGGER", "springdoc/springfox")]


def test_swagger_only_in_dev_profile_is_ok():
    f = ConfigFile("app", "application-dev.properties", "dev", [("springdoc.swagger-ui.enabled", "true")])
    hits, _ = evaluate([f], {}, {"app": False})
    assert "CFG-SWAGGER" not in _ids(hits)


def test_merge_groups_wars_and_orders_by_severity():
    hits = [cfgrules.Hit("CFG-CORS", "b", "x", "k", "default"),
            cfgrules.Hit("CFG-CORS", "a", "x", "k", "default"),
            cfgrules.Hit("CFG-SEC-OFF", "a", "x", "k", "default")]
    m = merge(hits)
    assert [x.rule.id for x in m] == ["CFG-SEC-OFF", "CFG-CORS"]
    assert m[1].wars == ["a", "b"]
