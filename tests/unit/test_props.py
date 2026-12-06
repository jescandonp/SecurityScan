from warscan.props import parse_config, parse_properties


def test_properties_basic():
    text = "# c\n! c\na=1\nb : 2\nc 3\nd=multi\\\n   linea\ne=\\u00e1\\=x\n"
    assert parse_properties(text) == [("a", "1"), ("b", "2"), ("c", "3"),
                                      ("d", "multilinea"), ("e", "á=x")]


def test_yaml_flatten():
    text = "spring:\n  datasource:\n    password: x\nlist:\n  - a\n---\nother: 1\n"
    assert parse_config("application.yml", text) == [
        ("spring.datasource.password", "x"), ("list[0]", "a"), ("other", "1")]
