from warscan.composecheck import check

GOOD = {"network_mode": "none", "read_only": True, "user": "10001:10001", "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "volumes": [{"type": "bind", "source": "/x", "target": "/input", "read_only": True}]}


def test_good():
    assert check({"services": {"a": GOOD, "seed-db": {"network_mode": "none", "user": "0:0"}}}) == []


def test_detects_network_socket_root_and_rw_input():
    bad = dict(GOOD, network_mode="bridge", user="0",
               volumes=[{"source": "/var/run/docker.sock", "target": "/var/run/docker.sock"},
                        {"source": "/x", "target": "/input"}])
    errs = check({"services": {"bad": bad}})
    joined = "\n".join(errs)
    assert "network_mode" in joined and "socket" in joined and "root" in joined
    assert "/input debe montarse" in joined


UI = {"read_only": True, "user": "10001:10001", "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
      "networks": {"ui": None},
      "ports": [{"mode": "ingress", "host_ip": "127.0.0.1", "target": 8088, "published": "8088", "protocol": "tcp"}],
      "volumes": [{"type": "bind", "source": "/h/bandeja", "target": "/warscan_home/bandeja", "read_only": True},
                  {"type": "bind", "source": "/h/cola", "target": "/warscan_home/cola"},
                  {"type": "volume", "source": "work", "target": "/work/status", "read_only": True,
                   "volume": {"subpath": "status"}}]}
UI_NET = {"ui": {"driver": "bridge", "driver_opts": {"com.docker.network.bridge.enable_ip_masquerade": "false"}}}


def test_ui_service_allowed_only_on_localhost():
    assert check({"services": {"ui": UI}, "networks": UI_NET}) == []
    exposed = dict(UI, ports=[{"host_ip": "0.0.0.0", "target": 8088}])
    assert any("127.0.0.1" in e for e in check({"services": {"ui": exposed}, "networks": UI_NET}))
    assert any("127.0.0.1" in e for e in check({"services": {"ui": dict(UI, ports=[{"target": 8088}])},
                                                "networks": UI_NET}))


def test_ui_service_restrictions():
    nat = {"ui": {"driver": "bridge"}}
    assert any("salida" in e for e in check({"services": {"ui": UI}, "networks": nat}))
    rw = dict(UI, volumes=UI["volumes"] + [{"type": "bind", "source": "/h/informes", "target": "/warscan_home/informes"}])
    assert any("solo lectura" in e for e in check({"services": {"ui": rw}, "networks": UI_NET}))
    whole_work = dict(UI, volumes=[{"type": "volume", "source": "work", "target": "/work", "read_only": True}])
    assert any("status/ y logs/" in e for e in check({"services": {"ui": whole_work}, "networks": UI_NET}))
    sock = dict(UI, volumes=[{"type": "bind", "source": "/var/run/docker.sock", "target": "/s", "read_only": True}])
    assert any("socket" in e for e in check({"services": {"ui": sock}, "networks": UI_NET}))
    # otro servicio no puede publicar puertos ni usar redes
    other = dict(GOOD, ports=[{"host_ip": "127.0.0.1", "target": 1}])
    assert any("publica puertos" in e for e in check({"services": {"x": other}}))
