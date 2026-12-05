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
