from warscan.gate import decide


def st(res, mandatory=True):
    return {"resultado": res, "obligatoria": mandatory}


def test_ok():
    assert decide({"canary-check": st("ok"), "deps": st("pendiente")})[0] == 0


def test_precedence_5_over_3():
    s = {"canary-check": st("violacion"), "deps": st("fallo")}
    assert decide(s)[0] == 5


def test_mandatory_vs_optional():
    assert decide({"canary-check": st("ok"), "deps": st("fallo")})[0] == 3
    assert decide({"canary-check": st("ok"), "frontend": st("fallo", False)})[0] == 4


def test_threshold_beats_optional_and_usage_beats_threshold():
    s = {"canary-check": st("ok"), "frontend": st("fallo", False)}
    assert decide(s, threshold_breached=True)[0] == 1
    assert decide(s, threshold_breached=True, usage_error=True)[0] == 2


def test_missing_canary_check_is_failure():
    assert decide({"deps": st("ok")})[0] == 3


def test_run_init_clears_previous_run(tmp_path, monkeypatch):
    from warscan import cli
    monkeypatch.setenv("WARSCAN_WORK", str(tmp_path))
    for sub in ("status/x.json", "logs/x.log", "secrets/registry.json"):
        f = tmp_path / sub
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("{}")
    assert cli.main(["run-init"]) == 0
    assert not any(p.is_file() for p in tmp_path.rglob("*"))


def test_usage_error_from_stage_is_2():
    s = {"canary-check": st("ok"), "prepare": {"resultado": "fallo", "obligatoria": True,
                                               "detalles": {"uso": True}}}
    assert decide(s)[0] == 2
