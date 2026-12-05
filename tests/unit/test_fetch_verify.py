import hashlib
import io
import tarfile
import zipfile

import fetch_verify as fv
import pytest


def _lock(tmp_path, tool, art, kind, **extra):
    sha = hashlib.sha256(art.read_bytes()).hexdigest()
    entry = {"version": "1.0", "url": art.as_uri(), "sha256": sha, "kind": kind, **extra}
    return {"tools": {tool: entry}, "sigstore": {}}


def test_binary_ok_and_manifest(tmp_path):
    art = tmp_path / "tool"
    art.write_bytes(b"#!/bin/sh\necho hi\n")
    lock = _lock(tmp_path, "t", art, "binary", install="t")
    m = fv.fetch_tool("t", lock, tmp_path, tmp_path / "dest")
    assert (tmp_path / "dest/bin/t").read_bytes() == art.read_bytes()
    assert m["sigstore_verified"] is False
    assert (tmp_path / "dest/manifest/t.json").is_file()


def test_hash_mismatch_fails(tmp_path):
    art = tmp_path / "tool"
    art.write_bytes(b"original")
    lock = _lock(tmp_path, "t", art, "binary", install="t")
    art.write_bytes(b"manipulado")
    with pytest.raises(fv.VerifyError, match="SHA-256 no coincide"):
        fv.fetch_tool("t", lock, tmp_path, tmp_path / "dest")
    assert not (tmp_path / "dest/bin/t").exists()


def test_zip_slip_rejected(tmp_path):
    art = tmp_path / "a.zip"
    with zipfile.ZipFile(art, "w") as zf:
        zf.writestr("pkg/ok.txt", "ok")
        zf.writestr("pkg/../../evil.txt", "x")
    lock = _lock(tmp_path, "z", art, "zip", extract_dir="z", strip=1)
    with pytest.raises(fv.VerifyError):
        fv.fetch_tool("z", lock, tmp_path, tmp_path / "dest")
    assert not (tmp_path / "evil.txt").exists()


def test_tar_strip_and_link_escape(tmp_path):
    good = tmp_path / "g.tar.gz"
    with tarfile.open(good, "w:gz") as tf:
        data = b"echo"
        ti = tarfile.TarInfo("top/bin/run")
        ti.size, ti.mode = len(data), 0o755
        tf.addfile(ti, io.BytesIO(data))
    fv.fetch_tool("g", _lock(tmp_path, "g", good, "tar.gz", extract_dir="g", strip=1),
                  tmp_path, tmp_path / "dest")
    assert (tmp_path / "dest/g/bin/run").read_bytes() == b"echo"

    bad = tmp_path / "b.tar.gz"
    with tarfile.open(bad, "w:gz") as tf:
        ti = tarfile.TarInfo("top/escape")
        ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(ti)
    with pytest.raises(tarfile.TarError):
        fv.fetch_tool("b", _lock(tmp_path, "b", bad, "tar.gz", extract_dir="b", strip=1),
                      tmp_path, tmp_path / "dest")


def test_sigstore_requires_cosign(tmp_path):
    art = tmp_path / "tool"
    art.write_bytes(b"x")
    lock = _lock(tmp_path, "s", art, "binary", install="s",
                 sigstore={"checksums_url": "", "bundle_url": "", "identity": "", "asset": ""})
    with pytest.raises(fv.VerifyError, match="cosign"):
        fv.fetch_tool("s", lock, tmp_path, tmp_path / "dest")


def test_repo_lock_is_complete():
    import tomllib
    from pathlib import Path
    lock = tomllib.loads((Path(__file__).resolve().parents[2] / "versions.lock").read_text())
    for name, spec in lock["tools"].items():
        assert spec.get("version"), name
        if "url" in spec:
            assert len(spec["sha256"]) == 64, name
            assert spec["url"].startswith("https://"), name
    # versiones fijadas por la spec (v1.0 §6.2 / v2 §8.2)
    want = {"trivy": "0.77.0", "grype": "0.122.1", "spotbugs": "4.10.5", "findsecbugs": "1.14.0",
            "vineflower": "1.12.0", "pmd": "7.30.0", "semgrep": "1.188.0", "retire": "6.1.2",
            "dependency-check": "12.1.0"}
    for tool, v in want.items():
        assert lock["tools"][tool]["version"] == v, tool
