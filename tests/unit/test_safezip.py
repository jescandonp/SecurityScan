import zipfile

import pytest

from tests.integration.synthapp import bomb, zipslip
from warscan import safezip


def test_zipslip_rejected_and_nothing_written(tmp_path):
    z = zipslip(tmp_path / "x.war")
    with pytest.raises(safezip.UnsafeArchive) as e:
        safezip.extract(z, tmp_path / "out", safezip.Limits())
    assert e.value.reason == "zip-slip"
    assert not (tmp_path / "out").exists()
    assert not (tmp_path / "tmp" / "escapa.txt").exists()


def test_bomb_rejected_by_ratio(tmp_path):
    z = bomb(tmp_path / "b.war")
    with pytest.raises(safezip.UnsafeArchive) as e:
        safezip.extract(z, tmp_path / "out", safezip.Limits())
    assert e.value.reason == "bomba-compresion"


def test_real_bytes_enforced_even_if_ratio_ok(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("a.bin", b"x" * 3000)
        zf.writestr("b.bin", b"x" * 3000)
    lim = safezip.Limits(max_total_bytes=5000)
    with pytest.raises(safezip.UnsafeArchive) as e:
        safezip.extract(z, tmp_path / "out", lim)
    assert e.value.reason == "demasiado-grande"


def test_entry_count_and_symlink(tmp_path):
    z = tmp_path / "n.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for i in range(5):
            zf.writestr(f"f{i}", "x")
    with pytest.raises(safezip.UnsafeArchive, match="demasiadas-entradas"):
        safezip.inspect(z, safezip.Limits(max_entries=3))
    s = tmp_path / "s.zip"
    with zipfile.ZipFile(s, "w") as zf:
        info = zipfile.ZipInfo("enlace")
        info.external_attr = (0o120777 << 16)
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(safezip.UnsafeArchive, match="enlace-simbolico"):
        safezip.inspect(s, safezip.Limits())


def test_windows_paths_rejected(tmp_path):
    z = tmp_path / "w.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("..\\..\\evil.txt", "x")
    with pytest.raises(safezip.UnsafeArchive, match="zip-slip"):
        safezip.inspect(z, safezip.Limits())


def test_corrupt_and_space(tmp_path):
    bad = tmp_path / "c.war"
    bad.write_bytes(b"no es zip")
    with pytest.raises(safezip.UnsafeArchive, match="zip-corrupto"):
        safezip.inspect(bad, safezip.Limits())
    with pytest.raises(safezip.UnsafeArchive, match="sin-espacio"):
        safezip.check_free_space(tmp_path, 1 << 62)


def test_extracted_files_not_executable(tmp_path):
    z = tmp_path / "e.zip"
    with zipfile.ZipFile(z, "w") as zf:
        info = zipfile.ZipInfo("run.sh")
        info.external_attr = (0o100755 << 16)
        zf.writestr(info, "#!/bin/sh")
    safezip.extract(z, tmp_path / "o", safezip.Limits())
    assert (tmp_path / "o" / "run.sh").stat().st_mode & 0o111 == 0
