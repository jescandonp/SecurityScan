#!/usr/bin/env python3
"""fetch_verify: descarga herramientas por versión exacta y las verifica contra versions.lock.

Solo biblioteca estándar (corre en la etapa `fetch` de cada Dockerfile, antes de que exista
cualquier dependencia). Reglas:

1. Descarga la URL fijada y compara SHA-256 con el valor fijado. Si no coincide: falla.
2. Si la herramienta declara [tools.X.sigstore], verifica con cosign (fijado por hash) la firma
   keyless del archivo de checksums contra la identidad de flujo de trabajo esperada, usando un
   trusted_root.json fijado por hash (sin consultar TUF en red), y exige que el par
   "<sha256>  <asset>" aparezca en ese archivo firmado.
3. Extrae de forma segura (sin rutas absolutas, sin '..', sin enlaces que escapen).
4. Deja un manifiesto por herramienta en <dest>/manifest/<tool>.json.

Uso: fetch_verify.py --lock versions.lock --dest /opt/warscan [--root <repo>] tool [tool ...]

Proxy corporativo: respeta HTTPS_PROXY. Si existe el archivo indicado en WARSCAN_BUILD_CA
(montado como secreto de BuildKit, nunca copiado a la imagen) se añade a las CA de confianza.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath


class VerifyError(RuntimeError):
    pass


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    extra = os.environ.get("WARSCAN_BUILD_CA")
    if extra and Path(extra).is_file() and Path(extra).stat().st_size > 0:
        ctx.load_verify_locations(cafile=extra)
    return ctx


def download(url: str, dest: Path) -> None:
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ssl_context()))
    req = urllib.request.Request(url, headers={"User-Agent": "warscan-fetch-verify/1"})
    with opener.open(req, timeout=300) as resp, open(dest, "wb") as fh:
        shutil.copyfileobj(resp, fh, length=1 << 20)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_member(name: str) -> PurePosixPath:
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts:
        raise VerifyError(f"ruta insegura en el archivo: {name!r}")
    return p


def _strip(p: PurePosixPath, n: int) -> PurePosixPath | None:
    parts = p.parts[n:]
    return PurePosixPath(*parts) if parts else None


def extract_tar(archive: Path, target: Path, strip: int, mapping: dict[str, str] | None,
                bin_dir: Path) -> None:
    with tarfile.open(archive) as tf:
        if mapping:
            for member_name, out_name in mapping.items():
                m = tf.getmember(member_name)
                if not m.isfile():
                    raise VerifyError(f"{member_name} no es un archivo regular")
                _safe_member(m.name)
                src = tf.extractfile(m)
                assert src is not None
                out = bin_dir / out_name
                out.parent.mkdir(parents=True, exist_ok=True)
                with open(out, "wb") as fh:
                    shutil.copyfileobj(src, fh)
                out.chmod(0o755)
            return
        members = []
        for m in tf.getmembers():
            _safe_member(m.name)
            stripped = _strip(PurePosixPath(m.name), strip)
            if stripped is None:
                continue
            m.name = str(stripped)
            members.append(m)
        target.mkdir(parents=True, exist_ok=True)
        # filtro 'data' (PEP 706): rechaza enlaces que escapan, dispositivos y setuid.
        tf.extractall(target, members=members, filter="data")


def extract_zip(archive: Path, target: Path, strip: int) -> None:
    target.mkdir(parents=True, exist_ok=True)
    root = target.resolve()
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            p = _safe_member(info.filename)
            stripped = _strip(p, strip)
            if stripped is None:
                continue
            out = (target / stripped).resolve()
            if root not in out.parents and out != root:
                raise VerifyError(f"zip-slip: {info.filename!r}")
            mode = (info.external_attr >> 16) & 0o777777
            if stat.S_ISLNK(mode):
                raise VerifyError(f"enlace simbólico no permitido en zip: {info.filename!r}")
            if info.is_dir():
                out.mkdir(parents=True, exist_ok=True)
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(out, "wb") as fh:
                shutil.copyfileobj(src, fh)
            out.chmod(0o755 if mode & 0o111 else 0o644)


def verify_sigstore(tool: str, spec: dict, sha: str, lock: dict, root: Path, work: Path,
                    dest: Path) -> None:
    sg = spec["sigstore"]
    cosign = dest / "bin" / "cosign"
    if not cosign.is_file():
        raise VerifyError(f"{tool}: requiere cosign instalado antes (pídelo primero en la lista)")
    tr = root / lock["sigstore"]["trusted_root"]
    if sha256_file(tr) != lock["sigstore"]["trusted_root_sha256"]:
        raise VerifyError("trusted_root.json no coincide con el hash fijado")
    sums = work / f"{tool}.checksums.txt"
    bundle = work / f"{tool}.sigstore.json"
    download(sg["checksums_url"], sums)
    download(sg["bundle_url"], bundle)
    cmd = [str(cosign), "verify-blob", "--trusted-root", str(tr), "--bundle", str(bundle),
           "--certificate-identity", sg["identity"],
           "--certificate-oidc-issuer", lock["sigstore"]["oidc_issuer"], str(sums)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise VerifyError(f"{tool}: firma inválida: {res.stderr.strip()[-400:]}")
    wanted = f"{sha}  {sg['asset']}"
    lines = {ln.strip() for ln in sums.read_text().splitlines()}
    if wanted not in lines:
        raise VerifyError(f"{tool}: el SHA-256 fijado no figura en el archivo de checksums firmado")


def fetch_tool(tool: str, lock: dict, root: Path, dest: Path) -> dict:
    spec = lock["tools"].get(tool)
    if spec is None:
        raise VerifyError(f"herramienta desconocida en versions.lock: {tool}")
    if "url" not in spec:
        raise VerifyError(f"{tool}: tipo {spec.get('kind')} no se instala con fetch_verify")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        art = work / "artifact"
        download(spec["url"], art)
        got = sha256_file(art)
        if got != spec["sha256"]:
            raise VerifyError(f"{tool}: SHA-256 no coincide (esperado {spec['sha256']}, obtenido {got})")
        signed = False
        if "sigstore" in spec:
            verify_sigstore(tool, spec, got, lock, root, work, dest)
            signed = True
        kind = spec["kind"]
        bin_dir = dest / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        if kind == "binary":
            out = bin_dir / spec["install"]
            shutil.copyfile(art, out)
            out.chmod(0o755)
        elif kind == "file":
            out = dest / "lib" / spec["install"]
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(art, out)
            out.chmod(0o644)
        elif kind in ("tar.gz", "tar.xz"):
            extract_tar(art, dest / spec.get("extract_dir", tool), int(spec.get("strip", 0)),
                        spec.get("extract"), bin_dir)
        elif kind == "zip":
            extract_zip(art, dest / spec.get("extract_dir", tool), int(spec.get("strip", 0)))
        else:
            raise VerifyError(f"{tool}: tipo no soportado {kind}")
    manifest = {"tool": tool, "version": spec["version"], "url": spec["url"],
                "sha256": spec["sha256"], "sigstore_verified": signed}
    mdir = dest / "manifest"
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / f"{tool}.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", required=True, type=Path)
    ap.add_argument("--dest", required=True, type=Path)
    ap.add_argument("--root", type=Path, default=None, help="raíz para rutas relativas del lock")
    ap.add_argument("tools", nargs="+")
    a = ap.parse_args(argv)
    lock = tomllib.loads(a.lock.read_text())
    root = a.root or a.lock.parent
    for tool in a.tools:
        try:
            m = fetch_tool(tool, lock, root, a.dest)
        except (VerifyError, OSError, KeyError, tarfile.TarError, zipfile.BadZipFile) as exc:
            print(f"fetch-verify: ERROR {tool}: {exc}", file=sys.stderr)
            return 1
        firma = "firma OK" if m["sigstore_verified"] else "sin firma publicada"
        print(f"fetch-verify: {tool} {m['version']} sha256 OK, {firma}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
