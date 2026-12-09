"""Consola web local de warscan (spec v2 §13.5, nivel 2; Fase 10).

FastAPI + plantillas Jinja2 + htmx (servido localmente, sin CDN). Seguridad:
  * solo se publica en 127.0.0.1 (compose) y además se rechaza todo Host que no sea local
    (defensa frente a DNS rebinding);
  * todo POST exige el token CSRF de la sesión del proceso y, si llega Origin, que sea local;
  * CSP estricta (sin scripts en línea, sin eval), sin documentación OpenAPI expuesta;
  * no hay acceso al socket de Docker: lanzar un análisis = escribir un archivo en cola/.
"""
from __future__ import annotations

import datetime as dt
import hmac
import os
import secrets
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__
from .. import diff as _diff
from .home import SEV_LABEL, SEVERITIES, TARGETS, Home, UiError

HERE = Path(__file__).resolve().parent
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
MAX_BODY = 16 * 1024
# Códigos de salida (spec v2 §5.5) → texto y estilo en la consola.
EXIT_LABEL = {"0": ("correcto", "ok"), "1": ("supera el umbral (1)", "bad"), "2": ("error de uso (2)", "bad"),
              "3": ("falló una etapa obligatoria (3)", "bad"), "4": ("falló una etapa opcional (4)", "warn"),
              "5": ("bloqueado por confidencialidad (5)", "bad")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
# El informe HTML es autocontenido (estilos en línea, gráficas SVG); se sirve aislado.
CSP_REPORT = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox"


def _hostname(value: str) -> str:
    v = (value or "").strip().lower()
    if v.startswith("["):
        return v.split("]", 1)[0] + "]"
    return v.rsplit(":", 1)[0] if v.count(":") == 1 else v


def create_app(home: Home | None = None, *, extra_hosts: set[str] | None = None) -> FastAPI:
    home = home or Home()
    allowed = LOCAL_HOSTS | {h.strip().lower() for h in os.environ.get("UI_ALLOWED_HOSTS", "").split(",") if h.strip()}
    allowed |= extra_hosts or set()
    token = secrets.token_urlsafe(32)
    app = FastAPI(title="warscan", docs_url=None, redoc_url=None, openapi_url=None)
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.globals.update(version=__version__, SEV_LABEL=SEV_LABEL, SEVERITIES=SEVERITIES, csrf=token)
    templates.env.filters["tam"] = _size
    templates.env.filters["dur"] = _dur
    templates.env.filters["url"] = lambda s: quote(str(s), safe="")
    templates.env.filters["codigo"] = lambda c: EXIT_LABEL.get(str(c).strip(), (f"código {c}", "warn") if c else ("—", "nota"))
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if _hostname(request.headers.get("host", "")) not in allowed:
            return PlainTextResponse("Host no permitido: la consola solo atiende en 127.0.0.1", status_code=421)
        if request.method not in ("GET", "HEAD", "POST"):
            return PlainTextResponse("método no permitido", status_code=405)
        if request.method == "POST":
            origin = request.headers.get("origin")
            if origin and origin != "null" and _hostname(urlsplit(origin).netloc) not in allowed:
                return PlainTextResponse("origen no permitido", status_code=403)
            if origin == "null":
                return PlainTextResponse("origen no permitido", status_code=403)
        response = await call_next(request)
        if "content-security-policy" not in response.headers:
            response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return response

    async def form(request: Request) -> dict[str, str]:
        body = await request.body()
        if len(body) > MAX_BODY:
            raise UiError("formulario demasiado grande")
        data = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}
        sent = data.get("csrf") or request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent.encode(), token.encode()):
            raise PermissionError("token CSRF inválido; recargue la página")
        return data

    def page(request: Request, name: str, status_code: int = 200, **ctx) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx, status_code=status_code)

    def see_other(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    @app.exception_handler(UiError)
    async def ui_error(request: Request, exc: UiError):
        return page(request, "error.html", status_code=400, mensaje=str(exc), nav="")

    @app.exception_handler(PermissionError)
    async def perm_error(request: Request, exc: PermissionError):
        return page(request, "error.html", status_code=403, mensaje=str(exc), nav="")

    # ------------------------------------------------------------------ bandeja
    @app.get("/")
    async def root():
        return see_other("/bandeja")

    @app.get("/bandeja")
    async def bandeja(request: Request):
        return page(request, "bandeja.html", nav="bandeja", entregas=home.entregas(), trabajos=home.trabajos(),
                    ejecutor=home.ejecutor(), en_curso=home.en_curso())

    @app.get("/parcial/bandeja")
    async def bandeja_parcial(request: Request):
        return page(request, "_bandeja.html", entregas=home.entregas(), trabajos=home.trabajos(),
                    ejecutor=home.ejecutor(), en_curso=home.en_curso())

    @app.get("/analizar")
    async def analizar_form(request: Request, entrega: str):
        e = next((x for x in home.entregas() if x["nombre"] == entrega), None)
        if not e:
            raise UiError("la entrega ya no está en la bandeja")
        if not e["seguro"]:
            raise UiError("renombre la carpeta de la entrega: solo letras, números, punto, guion y guion bajo")
        ej = home.ejecutor()
        bases = [r for r in home.corridas(e["proyecto"]) if r["tiene_findings"]] if e["proyecto"] else []
        return page(request, "analizar.html", nav="bandeja", e=e, ejecutor=ej, targets=TARGETS, bases=bases)

    @app.post("/cola")
    async def encolar(request: Request):
        f = await form(request)
        home.encolar(entrega=f.get("entrega", ""), proyecto=f.get("proyecto", "").strip(),
                     version=f.get("version", "").strip(), db_tag=f.get("db_tag", "").strip(),
                     execution_target=f.get("execution_target", ""), base=f.get("base", "auto") or "auto",
                     forzar=f.get("forzar") == "1")
        return see_other("/en-curso")

    @app.post("/cola/cancelar")
    async def cancelar(request: Request):
        f = await form(request)
        home.cancelar(f.get("id", ""))
        return see_other("/en-curso")

    # ------------------------------------------------------------------ en curso
    @app.get("/en-curso")
    async def en_curso(request: Request):
        return page(request, "en_curso.html", nav="en-curso", **_live(home))

    @app.get("/parcial/en-curso")
    async def en_curso_parcial(request: Request):
        return page(request, "_en_curso.html", **_live(home))

    # ------------------------------------------------------------------ historial y corrida
    @app.get("/historial")
    async def historial(request: Request, proyecto: str = ""):
        if proyecto and proyecto not in home.proyectos():
            raise UiError("proyecto no encontrado")
        return page(request, "historial.html", nav="historial", proyectos=home.proyectos(), proyecto=proyecto,
                    corridas=home.corridas(proyecto or None),
                    supresiones=home.supresiones(proyecto) if proyecto else [])

    @app.get("/corrida")
    async def corrida(request: Request, p: str, r: str, sev: str = ""):
        doc = home.findings(p, r)
        summ = next(x for x in home.corridas(p) if x["run"] == r)
        items = [f for f in doc.get("findings") or [] if not sev or f.get("severity_adjusted") == sev]
        sup = home.supresiones(p)
        fps = {s.get("fingerprint") for s in sup if not s["vencida"]}
        return page(request, "corrida.html", nav="historial", p=p, r=r, s=summ, meta=doc.get("run_meta") or {},
                    resumen=doc.get("resumen") or {}, findings=items, sev=sev, anterior=home.anterior(p, r),
                    suprimidas=fps)

    @app.get("/archivo")
    async def archivo(p: str, r: str, f: str):
        path, ctype = home.download(p, r, f)
        headers = {}
        if path.suffix.lower() == ".html":
            headers["Content-Security-Policy"] = CSP_REPORT
        disp = "inline" if path.suffix.lower() in (".pdf", ".html") else "attachment"
        return FileResponse(path, media_type=ctype, headers=headers, content_disposition_type=disp,
                            filename=path.name)

    @app.get("/comparar")
    async def comparar(request: Request, p: str, r: str, con: str = ""):
        con = con or home.anterior(p, r) or ""
        if not con:
            raise UiError("no hay una corrida anterior de este proyecto con la que comparar")
        d = _diff.compare(home.findings(p, con), home.findings(p, r))
        runs = [x for x in home.corridas(p) if x["tiene_findings"] and x["run"] != r]
        return page(request, "comparar.html", nav="historial", p=p, r=r, con=con, d=d, runs=runs)

    @app.get("/hallazgo")
    async def hallazgo(request: Request, p: str, r: str, id: str):
        f = home.finding(p, r, id)
        sup = [s for s in home.supresiones(p)
               if (s.get("fingerprint") and s.get("fingerprint") == f.get("fingerprint"))
               or (s.get("cve") and s.get("cve") in (f.get("cves") or []))]
        hoy = dt.date.today()
        return page(request, "hallazgo.html", nav="historial", p=p, r=r, f=f, sup=sup,
                    min_exp=(hoy + dt.timedelta(days=1)).isoformat(),
                    def_exp=(hoy + dt.timedelta(days=90)).isoformat(),
                    max_exp=(hoy + dt.timedelta(days=366)).isoformat())

    @app.post("/suprimir")
    async def suprimir(request: Request):
        f = await form(request)
        p, r, fid = f.get("p", ""), f.get("r", ""), f.get("id", "")
        finding = home.finding(p, r, fid)        # valida que exista en esa corrida
        cve = f.get("cve", "")
        if cve and cve not in (finding.get("cves") or []):
            raise UiError("el CVE no pertenece a este hallazgo")
        home.suprimir(p, fid=fid, fingerprint=finding.get("fingerprint", ""), reason=f.get("reason", ""),
                      expires=f.get("expires", ""), cve=cve)
        return see_other(f"/hallazgo?p={quote(p)}&r={quote(r)}&id={quote(fid)}")

    @app.post("/supresiones/quitar")
    async def quitar(request: Request):
        f = await form(request)
        p = f.get("p", "")
        try:
            i = int(f.get("indice", "-1"))
        except ValueError:
            raise UiError("supresión no válida") from None
        home.quitar_supresion(p, i)
        back = f.get("volver", "")
        return see_other(back if back.startswith("/") and not back.startswith("//") else
                         f"/historial?proyecto={quote(p)}")

    # ------------------------------------------------------------------ estado
    @app.get("/estado")
    async def estado(request: Request):
        return page(request, "estado.html", nav="estado", st=home.estado_sistema())

    @app.get("/salud")
    async def salud():
        return Response("ok", media_type="text/plain")

    return app


def _live(home: Home) -> dict:
    cur = home.en_curso()
    return {"en_curso": cur, "trabajos": home.trabajos(), "ejecutor": home.ejecutor(),
            "log": home.log() if cur else [], "recientes": home.corridas()[:5]}


def _size(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _dur(s) -> str:
    try:
        s = int(float(s))
    except (TypeError, ValueError):
        return "—"
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h} h {m:02d} min" if h else f"{m} min {sec:02d} s" if m else f"{sec} s"

