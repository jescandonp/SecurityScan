# warscan

Escáner estático de seguridad para entregas **WAR y código fuente** (Spring Boot / Angular),
100 % en Docker y sin red durante el análisis. **Herramienta de uso interno del equipo.**

Especificación: `Alcance_y_Especificacion_Escaner_WAR_v2.md` v2.2 (5-dic-2026).
Estado: **Fase 1**. Implementadas: cadena de contenedores, enmascarador, prueba de canarios y
`prepare` (ingesta, desempaquetado seguro, stack por WAR y fin de soporte). Las demás etapas de
análisis llegan en las fases 2 a 6.

## Requisitos del equipo

Solo Docker (Linux, o Windows con Docker Desktop + WSL2) con Compose v2 ≥ 2.30.
Mínimo 4 vCPU, 16 GB RAM, 30 GB libres. En Windows, `.wslconfig` con `memory=12GB` o más.

## Uso

```sh
cp .env.example .env          # ajustar DB_TAG a la imagen de bases disponible
./warscan.sh doctor           # versiones, IDs de imagen, aislamiento de red, compose
./warscan.sh scan /ruta/entrega --out ./out --project SICobertura
./warscan.sh db-info          # fechas y hashes de las bases en uso
./warscan.sh clean            # borra el material confidencial (volúmenes work y db)
```

En Windows: `.\warscan.ps1 scan C:\entregas\X -Out .\out -Project X`.

### Códigos de salida

| Código | Significado | Precedencia |
|---|---|---|
| 5 | Violación de confidencialidad (valor sensible en la salida, red) | 1.ª |
| 3 | Falló una etapa obligatoria o la infraestructura | 2.ª |
| 2 | Error de uso / configuración | 3.ª |
| 1 | Se incumple un umbral (Fase 6) | 4.ª |
| 4 | Falló una etapa opcional | 5.ª |
| 0 | Correcto | — |

## Bandeja (doble clic)

```sh
bandeja/analizar.sh init ~/warscan     # Windows: .\bandeja\analizar.ps1 init -HomeDir C:\warscan
# deje cada entrega en ~/warscan/bandeja/<proyecto>-<versión>/ (fuente + WAR) y cree LISTO
~/warscan/analizar.sh                  # Windows: doble clic en C:\warscan\Analizar.cmd
~/warscan/analizar.sh --vigilar        # modo continuo
```

Informes en `informes/<proyecto>/<versión>_<fecha>/`, comparados con la corrida anterior del mismo
proyecto. Detalle en `docs/FASE9.md`.

## Consola web local

```sh
~/warscan/consola.sh                   # Windows: doble clic en C:\warscan\Consola.cmd
# abre http://127.0.0.1:8088 · Bandeja, En curso, Historial, Hallazgo (suprimir), Estado
./warscan.sh ui down                   # apaga la consola
```

La consola es el servicio `ui` del compose (imagen `warscan-ui`), publicado solo en 127.0.0.1 y
sin socket de Docker: «Analizar» deja un archivo en `cola/` y lo ejecuta el script del host
(`analizar.sh --consola`, que `consola.sh` deja corriendo). Detalle en `docs/FASE10.md`.

## Equipo sin internet (paquete)

En la máquina de construcción (con las imágenes y `warscan-db` ya hechas):

```sh
./warscan.sh bundle --out ./paquete            # WARSCAN_BUNDLE_ZIP=gz si el destino es Windows
```

Deja `warscan-<ver>-images.tar.*`, `warscan-db-<fecha>.tar.*`, `warscan-<ver>-compose.tar.gz` y
`SHA256SUMS`. En el destino, con solo Docker:

```sh
tar -xzf warscan-<ver>-compose.tar.gz && cd warscan && cp .env.example .env
./warscan.sh load ../paquete      # verifica SHA256SUMS, carga y compara con images.lock
./warscan.sh doctor
```

`scan` se niega a correr si alguna imagen no coincide con `images.lock` (AC-T8).

## Arquitectura

| Imagen | Contenido |
|---|---|
| `warscan-core` | Orquestador Python, enmascarador, `canary-check`, `gate`, Gitleaks 8.30.0, openpyxl |
| `warscan-deps` | Trivy 0.77.0, Grype 0.122.1, Syft 1.57.2 |
| `warscan-jvm` | Temurin JDK 21.0.13+9 (jdeps), SpotBugs 4.10.5 + FSB 1.14.0, Vineflower 1.12.0, PMD 7.30.0, Dependency-Check 12.1.0 (opcional) |
| `warscan-sast` | Semgrep CE 1.188.0, Node 24.23.0, Retire.js 6.1.2. **Solo registro privado.** |
| `warscan-db:<AAAA-MM-DD>` | Trivy DB + Java DB, Grype DB, firmas Retire.js, snapshot endoflife.date, `db-manifest.json` |

Reglas de diseño (spec v2 §7.1): todas parten de la misma base fijada por digest; ninguna
imagen de terceros se ejecuta; todo servicio corre con `network_mode: none`, usuario 10001,
raíz de solo lectura, sin capacidades y `no-new-privileges`; la entrega se monta solo lectura
en `/input` y el material desempaquetado vive en el volumen `work`.

## Cadena de suministro

`versions.lock` fija versión, URL y SHA-256 de cada herramienta. `docker/fetch_verify.py`
descarga, verifica el hash y, cuando el proyecto publica firma (Trivy, Grype, Syft), verifica
la firma keyless del archivo de checksums con cosign 3.0.3 contra la identidad exacta del flujo
de publicación y un `trusted_root.json` de Sigstore fijado por hash. Las dependencias Python se
instalan con `pip --require-hashes` y Retire.js con `npm ci --ignore-scripts` sobre un lockfile
con integridad sha512.

## Construcción

```sh
scripts/build.sh all            # core, deps, jvm, sast, ui → images.lock
DB_DATE=2026-12-05 scripts/build.sh db   # única construcción que descarga bases
scripts/build.sh db-vacia       # imagen de bases vacía, solo para pruebas de humo
BUILD_CA=/ruta/bundle.pem NO_CACHE=1 scripts/build.sh all   # con proxy que inspecciona TLS
```

## Pruebas

```sh
python -m pytest                       # unitarias + prueba de canarios en Python
scripts/canary-docker.sh               # prueba de canarios dentro de los contenedores
```

Prueba en Windows: `docs/PRUEBA_WINDOWS.md`.

Documentación: `docs/FASE0.md` y `docs/FASE1.md` (resultados), `docs/CONFIG.md` (configuración), `docs/SUPUESTOS.md` (decisiones), `docs/FLAGS.md`
(flags validados contra cada versión fijada).
