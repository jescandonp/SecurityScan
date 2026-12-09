# Prueba de warscan 0.10.0 en Windows (Docker Desktop)

Guía para cerrar lo que no se pudo probar en el entorno de construcción: los scripts de Windows
(`warscan.ps1`, `analizar.ps1`, `Analizar.cmd`, `Consola.cmd`), la imagen de bases `warscan-db`
completa, la consola web sobre Docker Desktop, AC-T6 (mismo resultado Linux/Windows) y la
regresión de oro contra la revisión manual de SICobertura 1.9.23.

Tiempo estimado: 1 h de construcción (la primera vez) + 30-60 min de pruebas + la regresión.

## Qué se valida y dónde

| # | Qué | Criterio | Paso |
|---|---|---|---|
| 1 | Requisitos del equipo | Docker Engine ≥ 26, Compose ≥ 2.30 | §1 |
| 2 | Construcción de imágenes y `warscan-db` completa | `images.lock` con 6 líneas, `db-info` con fechas reales | §3, §4 |
| 3 | `warscan.ps1 doctor` | «doctor: todo en verde» | §5 |
| 4 | `warscan.ps1 scan` | código 0 o 1, informes en la salida | §6 |
| 5 | Bandeja: `analizar.ps1 init`, `Analizar.cmd`, `-Vigilar` | informe en `informes\<proyecto>\…` y PDF abierto | §7 |
| 6 | Consola: `Consola.cmd`, puerto solo en 127.0.0.1, red sin salida, subrutas de volumen | §8 completo en OK | §8 |
| 7 | AC-T6: mismo `findings.json` en Linux (WSL) y Windows | `diff` «sin cambios» | §9 |
| 8 | Regresión de oro SICobertura 1.9.23 | cifras AC-A3…A7, AC-B1…B3, AC-C1, AC-P1 | §10 |

Anote cada resultado en la plantilla del §11. Una falla no bloquea los pasos que no dependen de
ella: siga y repórtela al final.

---

## 1. Requisitos

En PowerShell:

```powershell
docker version --format "Engine {{.Server.Version}} / OS {{.Server.Os}}"
docker compose version
wsl -l -v
$PSVersionTable.PSVersion
Get-PSDrive C | Select-Object Used, Free
```

| Debe dar | Si no |
|---|---|
| `Engine 26.x` o mayor y `OS linux` | Actualizar Docker Desktop. Con Engine < 26 la consola no arranca: usa `volume.subpath` (S-74) |
| Compose `v2.30` o mayor | Actualizar Docker Desktop (warscan exige `--abort-on-container-failure`) |
| Una distribución WSL2 (p. ej. Ubuntu) en `Running`/`Stopped`, VERSION 2 | `wsl --install -d Ubuntu`. Hace falta para construir (§3) y para AC-T6 (§9) |
| PowerShell 5.1 (viene con Windows) | Opcional: PowerShell 7 (`winget install Microsoft.PowerShell`), ver §12 |
| ≥ 30 GB libres | Liberar espacio; las imágenes + bases ocupan ~8-10 GB |

Recursos: 4 vCPU y 16 GB de RAM como mínimo. En `%UserProfile%\.wslconfig`:

```ini
[wsl2]
memory=12GB
processors=4
```

Luego `wsl --shutdown` y reiniciar Docker Desktop. En Docker Desktop → Settings → Resources →
WSL integration, active la integración con su distribución (para que `docker` funcione dentro de
WSL y comparta las imágenes con Windows).

Política de ejecución: los `.cmd` ya llaman con `-ExecutionPolicy Bypass`. Para usar `warscan.ps1`
a mano, en cada ventana nueva de PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

## 2. Clonar

Use rutas **sin espacios y fuera de OneDrive** (descarta una variable si algo falla con los montajes):

```powershell
cd C:\
git clone https://github.com/jescandonp/securityscan.git C:\securityscan
cd C:\securityscan
git log --oneline -1            # debe mostrar el merge de la Fase 10 (v0.10.0)
Select-String -Path .\src\warscan\__init__.py -Pattern __version__   # "0.10.0"
```

`.gitattributes` fija los finales de línea (`.sh` con LF, `.ps1`/`.cmd` con CRLF); no hace falta
tocar `core.autocrlf`. Si `git status` muestra todo modificado justo después de clonar, repórtelo.

## 3. Construir las imágenes

`scripts/build.sh` es un script POSIX: se corre **dentro de WSL** sobre la misma carpeta. Las
imágenes quedan en el Docker de Docker Desktop y `images.lock` se escribe en `C:\securityscan`,
que es donde lo lee `warscan.ps1`.

```powershell
wsl
```

```sh
cd /mnt/c/securityscan
docker version --format '{{.Server.Version}}'   # el mismo Engine que en Windows
sh scripts/build.sh all                          # core, deps, jvm, sast, ui (20-40 min la 1.ª vez)
cat images.lock                                  # 5 líneas: warscan-{core,deps,jvm,sast,ui}:0.10.0
```

Si la red de la oficina inspecciona TLS (proxy corporativo), la descarga falla con error de
certificado. Exporte el bundle **completo** de CA (sistema + proxy) a un `.pem` y:

```sh
BUILD_CA=/mnt/c/ruta/bundle-completo.pem sh scripts/build.sh all
```

Un error `sha256 no coincide` o de firma cosign **no se arregla tocando `versions.lock`**:
repórtelo tal cual (es justo lo que la verificación debe detener).

## 4. Construir `warscan-db` completa

Es la única construcción que descarga bases (Trivy DB + Java DB, Grype DB, firmas Retire.js y el
snapshot de endoflife.date). Necesita salida a `mirror.gcr.io`, `grype.anchore.io`,
`endoflife.date` y GitHub releases. En el entorno de construcción estaba bloqueado: por eso
hasta ahora solo existía `warscan-db:vacia`.

Siga en WSL:

```sh
DB_DATE=$(date -u +%Y-%m-%d) sh scripts/build.sh db     # agregue BUILD_CA=… si aplica
docker image ls local/warscan-db                          # etiqueta = fecha de hoy
cat images.lock                                           # ahora 6 líneas
exit
```

Vuelva a PowerShell y deje esa fecha en `.env`:

```powershell
cd C:\securityscan
Copy-Item .env.example .env
notepad .env          # DB_TAG=AAAA-MM-DD (la fecha que acaba de construir). No deje "vacia".
.\warscan.ps1 db-info
```

Esperado en `db-info`: un `db-manifest.json` con `tag` = la fecha, sin `"vacia": true`, y una
entrada por base (trivy, trivy-java, grype, retire, endoflife) con fecha y hash. Si falta alguna,
copie la salida completa en el reporte.

## 5. `doctor`

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\warscan.ps1 doctor
```

Esperado, en este orden:

1. `== Imágenes vs images.lock`: `[OK]` para las 5 imágenes de herramientas y para
   `warscan-db:<fecha>`.
2. `== Versiones de herramientas (sin red)`: versiones de core, deps, jvm y sast sin errores.
3. `== Aislamiento de red`: `netcheck` confirma que no hay red.
4. `== compose.yaml efectivo`: `check-compose` en verde (incluye el servicio `ui` publicado solo
   en 127.0.0.1).
5. `doctor: todo en verde`.

Si aparece `[XX]`, copie la línea. Si el script se cae con `NativeCommandError` o un error rojo
de PowerShell en vez de un mensaje `warscan: …`, vea §12.

## 6. `warscan.ps1 scan` directo

Use una entrega que conozca (idealmente SICobertura 1.9.23, la misma de §10):

```powershell
.\warscan.ps1 scan C:\entregas\SICobertura-1.9.23 -Out C:\salidas\win-1 -Project sicobertura -DeliveryVersion 1.9.23
$LASTEXITCODE
```

| Código | Lectura |
|---|---|
| 0 | Correcto, compuerta superada |
| 1 | Correcto, pero la compuerta encontró hallazgos sobre el umbral (normal en SICobertura) |
| 4 | Falló una etapa opcional: revise cuál en el log; reportar |
| 3 | Falló una etapa obligatoria o la infraestructura: **reportar** con el log |
| 2 | Uso/configuración (ruta, `.env`, imagen que no coincide con `images.lock`) |
| 5 | Violación de confidencialidad (valor sensible en la salida): **reportar de inmediato** |

En `C:\salidas\win-1` deben aparecer `findings.json`, el informe Markdown, Excel, SARIF, HTML y
PDF, más los resúmenes por herramienta (`cve_resumen.json`, `spotbugs_resumen.json`,
`pmd_resumen.json`, `semgrep_resumen.json`, `config_secretos.json`). Abra el PDF en el visor de
Windows y en Adobe Reader (AC-P1).

Verificación de confidencialidad rápida: busque en la salida alguna clave que sepa que está en el
`application.properties` real (sin escribirla en el reporte):

```powershell
Select-String -Path C:\salidas\win-1\* -Pattern "<fragmento de una clave real>" -SimpleMatch
```

Debe dar **cero** coincidencias.

## 7. Bandeja (`Analizar.cmd`)

```powershell
.\bandeja\analizar.ps1 init -HomeDir C:\warscan
```

Esperado: crea `C:\warscan\{bandeja,en-proceso,informes,procesadas,config,cola,.estado}` y los
accesos `C:\warscan\Analizar.cmd` y `C:\warscan\Consola.cmd`, e imprime las tres líneas
«consola web…», «listo…» y «modo continuo…».

Prueba de una pasada:

1. Copie la entrega a `C:\warscan\bandeja\SICobertura-1.9.23\` (fuente y/o WAR del mismo commit).
2. Cree el archivo vacío `C:\warscan\bandeja\SICobertura-1.9.23\LISTO`.
3. Doble clic en `C:\warscan\Analizar.cmd`.

Esperado: la ventana muestra `analizar: …` y luego la salida de `warscan: …`; al terminar se abre
el PDF; el informe queda en `C:\warscan\informes\SICobertura\1.9.23_<fecha>\`; la entrega pasa
a `C:\warscan\procesadas\`; la ventana espera una tecla (`pause`).

Prueba de comparación: repita con la misma entrega renombrada `SICobertura-1.9.23b` (o con la
1.9.24 si la tiene). La segunda corrida debe traer `diff.md` contra la anterior.

Prueba sin `LISTO`: copie una entrega sin `LISTO` y ejecute `Analizar.cmd` dos veces con más de
60 s entre ellas. La primera no la toma; la segunda sí.

Modo continuo (opcional): en una ventana `cmd`, `C:\warscan\Analizar.cmd -Vigilar`, deje caer una
entrega con `LISTO` y verifique que la toma sola en ≤ 30 s. `Ctrl+C` para salir.

## 8. Consola web (`Consola.cmd`)

Doble clic en `C:\warscan\Consola.cmd`.

Esperado: imprime `consola: http://127.0.0.1:8088 (WARSCAN_HOME=C:\warscan)`, abre el navegador
en la consola y la ventana queda como ejecutor (no la cierre: cerrarla detiene los análisis
lanzados desde la consola).

### 8.1 Puerto y red (lo que no se pudo probar fuera de Linux)

En otra ventana de PowerShell (el contenedor se llama `warscan-ui-1`; confírmelo con
`docker ps --filter name=warscan-ui`):

```powershell
# a) solo publicado en 127.0.0.1
docker inspect -f "{{json .HostConfig.PortBindings}}" warscan-ui-1
netstat -ano | findstr :8088
# b) responde en local
curl.exe -s -o NUL -w "%{http_code}`n" http://127.0.0.1:8088/bandeja
# c) rechaza Host ajeno (DNS rebinding)
curl.exe -s -o NUL -w "%{http_code}`n" -H "Host: evil.example" http://127.0.0.1:8088/bandeja
# d) no responde desde la IP de la LAN (cambie por la IP de su equipo)
curl.exe -s -m 5 -o NUL -w "%{http_code}`n" http://<IP-de-su-equipo>:8088/bandeja
# e) sin salida a internet desde el contenedor
docker exec warscan-ui-1 python -c "import socket;s=socket.socket();s.settimeout(5);s.connect(('1.1.1.1',443));print('CON SALIDA')"
# f) subrutas del volumen work y sin socket de Docker
docker exec warscan-ui-1 sh -c "ls /work; ls /var/run/docker.sock; touch /warscan_home/informes/x"
```

| Prueba | Esperado |
|---|---|
| a) | `"8088/tcp":[{"HostIp":"127.0.0.1","HostPort":"8088"}]`; `netstat` solo con `127.0.0.1:8088` (no `0.0.0.0:8088`) |
| b) | `200` |
| c) | `421` |
| d) | sin respuesta / `000` |
| e) | error de *timeout* o de red; **nunca** «CON SALIDA» |
| f) | `/work` solo con `logs` y `status`; `docker.sock`: no existe; `touch`: *Read-only file system* |

Puntos específicos de Docker Desktop que son la razón de esta sección:

- Si a) o b) fallan con la consola arriba (`docker ps --filter name=warscan-ui` la muestra *healthy*
  pero el navegador no conecta), la red `ui` con `enable_ip_masquerade=false` no está publicando
  el puerto en Docker Desktop. Reportarlo con la salida de a) y de
  `docker network inspect warscan_ui`.
- Si `ui up` falla con un error que menciona `subpath`, el Engine es < 26 o Docker Desktop no
  soporta la subruta: reportar con la salida de `docker version`.
- Si `ui` arranca pero `/work` muestra más que `logs` y `status`, es un fallo de aislamiento:
  reportar como crítico.

### 8.2 Flujo funcional

1. **Bandeja**: copie una entrega a `C:\warscan\bandeja\` (sin `LISTO`). Debe aparecer con tipo
   (binario / fuente / mixta), tamaño y archivos.
2. **Analizar…**: proyecto, versión, base de CVE (debe ofrecer la etiqueta de §4),
   `execution_target` = weblogic. Enviar.
3. La ventana de `Consola.cmd` debe tomar el trabajo en ≤ 5 s.
4. **En curso**: etapas con resultado y duración, log que se refresca cada 3 s. Una cadena JDBC
   con usuario/clave debe verse como `jdbc:oracle:thin:***`.
5. **Historial**: la corrida con conteo por severidad y enlaces a PDF y Excel (que abran).
6. **Comparar** con la corrida de §7: los conteos nuevos/resueltos deben coincidir con `diff.json`.
7. **Hallazgo → Suprimir**, con justificación de ≥ 10 caracteres y vencimiento < 1 año. Debe
   crear `C:\warscan\config\SICobertura.supresiones.yaml`; la siguiente corrida debe marcar el
   hallazgo como «suprimido».
8. **Estado**: ejecutor activo, base de CVE de §4 sin alerta de antigüedad, espacio libre.
9. Apagar: `.\warscan.ps1 ui down`. La consola deja de responder en 8088.

## 9. AC-T6: mismo resultado en Linux y Windows

Con la misma entrega y la misma `warscan-db`, corra una vez desde WSL (Linux) y compare con la
corrida de §6:

```powershell
wsl
```

```sh
cd /mnt/c/securityscan
./warscan.sh scan /mnt/c/entregas/SICobertura-1.9.23 --out /mnt/c/salidas/linux-1 --project sicobertura
./warscan.sh diff /mnt/c/salidas/linux-1/findings.json /mnt/c/salidas/win-1/findings.json
```

Esperado: «sin cambios» (0 nuevos, 0 resueltos). Desde PowerShell, el equivalente es
`.\warscan.ps1 diff C:\salidas\linux-1\findings.json -Actual C:\salidas\win-1\findings.json`.
Si hay diferencias, adjunte el `diff.md` generado: casi siempre apuntan a rutas (`\` vs `/`) o a
orden de archivos, y eso se corrige en el código, no aquí.

Prueba sin internet (AC-T7, opcional ahora): en WSL `WARSCAN_BUNDLE_ZIP=gz ./warscan.sh bundle
--out /mnt/d/paquete`, y en la máquina desconectada `.\warscan.ps1 load D:\paquete`, `doctor` y
`scan`.

## 10. Regresión de oro: SICobertura 1.9.23 frente a la revisión manual

Requisitos: el zip/carpeta de SICobertura 1.9.23 (los 11 WAR, SQL y README), la `warscan-db` de
§4 y `overrides\sicobertura.yaml` con la tabla 5.5 de la v1.0 y la sección `manual:` (formato en
`docs/CONFIG.md`). Hoy `overrides\` está vacío: hay que crear ese archivo.

Use la corrida `C:\salidas\win-1` de §6 (o repítala tras crear el override). Compare cada cifra
con la especificación v2 (§12, criterios de aceptación). **No se ajusta código para forzar una
cifra**: toda diferencia se anota con su causa (base de CVE de otra fecha, flag, versión de la
herramienta, prefijo de paquete).

| Criterio | Esperado (revisión manual) | Dónde mirar | Obtenido |
|---|---|---|---|
| AC-A1 | 11 WAR, SQL y README en una sola orden | log / `findings.json` → `run_meta` | |
| AC-A2 | `Stack_por_WAR`: 11 filas iguales a la referencia | Excel, hoja Stack | |
| AC-A3 | 203 filas CVE×librería / 197 IDs; fuentes 166 / 35 / 2 | `cve_resumen.json` | |
| AC-A4 | SpotBugs 11.258 / 75 SECURITY (desglose de 4.4) | `spotbugs_resumen.json` | |
| AC-A5 | PMD 428 | `pmd_resumen.json` | |
| AC-A6 | Semgrep 22 / 1.061 / 0 errores | `semgrep_resumen.json` | |
| AC-A7 | Retire.js 0; SheetJS 0.18.5 → 2 CVE | `findings.json` (FRT) | |
| AC-B1 | Hallazgos automáticos de la tabla 4.3 con su severidad | informe | |
| AC-B2 | `Config_secretos` 11 filas; CFG-01…06, FRT-01/02, ARQ-01…03, LIC-01, MNT-01, SQL-01 | `config_secretos.json`, Excel | |
| AC-B3 | 0/10/23/23/3 = 59 con los COD manuales cargados | resumen del informe | |
| AC-C1 | ≥ 6 de 9 COD automáticos, incluidos COD-01 y COD-03 | informe + lista de verificación manual | |
| AC-P1 | PDF sin red, < 60 s, abre en Adobe y en el visor de Windows | PDF | |

Notas para leer las cifras:

- AC-A3 depende de la fecha de la base: una base de hoy trae más CVE que la de la revisión manual.
  Anote la fecha de `db-info` junto a la cifra.
- ARQ-01 (Java 8 sin soporte) ya no sale automático: se mide contra Temurin, con soporte hasta
  2032 (decisión del 6-dic, S-19). Debe aparecer en la lista de verificación manual.
- Confirme el prefijo de paquete real (Anexo A #5): hoy se infiere y afecta AC-A4.

## 11. Cómo reportar

Pegue en el hilo del proyecto (o en un issue del repositorio) un bloque así por cada paso,
**sin** claves, cadenas de conexión ni código fuente de SICobertura:

```text
Paso: §8.1 a)
Resultado: FALLA
Comando: docker inspect -f ... (copiar tal cual)
Salida: (pegar completa; si es larga, las últimas 50 líneas)
Código de salida: $LASTEXITCODE = 3
Entorno: Windows 11 23H2 · Docker Desktop 4.xx · Engine 2x.x · Compose v2.xx · PowerShell 5.1
```

Adjunte además, si existen:

- `ejecutor.log` de la corrida (en la carpeta del informe; ya viene saneado).
- `.\warscan.ps1 doctor` completo.
- Para la consola: `.\warscan.ps1 ui logs`.
- Para AC-T6: `diff.md`.
- Para la regresión: la tabla del §10 llena.

No adjunte `findings.json` ni el PDF de SICobertura en canales externos al equipo: son
confidenciales.

## 12. Problemas previsibles (scripts nunca ejecutados en Windows)

| Síntoma | Causa probable | Qué hacer |
|---|---|---|
| Tildes rotas en mensajes (`ImÃ¡genes`) | `warscan.ps1` está en UTF-8 sin BOM y Windows PowerShell 5.1 lo lee como ANSI | Cosmético; repórtelo. En `clean`, responder `s` (no `sí`) |
| Error rojo `NativeCommandError` o «docker : Error: No such image» que corta el script | En PowerShell 5.1, con `$ErrorActionPreference = "Stop"`, la salida de error de `docker` redirigida con `2>$null` se vuelve excepción. Pasa sobre todo cuando falta una imagen | Repórtelo con la línea. Como contorno, corra el mismo comando con PowerShell 7: `pwsh -File .\warscan.ps1 doctor` |
| `no existe C:\warscan\bandeja` | No se corrió `init` o se usó otra ruta | `.\bandeja\analizar.ps1 init -HomeDir C:\warscan` |
| `... no coincide con images.lock` | Se reconstruyó una imagen sin actualizar el lock, o se cargó otra | `doctor`; reconstruir con `scripts/build.sh` (actualiza el lock) |
| `ui up` sale con código 3 | Falló `docker compose up -d ui` | `.\warscan.ps1 ui logs` y la salida de `docker ps -a --filter name=warscan-ui` |
| La consola no toma trabajos | Se cerró la ventana de `Consola.cmd` (es el ejecutor) | Reabrirla; el trabajo sigue en `C:\warscan\cola\` |
| Montaje vacío o «file not found» en `/input` | Ruta con espacios, OneDrive o unidad no compartida | Mover la entrega a `C:\entregas\…` y reintentar |
| `scan` muy lento | Límites de memoria de WSL | `.wslconfig` (§1); `PARALLELISM=1` en `.env` |
