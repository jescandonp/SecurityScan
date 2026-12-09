# Fase 10: consola web local (9-dic-2026)

Criterio de la spec (§13.7): `warscan-ui`, cola por archivos, ejecutor en host. Aceptación: UI
solo en 127.0.0.1; ningún contenedor con socket de Docker; lanzar, seguir, comparar y suprimir
desde la UI.

| Criterio | Resultado | Evidencia |
|---|---|---|
| UI solo en 127.0.0.1 | **OK** | `docker inspect`: `PortBindings = 127.0.0.1:8088`. La app responde 421 a cualquier `Host` no local (prueba de DNS rebinding con `Host: evil.example`). `check-compose` falla si el puerto se publica en otra IP |
| Sin salida a internet | **OK** | Desde el contenedor `ui`, conectar a 1.1.1.1:443 y 8.8.8.8:53 da *timeout*; desde un contenedor en el bridge normal, la misma prueba conecta. La red `ui` va con `enable_ip_masquerade=false` |
| Ningún contenedor con socket de Docker | **OK** | `check-compose` sobre `--profile gate --profile ui`: en verde. Dentro de `ui` no existe `/var/run/docker.sock`; `informes/` es de solo lectura (`touch` falla) y `cola/` sí acepta escritura |
| Lanzar desde la UI | **OK** | POST `/cola` → `cola/<id>.trabajo`; `analizar.sh --consola` lo tomó en < 5 s y corrió `scan` con proyecto, versión, `--execution-target weblogic` (el `stack.json` dice «execution_target fijado por configuración») y base automática |
| Seguir | **OK** | «En curso» muestra las 17 etapas con su resultado mientras corre (lee `/work/status`), tiempo transcurrido y log saneado; la línea `jdbc:oracle:thin:usuario/clave@host` sale como `jdbc:oracle:thin:***` |
| Comparar | **OK** | Corrida 1.1 contra 1.0 en la UI: 9 nuevos y 1 resuelto, igual que `diff.json` de la corrida |
| Suprimir | **OK** | Formulario con justificación (10-500 caracteres) y vencimiento (≤ 1 año) → `config/Demo.supresiones.yaml`; la siguiente corrida la cargó en la compuerta sin error y la lista de hallazgos la marca «suprimido» |
| `scan` no toca la consola | **OK** | Tres corridas con la consola arriba (`up --remove-orphans` incluido): el contenedor `ui` siguió *healthy* |

Pruebas: 209 (`pytest`; 23 nuevas: 20 de la consola con CSRF, Origin, Host, rutas con `..`, enlaces
simbólicos, validación de la cola y supresiones de ida y vuelta con la compuerta; 2 de `check-compose` y 1 del saneador), `ruff` limpio.
`doctor` en verde con 0.10.0 (incluye la imagen `warscan-ui`). Los avisos de etapas fallidas en
las corridas de prueba son los esperados: WAR sintéticos sin bytecode real y `warscan-db:vacia`.

## Cómo se usa

```sh
bandeja/analizar.sh init ~/warscan     # crea también cola/ y consola.sh
~/warscan/consola.sh                   # levanta la consola y deja el ejecutor tomando la cola
# navegador: http://127.0.0.1:8088
./warscan.sh ui down                   # apaga la consola (el ejecutor se corta con Ctrl+C)
```

En Windows: `.\bandeja\analizar.ps1 init -HomeDir C:\warscan` deja además `C:\warscan\Consola.cmd`
(doble clic: levanta la consola, abre el navegador y la ventana queda como ejecutor).

| Pantalla | Qué hace |
|---|---|
| Bandeja | Entregas detectadas con tipo (binario / fuente / mixta), tamaño, archivos y si la copia sigue cambiando. **Analizar…** pide proyecto, versión, base de CVE (las etiquetas que el ejecutor ve en Docker), `execution_target` y contra qué corrida comparar |
| En curso | Etapas con resultado y duración, tiempo transcurrido, últimas 200 líneas del log saneado, cola (con **Quitar**) y últimas corridas. Se refresca cada 3 s |
| Historial | Corridas por proyecto con resultado, conteo por severidad, CVE y enlaces a PDF y Excel; supresiones del proyecto con **Quitar** |
| Corrida | Resumen, filtro por severidad, PDF / HTML / Excel y **Comparar** con la anterior (o con cualquier otra del proyecto) |
| Hallazgo | Ficha y evidencia (archivo, clave, clase, línea; nunca código) y **Suprimir** |
| Estado | Ejecutor activo o no, base de CVE en uso y antigüedad (alerta a los 7 días o si es la vacía), espacio libre en WARSCAN_HOME y versiones de herramientas |

## Cómo está armado

```text
navegador ──127.0.0.1:8088──▶ contenedor ui (FastAPI, red sin salida, raíz de solo lectura, uid 10001)
                                 │ lee:     bandeja/ informes/ .estado/ (ro) · work:status|logs (ro) · db (ro)
                                 │ escribe: cola/<id>.trabajo · config/<proyecto>.supresiones.yaml
                                 ▼
host: analizar.sh --consola ──valida el trabajo──▶ warscan.sh scan … ──▶ docker compose (todo sin red)
      escribe .estado/ejecutor.txt (latido) y .estado/en_curso.txt
```

Una vulnerabilidad en la consola no da control del host: no hay socket de Docker, no puede
escribir fuera de `cola/` y `config/`, y el trabajo que deja es texto `clave=valor` que el
ejecutor vuelve a validar con el alfabeto `A-Za-z0-9._-` y nunca evalúa. Del volumen `work` solo
ve `status/` y `logs/` (subrutas), no el fuente ni el descompilado. Detalle de las decisiones en
`docs/SUPUESTOS.md` (S-73 a S-80).

## Qué debe correr el propietario

1. En Windows: `analizar.ps1 init`, doble clic en `Consola.cmd` y lanzar una entrega desde la
   consola. `Consola.cmd`, `analizar.ps1 -Consola` y `warscan.ps1 ui` están **sin probar** (no hay
   Windows aquí), igual que el resto de los `.ps1` (AC-T6 pendiente).
2. Docker Desktop: confirmar que la red `ui` sin NAT sigue publicando el puerto en 127.0.0.1 (en
   Linux sí) y que la subruta de volumen (`volume.subpath`, Docker Engine ≥ 26) funciona.
3. Reconstruir con `scripts/build.sh all` (ahora incluye `ui`) o traer la imagen en el paquete.
