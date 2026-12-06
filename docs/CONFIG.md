# Configuración por proyecto: `overrides/warscan.yaml`

Archivo opcional, montado de solo lectura en `/overrides`. Todas las claves son opcionales.

```yaml
# Prefijo de paquete propio (RF-06). Si falta, se infiere: el prefijo de hasta 3 segmentos
# con más clases en WEB-INF/classes de todos los WAR.
org_prefix: co.gov.entidad.sistema

# Fuerza el destino de ejecución de todos los WAR (alimenta la regla G-01 de la Fase 2).
# weblogic | external | embedded | unknown. Si falta, se detecta por WAR.
execution_target: weblogic

# Producto de endoflife.date para juzgar la versión de Java del bytecode propio.
# Por defecto eclipse-temurin (decisión del propietario, 6-dic-2026): Java 8 con soporte hasta
# 2032, Java 17 hasta 2029. Con oracle-jdk (fin del soporte "Premier") Java 8 y 17 salen sin soporte.
java_eol_product: eclipse-temurin

# Grupos Maven que WebLogic trae en su classpath (regla G-02). Prefijo exacto ("org.slf4j"
# cubre org.slf4j y org.slf4j.*); terminado en "." o "-" cubre cualquier sufijo. Por defecto,
# ver WEBLOGIC_PROVIDED_GROUPS en src/warscan/depagg.py.
weblogic_provee: [com.fasterxml.jackson, org.slf4j, "javax."]

# Paralelismo de desempaquetado (también por la variable PARALLELISM).
parallelism: 2

# Límites del desempaquetado seguro (RF-03). Valores por defecto:
limits:
  max_entries: 500000
  max_total_bytes: 21474836480     # 20 GiB por archivo
  max_entry_bytes: 4294967296      # 4 GiB por entrada
  max_ratio: 200                   # proporción máxima de compresión...
  ratio_min_bytes: 1048576         # ...para entradas de más de 1 MiB
```

# Sobreescrituras de severidad: `overrides/<PROJECT>.yaml`

Capa 2 del ajuste (spec v2 §6.2). `PROJECT` sale de `--project` del wrapper. Se aplican después
de las reglas genéricas G-01…G-08 y quedan en `regla_ajuste` como `P-01`, `P-02`…

```yaml
project: SICobertura
rules:
  - match: { library: "org.yaml:snakeyaml" }          # g:a exacto, o solo el artifactId
    severity: medium                                   # critical|high|medium|low|info o en español
    reason: "CVE-2022-1471 solo aplica a YAML no confiable; no se encontró ese uso"
    author: jescandon
    expires: 2027-06-30
  - match: { library_group: "org.springframework", line: "5.3" }   # grupo y subgrupos; línea 5.3.x
    severity: high
    reason: "Línea sin soporte OSS; varios CVE solo corregidos en 6.2.x+"
    expires: 2027-06-30
  - match: { cve: "CVE-2016-1000027" }
    severity: low
    reason: "HttpInvoker no se usa"
    expires: 2027-06-30
```

- Todas las claves de `match` deben cumplirse. Gana la primera regla que coincide.
- `reason` y `severity` son obligatorias; `expires` en formato AAAA-MM-DD.
- Una regla vencida se ignora y se avisa en el log y en `estado/consolidate.json`.
- Nunca baja un CVE que está en KEV (sí puede subirlo).
- Un archivo inválido detiene la consolidación con error de uso (código 2).

# Variables de la Fase 3 (`.env`)

| Variable | Por defecto | Uso |
|---|---|---|
| `SPOTBUGS_HEAP_MB` | 3072 | Heap de SpotBugs por WAR (debe caber en `JVM_MEM_LIMIT`). |
| `SAST_ENGINE` | semgrep | Único motor incluido en esta versión; otro valor es error de uso (código 2). |
| `SAST_RULES_COMMUNITY` | on | `off` deja solo las reglas propias (p. ej. si algún día se usa fuera del equipo). |

# Variables de la Fase 4 (`.env`)

| Variable | Por defecto | Uso |
|---|---|---|
| `GITLEAKS_MAX_MB` | 20 | Tamaño máximo por archivo que revisa Gitleaks en `secrets`. |

La etapa `frontend` necesita las firmas de Retire.js en `warscan-db` (`/db/retire/jsrepository.json`,
las trae `db.Dockerfile`). Sin ellas, y con un front en la entrega, la etapa falla (código 4, opcional).

# Modo fuente y bandeja (Fase 9)

| Variable | Por defecto | Uso |
|---|---|---|
| `WARSCAN_MAX_SOURCE_MB` | 4096 | Tope del fuente copiado a `/work/src` (lo que no cabe se omite y se avisa). |
| `DELIVERY_VERSION` | vacío | Versión de la entrega para los informes; `scan --delivery-version` la fija. |
| `IAC_TIMEOUT_S` | 900 | Tiempo máximo de `trivy config` en `iac`. |
| `WARSCAN_HOME` | `~/warscan` | Raíz de la bandeja (`bandeja/`, `en-proceso/`, `informes/`, `procesadas/`, `config/`). |
| `WARSCAN_ESTABLE_S` | 60 | Segundos sin cambios para dar por copiada una entrega sin `LISTO`. |
| `WARSCAN_PAUSA_S` | 30 | Intervalo de `--vigilar`. |
| `WARSCAN_BORRAR_PROCESADAS` | 0 | `1` borra la entrega original tras analizarla en vez de moverla a `procesadas/`. |
| `WARSCAN_ABRIR_PDF` | 1 | `0` no abre el PDF al terminar una pasada manual. |

# Informes (Fase 5)

| Variable | Por defecto | Uso |
|---|---|---|
| `PDF_PAGE_SIZE` | letter | Tamaño del PDF: `letter` (carta) o `a4`. |

Salidas en `/out`: `Reporte_Seguridad_<proyecto>_<versión>.{md,xlsx,html,pdf}`, `findings.json`
(esquema `src/warscan/schemas/findings.schema.json`, versión 1.0) y `findings.sarif` (SARIF 2.1.0,
validado contra el esquema OASIS). Todos salen del mismo `findings.json` saneado.

## Hallazgos de la verificación manual

Lo que la herramienta no detecta (lista «verificación manual» del informe) se carga en el mismo
`overrides/<PROYECTO>.yaml`, con origen `manual`:

```yaml
manual:
  - id: COD-02
    severity: media             # critical|high|medium|low|info (o en español)
    title: Consola SQL web en administración
    description: El módulo de administración permite ejecutar SQL.
    components: [sicobertura-admin]
    recommendation: Retirar la consola del release.
    author: jescandon
    evidence: "Clase AdminSqlController, método ejecutar"   # texto libre, sin valores
```

Si el `id` coincide con una referencia de la lista (p. ej. COD-02), ese punto sale de la lista.
Un hallazgo manual inválido detiene la consolidación con error de uso (código 2).

# Diff y compuerta (Fase 6)

- `./warscan.sh scan <entrada> --baseline <corrida anterior>/findings.json`: agrega la etapa `diff`,
  `diff.json`, `diff.md`, la hoja `Diff` del Excel y la línea «cambio frente a la versión anterior».
- `./warscan.sh diff <base>/findings.json <actual>/findings.json --out DIR`: compara dos corridas ya hechas.

Política en `overrides/warscan.yaml` (valores por defecto):

```yaml
gate:
  mode: no_regression      # no_regression (solo nuevos) | absolute (todo) | off
  fail_on: [critical, high]
  fail_on_kev: true
```

Sin `--baseline`, `no_regression` no evalúa umbral (no hay «nuevos»). Supresiones en
`overrides/<PROYECTO>.yaml`:

```yaml
suppress:
  - id: COD-SQL-DINAMICO        # o fingerprint: <huella> o cve: CVE-…
    reason: Consola retirada en el release 1.9.25
    expires: 2027-03-31         # vencida → el hallazgo vuelve a contar
```

Plantillas de CI para agentes propios en `ci/`.
