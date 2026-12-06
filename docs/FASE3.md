# Fase 3: resultados (6-dic-2026)

Criterio de la spec (§10): `bytecode`, `decompile`, `jdeps`, `sast`; aceptación AC-A4…A6 y «NPE de
detector como WARN».

| Criterio | Resultado | Evidencia |
|---|---|---|
| SpotBugs + FSB sin red | **OK** | WAR con clases reales (`tests/fixtures/java`): 11 avisos, 9 SECURITY (SQL_INJECTION_JDBC, XXE_DOCUMENT, WEAK_TRUST_MANAGER ×3, WEAK_HOSTNAME_VERIFIER, COMMAND_INJECTION, PREDICTABLE_RANDOM, SQL_NONCONSTANT…) |
| Error de detector como WARN | **OK** (prueba unitaria) | `<Errors errors="N">` → advertencia en el estado; la etapa sigue en ok |
| Vineflower con mapeo de líneas | **OK** | `/work/decomp/<war>/…`; flags validados (`-s` rompe las demás opciones) |
| jdeps → G-04 | **OK** | `no_referenciadas.json` por WAR; en la corrida, los JAR de Jackson y MySQL sin uso quedan «no referenciados» y sus CVE bajan un nivel con `needs_confirmation` |
| PMD con el ruleset de la revisión | **OK** | `rules/pmd/warscan-pmd.xml`; 2 violaciones en el ejemplo |
| Semgrep solo local | **OK** | Reglas propias (7, `semgrep --test` 9/9) + 124 comunitarias del commit del 10-nov-2026; 11 resultados y 0 errores en el ejemplo; rutas absolutas obligatorias |
| AC-A4 (11.258 / 75), AC-A5 (428), AC-A6 (22 / 1.061 / 0) | **Pendiente**: regresión de oro | Necesitan SICobertura 1.9.23; corren en el equipo del propietario |
| `doctor`, canarios | **OK** | En verde con la versión 0.4.0 |

Pruebas: 147 (`pytest`) + 9 de reglas Semgrep (`scripts/test-rules.sh`), `ruff` limpio.

## Correcciones de fases anteriores

Al publicar las salidas de la Fase 3 aparecieron dos fallos del saneador (vienen de la Fase 0):

- Rompía JSON: una URL dentro de un texto se comía la comilla escapada, y un valor sin comillas
  enmascarado (o un `{`) dejaba el archivo inválido. Corregido, con pruebas, y `report` ahora
  falla si un JSON publicado queda inválido tras sanear.
- «security» y «passed» contaban como claves sensibles (contienen «uri» y «pass»), así que se
  enmascaraban conteos como `security: 9`. Corregido sin aflojar las claves reales
  (`spring.security.user.password` sigue siendo sensible).

## Qué debe correr el propietario

1. `./warscan.sh scan <entrega SICobertura> --out <salida> --project sicobertura`.
2. Comparar `spotbugs_resumen.json` (AC-A4), `pmd_resumen.json` (AC-A5) y `semgrep_resumen.json`
   (AC-A6) con la tabla 4.4 de la spec. Si una cifra difiere, se documenta la causa (base, flag,
   versión, prefijo de paquete) sin forzar el código.
3. Confirmar el prefijo de paquete real (Anexo A #5): hoy se infiere.

## Pendiente de confirmar

- S-35 a S-41 (docs/SUPUESTOS.md).
