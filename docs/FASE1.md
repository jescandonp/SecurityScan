# Fase 1: resultados (6-dic-2026)

Criterio de la spec (§10): `prepare` con AC-A1, AC-A2, ARQ-01 automático; zip-slip y bomba de
prueba rechazados.

| Criterio | Resultado | Evidencia |
|---|---|---|
| AC-A1 (a escala): varios WAR, SQL y README en una orden | **OK** en entrega sintética | Zip contenedor con 3 WAR + SQL + README y fuente aparte → `tipo_entrega: mixta`, SHA-256 de cada entrada y WAR |
| AC-A2 (a escala): `Stack_por_WAR` | **OK** en entrega sintética | Framework, Java por bytecode, servidor, context-root, perfiles, BD por perfil, componentes |
| ARQ-01 automático | **Cambia por decisión** | Con Temurin (por defecto) Java 8 tiene soporte hasta 2032 y no genera hallazgo; ARQ-01 pasa a verificación manual. Con `java_eol_product: oracle-jdk` se genera `ARQ-EOL-java-8` (probado) |
| zip-slip rechazado | **OK** | El WAR malicioso no se extrae, nada sale del destino, `ARQ-ARCHIVO-RECHAZADO`, código 3 |
| Bomba de compresión rechazada | **OK** | Proporción medida con bytes reales; mismo tratamiento |
| Determinismo | **OK** | Dos corridas → `stack.json` y hallazgos idénticos |
| En contenedores | **OK** | `warscan.sh scan` sobre entrega sintética: código 0; con un WAR bomba: código 3; archivo suelto: solo ese WAR |
| Prueba de canarios | **OK** | Sigue en verde con `prepare` real publicando stack, manifiesto y hallazgos |

Pruebas: 78 (`pytest`). AC-A1/A2 con las cifras exactas (11 WAR, 11 filas) se validan en la
regresión de oro sobre SICobertura 1.9.23, que corre solo en el equipo del propietario.

## Pendiente de confirmar

- S-20: severidad de los ARQ automáticos.
- Anexo A #5: prefijo de paquete real de SICobertura (hoy se infiere).
