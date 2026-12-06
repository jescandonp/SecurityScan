# Fase 5: resultados (6-dic-2026)

Criterio de la spec (§10): `consolidate`, `report` y overrides; aceptación AC-B1, AC-B3, AC-C1 y
esquemas JSON/SARIF válidos. Se suma el informe HTML/PDF de §13.6 (PDF sin logo ni contraseña,
tamaño carta, decisión S-18).

| Criterio | Resultado | Evidencia |
|---|---|---|
| `findings.json` con esquema versionado y RunMeta | **OK** | Esquema 1.0 (`schemas/findings.schema.json`); se valida en cada corrida. RunMeta trae herramientas, ID de cada imagen, etiqueta de bases, motor SAST, reglas comunitarias, etapas y SHA-256 de la entrega |
| SARIF 2.1.0 válido | **OK** | Validado contra el esquema OASIS (errata 01) vendorizado; ubicación con archivo/clase y línea |
| Excel con exactamente 6 hojas (RF-41) | **OK** | Resumen, Hallazgos, CVE_detalle (+KEV, EPSS, needs_confirmation, regla_ajuste), Config_secretos, SpotBugs_seguridad, Stack_por_WAR; filtros y encabezados en negrita; sin fórmulas |
| Markdown (RF-40), 10 secciones | **OK** | Incluye cobertura por etapa (RF-46) y lista de verificación manual |
| HTML autocontenido + PDF carta | **OK** | Sin JavaScript ni recursos externos; PDF con portada CONFIDENCIAL, índice con enlaces, pie «página X de Y» y huella; 14 páginas en 0,4 s en la entrega de prueba (AC-P1: < 60 s) |
| AC-P2: canarios en HTML y PDF | **OK** | `canary-check` lee el texto del PDF (se corrigió la lectura de flujos ASCII85) |
| AC-P3: mismos conteos | **OK** | Todos los informes salen del mismo `findings.json` saneado; prueba que compara Excel con `findings.json` |
| AC-C1 (≥ 6 de 9 COD) | **Parcial (sintético)** | En el ejemplo se detectan COD-01/02, COD-03, COD-05; COD-04 viene de FRT-TOKEN-STORAGE. COD-06…09 dependen de clases reales: se miden con SICobertura |
| AC-B1, AC-B3 | **Pendiente**: regresión de oro | Requieren SICobertura 1.9.23 y su `overrides/sicobertura.yaml` (incluida la sección `manual:`) |
| `doctor`, canarios, reglas | **OK** | En verde con 0.6.0 |

Corrida en contenedores (WAR compilado + configuración + front + SQL): 28 hallazgos y 1 control
positivo; todas las etapas ok salvo `deps` (falta Grype aquí).

Pruebas: 169 (`pytest`) + 9 de reglas Semgrep, `ruff` limpio.

## Qué debe correr el propietario

1. `./warscan.sh scan <entrega SICobertura> --out <salida> --project sicobertura`.
2. Abrir el PDF en Adobe Reader y en el visor de Windows (AC-P1).
3. Cargar en `overrides/sicobertura.yaml` los COD que salgan en la lista de verificación manual y
   comparar la distribución con 0/10/23/23/3 (AC-B3).

## Pendiente de confirmar

- S-50 a S-56 (docs/SUPUESTOS.md). En especial S-51: PDF con ReportLab en lugar de WeasyPrint.
