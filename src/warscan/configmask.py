"""Enmascarado de archivos de configuración: insumo de las etapas `config` y `secrets`.

Para cada propiedad devuelve clave, si es sensible y el valor seguro para reportes, y
registra en el SecretRegistry los literales y defaults sensibles (que nunca salen de /work).
"""
from __future__ import annotations

from dataclasses import dataclass

from .masking import SecretRegistry, display_value, is_sensitive_key, mask_for_sheet
from .props import parse_config


@dataclass(frozen=True)
class MaskedProperty:
    archivo: str
    clave: str
    sensible: bool
    valor: str          # forma segura para Markdown/JSON (mask_value o valor saneado)
    valor_hoja: str     # forma para la hoja Config_secretos
    longitud: int

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def mask_config(rel_path: str, text: str, registry: SecretRegistry) -> list[MaskedProperty]:
    rows = []
    for key, value in parse_config(rel_path, text):
        sensitive = is_sensitive_key(key)
        if sensitive:
            registry.add_property(key, value)
        rows.append(
            MaskedProperty(
                archivo=rel_path,
                clave=key,
                sensible=sensitive,
                valor=display_value(key, value),
                valor_hoja=mask_for_sheet(value) if sensitive else display_value(key, value),
                longitud=len(value or ""),
            )
        )
    return rows
