"""Saída em texto (tabela) e JSON, sem dependências externas."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime
from enum import Enum
from typing import Any


def render_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    """Monta uma tabela de texto alinhada por colunas.

    Usa só ASCII nas bordas: no Windows, com a saída redirecionada para um
    arquivo, a codificação pode ser cp1252, que não tem caracteres de desenho
    de caixa.
    """
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt(cells: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    separator = "  ".join("-" * w for w in widths)
    return "\n".join([fmt(headers), separator, *(fmt(r) for r in rows)])


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"tipo não serializável em JSON: {type(value).__name__}")


def to_json(data: Any) -> str:
    """Serializa para JSON legível. ``ensure_ascii=False`` mantém os acentos."""
    return json.dumps(data, default=_json_default, ensure_ascii=False, indent=2)
