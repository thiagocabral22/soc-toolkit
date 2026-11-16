"""Saída em texto (tabela) e JSON, sem dependências externas."""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Sequence
from datetime import datetime
from enum import Enum
from typing import Any

# Categorias Unicode trocadas por escape visível em safe_text:
# Cc = controle (ASCII 0-31, 127 e os C1, 128-159); Cf = formatação (RTLO,
# largura zero...); Zl/Zp = separadores de linha e de parágrafo.
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def safe_text(text: str) -> str:
    """Troca caracteres de controle e de formatação por ``<U+XXXX>`` visível.

    Use em todo texto escolhido por terceiros antes de imprimir no terminal
    (assunto de e-mail, nome de anexo, nome de usuário de um log):

    * sequências ANSI (que começam com ESC, U+001B) podem apagar linhas,
      mudar cores ou reescrever o que o analista está vendo;
    * U+202E (RIGHT-TO-LEFT OVERRIDE) faz um anexo ``fatura<U+202E>fdp.exe``
      aparecer na tela como ``faturaexe.pdf``;
    * caracteres de largura zero escondem a diferença entre dois textos.

    Tab e quebras de linha também viram escape, para que um campo não
    "invente" linhas novas no relatório. O JSON não precisa disto: o módulo
    ``json`` já escapa os caracteres de controle.
    """
    return "".join(
        f"<U+{ord(char):04X}>" if unicodedata.category(char) in _UNSAFE_CATEGORIES else char
        for char in text
    )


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
