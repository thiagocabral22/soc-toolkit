"""Chaves de API: variáveis de ambiente, com um ``.env`` local como alternativa.

A biblioteca padrão não lê ``.env``, e uma dependência só para isso não vale
a pena. Este leitor entende o básico (``CHAVE=valor``, comentários com
``#``, aspas em volta do valor) e nada mais.

Regras de segurança:

* a variável de ambiente tem prioridade sobre o ``.env``;
* o valor de uma chave nunca é impresso nem entra em mensagem de erro;
* o ``.env`` está no ``.gitignore`` desde o primeiro commit.
"""

from __future__ import annotations

import os
from pathlib import Path


def parse_dotenv(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if key:
            values[key] = value
    return values


def get_secret(name: str, dotenv: Path | None = Path(".env")) -> str | None:
    """Valor de ``name`` no ambiente ou no ``.env``; ``None`` se vazio ou ausente."""
    value = os.environ.get(name, "").strip()
    if value:
        return value
    if dotenv is not None and dotenv.is_file():
        try:
            value = parse_dotenv(dotenv.read_text(encoding="utf-8")).get(name, "").strip()
        except OSError:
            return None
        return value or None
    return None
