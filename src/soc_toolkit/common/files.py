"""Abertura de arquivos de log em modo texto, linha a linha.

Aceita caminho comum, ``.gz`` (logs rotacionados, como ``auth.log.2.gz``) e
``-`` para ler da entrada padrão. Bytes inválidos em UTF-8 viram ``\\ufffd``
(``errors="replace"``) em vez de derrubar a leitura no meio do arquivo.
Logs reais às vezes têm lixo binário, e às vezes o atacante põe esse lixo
de propósito no nome de usuário.
"""

from __future__ import annotations

import gzip
import io
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TextIO


@contextmanager
def open_text(path: str) -> Iterator[TextIO]:
    """Abre ``path`` para leitura em fluxo. O arquivo nunca é lido inteiro."""
    if path == "-":
        stdin = sys.stdin
        # Reconfigura para não quebrar com bytes inválidos vindos de um pipe.
        if isinstance(stdin, io.TextIOWrapper):
            stdin.reconfigure(errors="replace")
        yield stdin
        return

    file_path = Path(path)
    if file_path.suffix == ".gz":
        with gzip.open(file_path, mode="rt", encoding="utf-8", errors="replace") as handle:
            yield handle
    else:
        with file_path.open(encoding="utf-8", errors="replace") as handle:
            yield handle
