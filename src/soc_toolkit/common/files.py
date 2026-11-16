"""Abertura de arquivos de log em modo texto, linha a linha.

Aceita caminho comum, ``.gz`` (logs rotacionados, como ``auth.log.2.gz``) e
``-`` para ler da entrada padrão. Bytes inválidos em UTF-8 viram ``\\ufffd``
(``errors="replace"``) em vez de derrubar a leitura no meio do arquivo.
Logs reais às vezes têm lixo binário, e às vezes o atacante põe esse lixo
de propósito no nome de usuário.

A codificação é UTF-8, a não ser que o arquivo comece com um BOM. Isso
importa para exportações do Windows: no PowerShell 5.1, ``Export-Csv
-Encoding UTF8`` grava UTF-8 *com* BOM, e ``Out-File`` (ou ``>``) grava
UTF-16. Sem olhar o BOM, o primeiro caso estraga o nome da primeira coluna
(``\\ufeffEventID``) e o segundo vira texto ilegível.
"""

from __future__ import annotations

import codecs
import gzip
import io
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TextIO

# A ordem importa: o BOM do UTF-32 LE começa com o do UTF-16 LE, mas UTF-32
# não aparece em exportação de log, então não é tratado.
_BOMS = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def sniff_encoding(head: bytes) -> str:
    """Codificação a partir dos primeiros bytes: BOM conhecido, senão UTF-8."""
    for bom, encoding in _BOMS:
        if head.startswith(bom):
            return encoding
    return "utf-8"


@contextmanager
def open_text(path: str, newline: str | None = None) -> Iterator[TextIO]:
    """Abre ``path`` para leitura em fluxo. O arquivo nunca é lido inteiro.

    ``newline`` segue a semântica de :func:`open`. O módulo ``csv`` pede
    ``newline=""`` para tratar certo campos entre aspas que contêm quebra
    de linha.
    """
    if path == "-":
        stdin = sys.stdin
        # Reconfigura para não quebrar com bytes inválidos vindos de um pipe.
        if isinstance(stdin, io.TextIOWrapper):
            stdin.reconfigure(errors="replace", newline=newline)
        yield stdin
        return

    file_path = Path(path)
    # Sem "with" aqui: quem fecha o arquivo binário é o TextIOWrapper abaixo.
    is_gzip = file_path.suffix == ".gz"
    raw: io.BufferedIOBase = gzip.open(file_path, "rb") if is_gzip else file_path.open("rb")  # noqa: SIM115
    try:
        # peek() olha o início sem consumir, então funciona até com pipe nomeado.
        encoding = sniff_encoding(raw.peek(4)[:4])  # type: ignore[attr-defined]
        handle = io.TextIOWrapper(raw, encoding=encoding, errors="replace", newline=newline)
    except BaseException:
        raw.close()
        raise
    with handle:  # fecha também o arquivo binário por baixo
        yield handle
