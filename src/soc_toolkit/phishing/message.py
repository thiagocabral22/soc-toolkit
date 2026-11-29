"""Leitura do ``.eml`` com o pacote ``email`` da biblioteca padrão.

O e-mail é escrito pelo atacante, então tudo aqui assume entrada hostil:

* o arquivo é lido como **bytes** (o ``.eml`` pode misturar codificações) e
  tem tamanho máximo;
* cabeçalho malformado não derruba a análise: o pacote ``email`` registra
  um *defeito* e a ferramenta mostra esses defeitos no relatório;
* nada do e-mail é executado, renderizado ou gravado em disco. Anexos e
  corpo ficam só em memória, como bytes ou texto.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage, Message
from email.parser import BytesParser
from pathlib import Path

MAX_BYTES = 50 * 1024 * 1024  # 50 MB: bem acima do limite comum de anexo (25 MB)
MAX_PARTS = 2000  # partes MIME analisadas; um e-mail normal tem poucas dezenas
REPLACEMENT_CHAR = chr(0xFFFD)


class EmailReadError(Exception):
    """Arquivo que não dá para analisar (inexistente, grande demais...)."""


def read_bytes(path: str) -> bytes:
    """Lê o arquivo (ou a entrada padrão, com ``-``) respeitando ``MAX_BYTES``."""
    try:
        if path == "-":
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            with Path(path).open("rb") as handle:
                data = handle.read(MAX_BYTES + 1)
    except OSError as exc:
        raise EmailReadError(f"não foi possível ler {path!r}: {exc.strerror or exc}") from exc
    if len(data) > MAX_BYTES:
        raise EmailReadError(f"{path!r} passa de {MAX_BYTES // (1024 * 1024)} MB")
    return data


def parse_message(data: bytes) -> EmailMessage:
    try:
        message = BytesParser(policy=policy.default).parsebytes(data)
    except RecursionError as exc:
        # O parser da biblioteca padrão é recursivo: centenas de partes MIME
        # uma dentro da outra estouram a pilha. Nenhum e-mail legítimo é assim.
        raise EmailReadError(
            "estrutura MIME com aninhamento excessivo (e-mail montado para derrubar o leitor?)"
        ) from exc
    if not isinstance(message, EmailMessage):  # policy.default sempre gera EmailMessage
        raise TypeError("parser de e-mail devolveu um tipo inesperado")
    return message


def walk_parts(message: Message, limit: int | None = None) -> Iterator[Message]:
    """Todas as partes do e-mail, na mesma ordem de ``Message.walk()``.

    Duas diferenças, por causa de entrada hostil: usa uma pilha em vez de
    recursão (partes muito aninhadas não estouram a pilha do Python) e para
    em ``limit`` partes (padrão: ``MAX_PARTS``).
    """
    if limit is None:
        limit = MAX_PARTS  # lido na hora da chamada, para os testes poderem trocar
    stack = [message]
    seen = 0
    while stack and seen < limit:
        part = stack.pop()
        seen += 1
        yield part
        if part.is_multipart():
            children = part.get_payload()
            if isinstance(children, list):
                stack.extend(reversed(children))  # o primeiro filho sai primeiro


def too_many_parts(message: Message) -> int | None:
    """``MAX_PARTS`` se o e-mail passa desse número de partes; senão ``None``."""
    limit = MAX_PARTS
    return limit if sum(1 for _ in walk_parts(message, limit + 1)) > limit else None


def header_values(message: Message, name: str) -> list[str]:
    """Todos os valores de um cabeçalho, já decodificados (``=?utf-8?b?...?=``).

    Com ``policy.default`` o pacote ``email`` interpreta o cabeçalho ao ser
    lido, e um cabeçalho construído para quebrar o interpretador pode
    levantar exceção. Nesse caso, cai para o valor bruto, decodificado do
    jeito mais simples possível.
    """
    raw = [str(value) for key, value in message.raw_items() if key.lower() == name.lower()]
    try:
        decoded = [str(value) for value in message.get_all(name, [])]
    except Exception:  # entrada hostil: qualquer falha cai no plano B
        return [_decode_raw(value) for value in raw]
    # Encoded-word quebrado (=?utf-8?b?!!!?=) decodifica em lixo com U+FFFD.
    # Para o analista, o valor original é mais útil que o lixo.
    return [
        raw[i].strip() if REPLACEMENT_CHAR in value and i < len(raw) else value
        for i, value in enumerate(decoded)
    ]


def header_value(message: Message, name: str) -> str:
    values = header_values(message, name)
    return values[0] if values else ""


def _decode_raw(value: object) -> str:
    text = str(value)
    try:
        return str(make_header(decode_header(text)))
    except Exception:
        return text


def defects(message: Message) -> list[str]:
    """Defeitos de MIME encontrados pelo parser, em todas as partes."""
    found: list[str] = []
    for part in walk_parts(message):
        for defect in getattr(part, "defects", []):
            name = type(defect).__name__
            if name not in found:
                found.append(name)
    return found


def text_of(part: Message) -> str:
    """Conteúdo de uma parte de texto como ``str``, sem nunca levantar exceção.

    Charset desconhecido (``x-inventado``) ou conteúdo que não bate com o
    charset declarado viram UTF-8 com substituição de caracteres.
    """
    try:
        content = part.get_content()  # type: ignore[attr-defined]
        if isinstance(content, str):
            return content
    except Exception:  # LookupError, UnicodeError, defeitos de MIME...
        pass
    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload.decode("utf-8", errors="replace")
    return ""
