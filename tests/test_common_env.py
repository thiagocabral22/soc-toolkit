from __future__ import annotations

from pathlib import Path

import pytest

from soc_toolkit.common.env import get_secret, parse_dotenv
from soc_toolkit.common.output import safe_text


def test_parse_dotenv() -> None:
    text = (
        "# comentário\n"
        "VIRUSTOTAL_API_KEY=abc123\n"
        'URLHAUS_AUTH_KEY="com espaco"\n'
        "export OUTRA='x#y'\n"
        "VAZIA=\n"
        "SEM_IGUAL\n"
        "COM_COMENTARIO=valor # nota\n"
    )
    assert parse_dotenv(text) == {
        "VIRUSTOTAL_API_KEY": "abc123",
        "URLHAUS_AUTH_KEY": "com espaco",
        "OUTRA": "x#y",
        "VAZIA": "",
        "COM_COMENTARIO": "valor",
    }


def test_environment_wins_over_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text("CHAVE_TESTE=do-arquivo\n", encoding="utf-8")
    monkeypatch.setenv("CHAVE_TESTE", "do-ambiente")
    assert get_secret("CHAVE_TESTE", dotenv) == "do-ambiente"
    monkeypatch.delenv("CHAVE_TESTE")
    assert get_secret("CHAVE_TESTE", dotenv) == "do-arquivo"


def test_missing_or_empty_secret_is_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CHAVE_TESTE", raising=False)
    assert get_secret("CHAVE_TESTE", tmp_path / "nao_existe") is None
    dotenv = tmp_path / ".env"
    dotenv.write_text("CHAVE_TESTE=\n", encoding="utf-8")
    assert get_secret("CHAVE_TESTE", dotenv) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("normal ç ã 😀", "normal ç ã 😀"),
        (chr(27) + "[2J", "<U+001B>[2J"),
        ("a" + chr(0x202E) + "b", "a<U+202E>b"),
        ("linha1\nlinha2\t!", "linha1<U+000A>linha2<U+0009>!"),
        ("zero" + chr(0x200B) + "largura", "zero<U+200B>largura"),
        ("c1" + chr(0x9B) + "x", "c1<U+009B>x"),
    ],
)
def test_safe_text(text: str, expected: str) -> None:
    assert safe_text(text) == expected
