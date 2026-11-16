from __future__ import annotations

import codecs
from pathlib import Path

import pytest

from soc_toolkit.common.files import open_text, sniff_encoding
from soc_toolkit.common.net import is_local_ip, normalize_ip


@pytest.mark.parametrize(
    ("head", "expected"),
    [
        (codecs.BOM_UTF8 + b"Even", "utf-8-sig"),
        (codecs.BOM_UTF16_LE + b"E\x00", "utf-16"),
        (codecs.BOM_UTF16_BE + b"\x00E", "utf-16"),
        (b"Nov ", "utf-8"),
        (b"", "utf-8"),
    ],
)
def test_sniff_encoding(head: bytes, expected: str) -> None:
    assert sniff_encoding(head) == expected


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_open_text_decodes_and_drops_bom(tmp_path: Path, encoding: str) -> None:
    path = tmp_path / "arquivo.txt"
    path.write_bytes("linha ç\n".encode(encoding))
    with open_text(str(path)) as handle:
        assert handle.read() == "linha ç\n"


def test_open_text_newline_keeps_crlf(tmp_path: Path) -> None:
    path = tmp_path / "arquivo.csv"
    path.write_bytes(b"a,b\r\n1,2\r\n")
    with open_text(str(path), newline="") as handle:
        assert handle.readline() == "a,b\r\n"


def test_tiny_file(tmp_path: Path) -> None:
    path = tmp_path / "um.txt"
    path.write_bytes(b"x")
    with open_text(str(path)) as handle:
        assert handle.read() == "x"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(" 192.0.2.1 ", "192.0.2.1"), ("::ffff:192.0.2.1", "192.0.2.1"), ("-", None), ("", None)],
)
def test_normalize_ip(raw: str, expected: str | None) -> None:
    assert normalize_ip(raw) == expected


@pytest.mark.parametrize(
    ("ip", "local"),
    [("127.0.0.1", True), ("127.8.8.8", True), ("::1", True), ("::", True), ("0.0.0.0", True),
     ("192.0.2.1", False), ("2001:db8::1", False)],
)  # fmt: skip
def test_is_local_ip(ip: str, local: bool) -> None:
    assert is_local_ip(ip) is local
