from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from soc_toolkit.phishing.attachments import (
    RTLO,
    analyze_attachments,
    detect_type,
    extensions_of,
)
from soc_toolkit.phishing.message import parse_message

from helpers import build_email

FAKE_EXE = b"MZ ficticio, nao executa nada"


def analyze(name: str, content_type: str, data: bytes) -> list[str]:
    raw = build_email(attachments=[(name, content_type, data)])
    [item] = analyze_attachments(parse_message(raw))
    return [r.code for r in item.reasons]


class TestMetadata:
    def test_hash_size_and_types(self) -> None:
        data = b"%PDF-1.7 fatura ficticia"
        raw = build_email(attachments=[("fatura.pdf", "application/pdf", data)])
        [item] = analyze_attachments(parse_message(raw))
        assert item.filename == "fatura.pdf"
        assert item.declared_type == "application/pdf"
        assert item.detected_type == "PDF"
        assert item.size == len(data)
        assert item.sha256 == hashlib.sha256(data).hexdigest()
        assert item.reasons == []

    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (b"MZ", "executável Windows (PE)"),
            (b"\x7fELF", "executável Linux (ELF)"),
            (b"PK\x03\x04", "ZIP (inclui docx, xlsx, jar)"),
            (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE (doc, xls, msi antigos)"),
            (b"\x00" * 0x8001 + b"CD001", "imagem de disco (ISO)"),
            (b"\xef\xbb\xbf  <!DOCTYPE html><html>", "HTML/SVG"),
            (b"\x89PNG", "PNG"),
            (b"texto qualquer", ""),
            (b"", ""),
        ],
    )
    def test_detect_type(self, data: bytes, expected: str) -> None:
        assert detect_type(data) == expected

    @pytest.mark.parametrize(
        ("name", "expected"),
        [("fatura.pdf.exe", ["pdf", "exe"]), ("Fatura.PDF   .EXE", ["pdf", "exe"]),
         ("leia-me", []), ("relatorio.final.v2.docx", ["final", "v2", "docx"])],
    )  # fmt: skip
    def test_extensions(self, name: str, expected: list[str]) -> None:
        assert extensions_of(name) == expected


class TestReasons:
    def test_double_extension_executable_with_fake_type(self) -> None:
        assert analyze("fatura.pdf.exe", "application/pdf", FAKE_EXE) == [
            "attachment_double_extension",
            "attachment_dangerous",
            "attachment_type_mismatch",
        ]

    def test_spaces_before_real_extension(self) -> None:
        got = analyze("fatura.pdf          .exe", "application/octet-stream", FAKE_EXE)
        assert "attachment_double_extension" in got

    def test_rtlo_in_filename(self) -> None:
        # Na tela aparece "fatura_exe.pdf"; o nome real termina em .exe
        name = f"fatura_{RTLO}fdp.exe"
        raw = build_email(attachments=[(name, "application/octet-stream", FAKE_EXE)])
        [item] = analyze_attachments(parse_message(raw))
        codes = [r.code for r in item.reasons]
        assert codes[0] == "attachment_rtlo"
        assert "<U+202E>" in item.reasons[0].evidence  # nunca o caractere cru
        assert RTLO not in item.reasons[0].evidence

    @pytest.mark.parametrize(
        ("name", "content_type", "code"),
        [
            ("script.js", "application/javascript", "attachment_dangerous"),
            ("atalho.lnk", "application/octet-stream", "attachment_dangerous"),
            ("imagem.iso", "application/octet-stream", "attachment_disk_image"),
            ("planilha.xlsm", "application/vnd.ms-excel", "attachment_macro"),
            ("boleto.html", "text/html", "attachment_html"),
            ("logo.svg", "image/svg+xml", "attachment_html"),
            ("dados.zip", "application/zip", "attachment_archive"),
        ],
    )
    def test_risky_types(self, name: str, content_type: str, code: str) -> None:
        assert code in analyze(name, content_type, b"conteudo ficticio")

    def test_disguised_executable_without_suspicious_name(self) -> None:
        assert analyze("foto.jpg", "image/jpeg", FAKE_EXE) == [
            "attachment_dangerous",
            "attachment_type_mismatch",
        ]

    def test_real_docx_is_fine(self) -> None:
        assert analyze("contrato.docx", "application/octet-stream", b"PK\x03\x04resto") == []


class TestSafety:
    def test_nothing_is_written_to_disk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("TMP", str(tmp_path))
        monkeypatch.setenv("TEMP", str(tmp_path))
        monkeypatch.setenv("TMPDIR", str(tmp_path))
        raw = build_email(attachments=[("fatura.pdf.exe", "application/pdf", FAKE_EXE)])
        analyze_attachments(parse_message(raw))
        assert list(tmp_path.iterdir()) == []
        assert Path.cwd() == tmp_path

    def test_part_without_filename_is_still_an_attachment(self) -> None:
        raw = (
            b"From: a@b.test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n"
            b"--x\nContent-Type: text/plain\n\noi\n"
            b"--x\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\n"
            b"TVogZmljdGljaW8=\n--x--\n"
        )
        [item] = analyze_attachments(parse_message(raw))
        assert (item.filename, item.detected_type) == ("(sem nome)", "executável Windows (PE)")

    def test_invalid_base64_does_not_crash(self) -> None:
        raw = (
            b"From: a@b.test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n"
            b"--x\nContent-Type: application/zip; name=a.zip\n"
            b"Content-Disposition: attachment; filename=a.zip\n"
            b"Content-Transfer-Encoding: base64\n\n@@@ nao e base64 @@@\n--x--\n"
        )
        [item] = analyze_attachments(parse_message(raw))
        assert item.filename == "a.zip"
