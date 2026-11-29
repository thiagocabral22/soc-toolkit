"""Anexos: nome, tipo, tamanho e SHA-256. **Nunca abertos nem executados.**

O que a ferramenta faz com um anexo:

* decodifica o base64 do e-mail para bytes, **em memória** (nada é gravado
  em disco: um antivírus ou o próprio Windows poderia agir sobre o arquivo,
  e um duplo clique acidental seria um desastre);
* calcula o SHA-256, que serve para buscar o arquivo em bases de ameaças
  sem precisar compartilhá-lo;
* olha os primeiros bytes ("assinatura" ou *magic bytes*) para saber o tipo
  real. Isso é ler bytes, não abrir o arquivo: nenhum programa interpreta
  o conteúdo.

Sinais:

* extensão perigosa: executável, script, atalho (``.lnk``), HTML (página
  de login falsa que roda local), imagem de disco (``.iso``, usada para
  driblar o aviso "arquivo baixado da internet");
* dupla extensão (``fatura.pdf.exe``), porque o Windows esconde a última;
* RLO (U+202E) no nome, que inverte o texto na tela;
* tipo declarado diferente do conteúdo (diz PDF, começa com ``MZ``).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from email.message import Message

from soc_toolkit.common import mitre
from soc_toolkit.common.output import safe_text
from soc_toolkit.phishing.message import walk_parts
from soc_toolkit.phishing.scoring import Category, Reason

RTLO = chr(0x202E)

DANGEROUS_EXTENSIONS = frozenset({
    "exe", "scr", "com", "pif", "bat", "cmd", "cpl", "msi", "msp", "dll", "jar",
    "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "psm1", "reg", "lnk",
    "url", "scf", "xll", "one", "appx", "msix",
})  # fmt: skip
DISK_IMAGE_EXTENSIONS = frozenset({"iso", "img", "vhd", "vhdx"})
MACRO_EXTENSIONS = frozenset({"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppsm"})
HTML_EXTENSIONS = frozenset({"html", "htm", "shtml", "xhtml", "svg"})  # SVG pode ter script
ARCHIVE_EXTENSIONS = frozenset({"zip", "rar", "7z", "gz", "tar", "cab", "arj", "ace"})
# Extensões "inofensivas" que o atacante põe antes da verdadeira.
DECOY_EXTENSIONS = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
    "jpg", "jpeg", "png", "gif", "mp3", "mp4", "xml", "odt",
})  # fmt: skip
RISKY = DANGEROUS_EXTENSIONS | DISK_IMAGE_EXTENSIONS | MACRO_EXTENSIONS | HTML_EXTENSIONS

# (assinatura, deslocamento, tipo detectado). Os executáveis vêm primeiro.
_SIGNATURES: tuple[tuple[bytes, int, str], ...] = (
    (b"MZ", 0, "executável Windows (PE)"),
    (b"\x7fELF", 0, "executável Linux (ELF)"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "atalho do Windows (LNK)"),
    (b"%PDF", 0, "PDF"),
    (b"PK\x03\x04", 0, "ZIP (inclui docx, xlsx, jar)"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "OLE (doc, xls, msi antigos)"),
    (b"Rar!\x1a\x07", 0, "RAR"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z"),
    (b"\x1f\x8b", 0, "gzip"),
    (b"CD001", 0x8001, "imagem de disco (ISO)"),
    (b"\x89PNG", 0, "PNG"),
    (b"\xff\xd8\xff", 0, "JPEG"),
    (b"GIF8", 0, "GIF"),
)
EXECUTABLE_TYPES = frozenset({
    "executável Windows (PE)", "executável Linux (ELF)", "atalho do Windows (LNK)",
})  # fmt: skip
# Tipo esperado para extensões comuns, para comparar com o detectado.
_EXPECTED = {
    "pdf": "PDF", "png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "gif": "GIF",
    "zip": "ZIP (inclui docx, xlsx, jar)", "docx": "ZIP (inclui docx, xlsx, jar)",
    "xlsx": "ZIP (inclui docx, xlsx, jar)", "pptx": "ZIP (inclui docx, xlsx, jar)",
    "doc": "OLE (doc, xls, msi antigos)", "xls": "OLE (doc, xls, msi antigos)",
    "rar": "RAR", "7z": "7z", "iso": "imagem de disco (ISO)",
}  # fmt: skip
_HTML_STARTS = (b"<!doctype html", b"<html", b"<head", b"<script", b"<svg", b"<?xml")


@dataclass(slots=True)
class Attachment:
    filename: str
    declared_type: str  # Content-Type
    detected_type: str  # pela assinatura; "" se desconhecido
    size: int
    sha256: str
    reasons: list[Reason] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "filename": self.filename,
            "declared_type": self.declared_type,
            "detected_type": self.detected_type,
            "size": self.size,
            "sha256": self.sha256,
            "reasons": [r.code for r in self.reasons],
        }


def detect_type(data: bytes) -> str:
    for signature, offset, name in _SIGNATURES:
        if data[offset : offset + len(signature)] == signature:
            return name
    head = data[:512].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith(_HTML_STARTS):
        return "HTML/SVG"
    return ""


def extensions_of(filename: str) -> list[str]:
    """``"Fatura.PDF .exe"`` -> ``["pdf", "exe"]`` (espaços e caixa ignorados)."""
    name = filename.replace(RTLO, "").strip().rstrip(". ")
    parts = name.split(".")
    return [part.strip().lower() for part in parts[1:] if part.strip()]


def is_attachment(part: Message) -> bool:
    if part.is_multipart():
        return False
    disposition = (part.get_content_disposition() or "").lower()
    if disposition == "attachment" or part.get_filename():
        return True
    # Parte que não é texto nem parte do corpo (ex.: application/octet-stream solto).
    return part.get_content_maintype() not in {"text", "multipart", "message"}


def _filename(part: Message) -> str:
    try:
        name = part.get_filename()
    except Exception:  # parâmetro RFC 2231 malformado
        name = None
    return name or "(sem nome)"


def analyze_attachment(part: Message) -> Attachment:
    filename = _filename(part)
    declared = part.get_content_type()
    payload = part.get_payload(decode=True)
    data = payload if isinstance(payload, bytes) else b""
    detected = detect_type(data)
    item = Attachment(
        filename=filename,
        declared_type=declared,
        detected_type=detected,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )
    item.reasons = _reasons(filename, declared, detected)
    return item


def _reasons(filename: str, declared: str, detected: str) -> list[Reason]:
    shown = safe_text(filename)
    attach = (mitre.PHISHING_ATTACHMENT,)
    reasons: list[Reason] = []
    exts = extensions_of(filename)
    last = exts[-1] if exts else ""

    if RTLO in filename:
        reasons.append(
            Reason(
                "attachment_rtlo",
                Category.ATTACHMENT,
                "nome do anexo usa o caractere RLO (U+202E), que inverte o texto na tela",
                shown,
                (mitre.RIGHT_TO_LEFT_OVERRIDE, mitre.PHISHING_ATTACHMENT),
            )
        )
    if len(exts) >= 2 and exts[-2] in DECOY_EXTENSIONS and last in RISKY:
        reasons.append(
            Reason(
                "attachment_double_extension",
                Category.ATTACHMENT,
                "dupla extensão: o Windows esconde a última e o arquivo parece um documento",
                shown,
                (mitre.DOUBLE_FILE_EXTENSION, mitre.PHISHING_ATTACHMENT),
            )
        )

    if last in DANGEROUS_EXTENSIONS or detected in EXECUTABLE_TYPES:
        reasons.append(
            Reason(
                "attachment_dangerous",
                Category.ATTACHMENT,
                "anexo executável, script ou atalho",
                f"{shown} ({detected or '.' + last})",
                attach,
            )
        )
    elif last in DISK_IMAGE_EXTENSIONS or detected == "imagem de disco (ISO)":
        reasons.append(
            Reason(
                "attachment_disk_image",
                Category.ATTACHMENT,
                "imagem de disco: o conteúdo escapa do aviso de arquivo baixado da internet",
                shown,
                attach,
            )
        )
    elif last in MACRO_EXTENSIONS:
        reasons.append(
            Reason(
                "attachment_macro",
                Category.ATTACHMENT,
                "documento do Office com macros habilitadas",
                shown,
                attach,
            )
        )
    elif last in HTML_EXTENSIONS or detected == "HTML/SVG" or declared == "text/html":
        reasons.append(
            Reason(
                "attachment_html",
                Category.ATTACHMENT,
                "anexo HTML/SVG: pode abrir uma página de login falsa direto no navegador",
                shown,
                attach,
            )
        )
    elif last in ARCHIVE_EXTENSIONS:
        reasons.append(
            Reason(
                "attachment_archive",
                Category.ATTACHMENT,
                "arquivo compactado: o conteúdo não é inspecionado",
                shown,
                attach,
            )
        )

    expected = _EXPECTED.get(last)
    claims_pdf_or_image = declared in {"application/pdf"} or declared.startswith("image/")
    if detected and (
        (expected and detected != expected)
        or (claims_pdf_or_image and detected in EXECUTABLE_TYPES | {"HTML/SVG"})
    ):
        reasons.append(
            Reason(
                "attachment_type_mismatch",
                Category.ATTACHMENT,
                "o conteúdo do anexo não é do tipo que o nome ou o Content-Type dizem",
                f"{shown}: declarado {declared}, extensão .{last or '?'}, conteúdo {detected}",
                attach,
            )
        )
    return reasons


def analyze_attachments(message: Message) -> list[Attachment]:
    return [analyze_attachment(part) for part in walk_parts(message) if is_attachment(part)]
