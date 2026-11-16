"""Garante que o repositório só contém dados fictícios.

Varre os arquivos de texto do projeto e falha se encontrar:

* IPv4 fora dos blocos de documentação da RFC 5737
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24);
* IPv6 fora do bloco de documentação da RFC 3849 (2001:db8::/32);
* e-mail fora dos domínios reservados da RFC 2606 (example.com/.net/.org).

Endereços inválidos (ex.: 999.0.2.1, usado de propósito como entrada
malformada), loopback (127.0.0.1, ::1) e o não especificado (::) são
ignorados, porque não apontam para ninguém. O parser do Windows precisa
citá-los: é assim que o Windows grava logons locais.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from helpers import REPO_ROOT

DOC_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.net", "example.org")

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache", "private"}
TEXT_SUFFIXES = {
    ".py", ".md", ".log", ".toml", ".txt", ".json", ".csv", ".eml", ".yml", ".yaml",
    ".cfg", ".ini", ".example", ".gitignore", ".gitattributes",
}  # fmt: skip
TEXT_NAMES = {"LICENSE"}

IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)")
IPV6_CANDIDATE_RE = re.compile(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")
EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def project_text_files() -> list[Path]:
    files = []
    for path in REPO_ROOT.rglob("*"):
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts):
            continue
        if path.is_file() and (path.suffix in TEXT_SUFFIXES or path.name in TEXT_NAMES):
            files.append(path)
    return files


def is_documentation_ip(text: str) -> bool | None:
    """True/False para IP válido; None se não for IP (ignorado)."""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    # "::" aparece em código (ex.: fatias [::-1]); loopback é a própria máquina.
    if addr.is_unspecified or addr.is_loopback:
        return None
    return any(addr in net for net in DOC_NETWORKS)


def find_violations(path: Path, root: Path = REPO_ROOT) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    rel = path.relative_to(root)
    problems = []
    for match in IPV4_RE.finditer(text):
        if is_documentation_ip(match.group()) is False:
            problems.append(f"{rel}: IPv4 fora dos blocos de documentação: {match.group()}")
    for match in IPV6_CANDIDATE_RE.finditer(text):
        candidate = match.group().rstrip(".")  # ponto final de frase
        if is_documentation_ip(candidate) is False:
            problems.append(f"{rel}: IPv6 fora do bloco de documentação: {candidate}")
    for match in EMAIL_RE.finditer(text):
        domain = match.group(1).lower()
        if not any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
            problems.append(f"{rel}: e-mail fora de example.com/.net/.org: {match.group()}")
    return problems


def test_scanner_finds_files() -> None:
    names = {p.name for p in project_text_files()}
    assert "mixed_realistic.log" in names
    assert "pyproject.toml" in names


def test_scanner_catches_real_looking_data(tmp_path: Path) -> None:
    """O próprio verificador precisa funcionar: testa com dados proibidos."""
    bad = tmp_path / "bad.log"
    # Montados em pedaços para que ESTE arquivo não contenha os valores.
    bad.write_text(
        "from " + ".".join(["8", "8", "8", "8"]) + " port 22\n"
        "from " + ":".join(["2606", "4700", "", "1111"]) + " port 22\n"
        "contato: alguem" + "@" + "gmail.com\n"
        "ok: 203.0.113.5 2001:db8::1 ::ffff:198.51.100.1 analista@example.com\n",
        encoding="utf-8",
    )
    problems = find_violations(bad, root=tmp_path)
    assert len(problems) == 3, problems


def test_repository_contains_only_fictional_data() -> None:
    problems = [p for path in project_text_files() for p in find_violations(path)]
    assert problems == [], "\n".join(problems)
