"""Garante que o repositório só contém dados fictícios.

Varre os arquivos de texto do projeto e falha se encontrar:

* IPv4 fora dos blocos de documentação da RFC 5737
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24);
* IPv6 fora do bloco de documentação da RFC 3849 (2001:db8::/32);
* e-mail fora dos domínios reservados da RFC 2606 (example.com/.net/.org e
  os TLDs .test, .example, .invalid e .localhost);
* nos e-mails de exemplo (``samples/phishing/*.eml``), qualquer host de URL,
  de cabeçalho ``Received`` ou de autenticação fora desses domínios. Os
  ``.eml`` são lidos com o pacote ``email``, porque o corpo costuma vir em
  base64 e uma busca no texto bruto não veria as URLs.

A lista de marcas (``brands.json``) tem domínios reais de propósito: é ela
que diz quais domínios são oficiais. Ela não está em ``samples/``.

Endereços inválidos (ex.: 999.0.2.1, usado de propósito como entrada
malformada), loopback (127.0.0.1, ::1) e o não especificado (::) são
ignorados, porque não apontam para ninguém. O parser do Windows precisa
citá-los: é assim que o Windows grava logons locais.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from email import policy
from email.parser import BytesParser
from pathlib import Path

from soc_toolkit.phishing.urls.parse import parse_url

from helpers import REPO_ROOT

DOC_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.net", "example.org")
RESERVED_TLDS = ("test", "example", "invalid", "localhost")  # RFC 2606
PHISHING_SAMPLES = REPO_ROOT / "samples" / "phishing"

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache", "private"}
TEXT_SUFFIXES = {
    ".py", ".md", ".log", ".toml", ".txt", ".json", ".csv", ".eml", ".yml", ".yaml",
    ".cfg", ".ini", ".example", ".gitignore", ".gitattributes",
}  # fmt: skip
TEXT_NAMES = {"LICENSE"}

IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)")
IPV6_CANDIDATE_RE = re.compile(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")
EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
EML_HOST_RES = [
    re.compile(r"(?i)\b(?:https?|ftp)://(?:[^/\s@\"'<>]*@)?([^/\s\"'<>:?#]+)"),
    re.compile(r"(?i)\bwww\.[^/\s\"'<>:?#]+"),
    re.compile(
        r"(?i)\b(?:from|by|helo=|header\.d=|header\.from=|smtp\.mailfrom=)\s*([a-z0-9.-]+\.[a-z]{2,})"
    ),
]


def is_reserved_domain(domain: str) -> bool:
    domain = domain.lower().rstrip(".")
    if any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
        return True
    return domain.rsplit(".", 1)[-1] in RESERVED_TLDS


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
        if is_documentation_ip(domain) is not None:
            continue  # "algo@203.0.113.9": o IP já foi checado acima
        if not is_reserved_domain(domain):
            problems.append(f"{rel}: e-mail fora dos domínios reservados: {match.group()}")
    return problems


def eml_text(path: Path) -> str:
    """Cabeçalhos e corpo decodificado (base64, quoted-printable) de um .eml."""
    message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    chunks = [f"{key}: {value}" for key, value in message.raw_items()]
    for part in message.walk():
        if part.is_multipart():
            continue
        chunks += [f"{key}: {value}" for key, value in part.raw_items()]
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            chunks.append(payload.decode("utf-8", errors="replace"))
    return "\n".join(chunks)


def eml_host_violations(path: Path, root: Path = REPO_ROOT) -> list[str]:
    text = eml_text(path)
    rel = path.relative_to(root)
    problems = []
    for regex in EML_HOST_RES:
        for match in regex.finditer(text):
            host = (match.group(1) if regex.groups else match.group()).lower().rstrip(".")
            parsed = parse_url("http://" + host)
            if parsed is not None and parsed.ip is not None:
                if is_documentation_ip(parsed.ip) is False:
                    problems.append(f"{rel}: IP fora dos blocos de documentação: {host}")
            elif not is_reserved_domain(host):
                problems.append(f"{rel}: host fora dos domínios reservados: {host}")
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
        "ok: 203.0.113.5 2001:db8::1 ::ffff:198.51.100.1 analista@example.com\n"
        "ok: 127.0.0.1 ::1 0.0.0.0 golpe@outro.test\n",
        encoding="utf-8",
    )
    problems = find_violations(bad, root=tmp_path)
    assert len(problems) == 3, problems


def test_eml_checker_sees_hosts_inside_base64(tmp_path: Path) -> None:
    real_host = ".".join(["login", "algumbanco", "com", "br"])  # montado em pedaços
    body = base64.b64encode(f'<a href="https://{real_host}/x">ok</a>'.encode()).decode()
    eml = tmp_path / "x.eml"
    eml.write_text(
        "From: a@example.com\nSubject: t\nMIME-Version: 1.0\n"
        "Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: base64\n\n"
        + body
        + "\n",
        encoding="utf-8",
    )
    problems = eml_host_violations(eml, root=tmp_path)
    assert problems == [f"x.eml: host fora dos domínios reservados: {real_host}"]


def test_phishing_samples_use_only_reserved_hosts() -> None:
    samples = sorted(PHISHING_SAMPLES.glob("*.eml"))
    assert samples, "nenhuma amostra de e-mail encontrada"
    problems = [p for path in samples for p in eml_host_violations(path)]
    assert problems == [], "\n".join(problems)


def test_repository_contains_only_fictional_data() -> None:
    problems = [p for path in project_text_files() for p in find_violations(path)]
    assert problems == [], "\n".join(problems)
