"""URLs e endereços "desarmados": ``hxxps://site[.]com/x`` e ``alguem[@]site[.]com``.

Relatórios de incidente são colados em chamados, chats e e-mails, que
transformam URL em link clicável. Desarmar evita que alguém (ou um
pré-visualizador automático) acesse o endereço malicioso sem querer. É a
convenção usada em relatórios de inteligência de ameaças.

Só o host é desarmado (os pontos do caminho continuam), para a URL
continuar legível. A exceção é uma URL embutida no caminho ou nos parâmetros
(``https://site.com/ir?para=https://outro.com``, o redirecionador aberto que
o phishing adora): ela também é desarmada, senão continuaria clicável.
Toda saída em texto da ferramenta passa por aqui.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from soc_toolkit.phishing.urls.parse import clean_url

_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"']+|\bwww\.[^\s<>\"']+")
# O "(?<!...)" obriga o endereço a começar no início de uma sequência de
# caracteres válidos. Sem ele, num texto longo sem "@" a regex tentaria de
# novo a partir de cada posição (tempo quadrático): um assunto de 1 MB,
# escrito pelo atacante, travaria a análise por vários minutos.
_EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# URL dentro de outra URL: esquema e host (até a próxima "/", "?" ou "#").
_EMBEDDED_RE = re.compile(r"(?i)\b(https?|ftp)://([^/?#\s<>\"']*)")


def defang_host(host: str) -> str:
    return host.replace(".", "[.]")


def _defang_all(text: str) -> str:
    """Plano B, para o que não dá para separar em partes: desarma tudo."""
    return text.replace(".", "[.]").replace("://", "[://]")


def _defang_embedded(match: re.Match[str]) -> str:
    scheme = _SCHEMES[match.group(1).lower()]
    return f"{scheme}://{match.group(2).replace('.', '[.]').replace('@', '[@]')}"


def defang_url(url: str) -> str:
    """``https://login.site.com/a.php`` -> ``hxxps://login[.]site[.]com/a.php``.

    Nunca levanta exceção: a URL vem do e-mail, e um ``href`` com tab ou
    quebra de linha no meio (que o navegador ignora) não pode derrubar o
    relatório.
    """
    cleaned = clean_url(url)  # a URL como o navegador a enxerga
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return _defang_all(cleaned)
    if not parts.netloc:
        # "www.site.com/x" sem esquema, ou algo que não é URL: desarma tudo.
        return cleaned.replace(".", "[.]")
    start = cleaned.find(parts.netloc)
    if start < 0:  # o urlsplit normalizou algo que não previmos
        return _defang_all(cleaned)
    scheme = _SCHEMES.get(parts.scheme.lower(), parts.scheme)
    netloc = parts.netloc.replace(".", "[.]").replace("@", "[@]")
    rest = _EMBEDDED_RE.sub(_defang_embedded, cleaned[start + len(parts.netloc) :])
    return f"{scheme}://{netloc}{rest}" if scheme else f"//{netloc}{rest}"


def defang_email(address: str) -> str:
    local, at, domain = address.rpartition("@")
    if not at:
        return defang_host(address)
    return f"{local}[@]{defang_host(domain)}"


def defang_text(text: str) -> str:
    """Desarma as URLs e os e-mails que aparecerem num texto livre (ex.: assunto)."""
    text = _URL_RE.sub(lambda m: defang_url(m.group()), text)
    return _EMAIL_RE.sub(lambda m: defang_email(m.group()), text)
