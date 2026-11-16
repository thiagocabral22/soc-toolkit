"""URLs e endereços "desarmados": ``hxxps://site[.]com/x`` e ``alguem[@]site[.]com``.

Relatórios de incidente são colados em chamados, chats e e-mails, que
transformam URL em link clicável. Desarmar evita que alguém (ou um
pré-visualizador automático) acesse o endereço malicioso sem querer. É a
convenção usada em relatórios de inteligência de ameaças.

Só o host é desarmado (os pontos do caminho continuam), para a URL
continuar legível. Toda saída em texto da ferramenta passa por aqui.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"']+|\bwww\.[^\s<>\"']+")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def defang_host(host: str) -> str:
    return host.replace(".", "[.]")


def defang_url(url: str) -> str:
    """``https://login.site.com/a.php`` -> ``hxxps://login[.]site[.]com/a.php``."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.replace(".", "[.]").replace("://", "[://]")
    if not parts.netloc:
        # "www.site.com/x" sem esquema, ou algo que não é URL: desarma tudo.
        return url.replace(".", "[.]")
    scheme = _SCHEMES.get(parts.scheme.lower(), parts.scheme)
    netloc = parts.netloc.replace(".", "[.]").replace("@", "[@]")
    rest = url[url.index(parts.netloc) + len(parts.netloc) :]
    return f"{scheme}://{netloc}{rest}"


def defang_email(address: str) -> str:
    local, at, domain = address.rpartition("@")
    if not at:
        return defang_host(address)
    return f"{local}[@]{defang_host(domain)}"


def defang_text(text: str) -> str:
    """Desarma as URLs e os e-mails que aparecerem num texto livre (ex.: assunto)."""
    text = _URL_RE.sub(lambda m: defang_url(m.group()), text)
    return _EMAIL_RE.sub(lambda m: defang_email(m.group()), text)
