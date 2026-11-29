"""Decomposição de URLs e domínios, sem acessar a rede.

O ponto principal é o **domínio registrável**: a parte que alguém compra
num registrador. Em ``login.paypal.com.verificar.example.net`` ele é
``example.net``, e é isso que diz quem controla o endereço; o ``paypal.com``
no começo é só um subdomínio que o atacante escolheu.

Calcular isso direito exige a Public Suffix List (milhares de sufixos como
``com.br`` e ``co.uk``). Para não ter dependência externa, usamos uma lista
curta dos sufixos compostos mais comuns. Um sufixo fora dela (por exemplo
``blogspot.com``) é tratado como se o domínio registrável fossem os dois
últimos rótulos, o que está documentado como limitação.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import SplitResult, unquote, urlsplit

# Sufixos com dois rótulos: o domínio registrável tem três (exemplo.com.br).
MULTI_LABEL_SUFFIXES = frozenset({
    # Brasil (registro.br)
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br", "art.br", "blog.br",
    "eco.br", "emp.br", "ind.br", "inf.br", "jus.br", "leg.br", "mp.br", "nom.br",
    "srv.br", "tur.br", "wiki.br", "app.br", "dev.br", "log.br",
    # outros comuns em phishing contra brasileiros e em geral
    "com.ar", "com.mx", "com.co", "com.pe", "com.uy", "com.py", "com.pt",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "co.nz", "co.za", "com.cn", "com.tr", "com.ru",
})  # fmt: skip

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
# Limpeza que o navegador faz antes de interpretar uma URL (padrão WHATWG).
# Se a ferramenta não fizer igual, o atacante escreve uma URL que ela lê de
# um jeito e o navegador de outro:
#   * controles e espaços nas pontas, e tab/quebra de linha em qualquer
#     posição, são descartados;
#   * em http(s), a barra invertida vale como "/" e as barras depois de
#     "http:" podem faltar ou sobrar ("http:/site", "http:///site").
_EDGE_JUNK = "".join(chr(code) for code in range(0x21))
_REMOVED = str.maketrans("", "", "\t\r\n")
_WEB_PREFIX_RE = re.compile(r"^(https?):[/\\]*", re.IGNORECASE)
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$")


@dataclass(frozen=True, slots=True)
class ParsedUrl:
    raw: str
    scheme: str  # "http", "https", "javascript"...; "" se não houver
    host: str  # minúsculo, sem ponto final; IDN já em punycode (xn--)
    port: int | None
    path: str
    has_userinfo: bool  # "usuario@" antes do host
    ip: str | None  # forma canônica, se o host for um IP (em qualquer notação)
    ip_obfuscated: bool  # IP em notação decimal/hexadecimal/octal
    registrable_domain: str  # "" para IP ou host inválido
    subdomain_labels: tuple[str, ...] = field(default=())
    unicode_host: str = ""  # host com punycode decodificado, para exibir

    @property
    def is_web(self) -> bool:
        return self.scheme in {"http", "https"}


def split_host_port(netloc: str) -> tuple[str, int | None, bool]:
    """``user:pw@Host:8080`` -> (``host``, 8080, tem_userinfo)."""
    has_userinfo = "@" in netloc
    hostport = netloc.rpartition("@")[2]
    port: int | None = None
    if hostport.startswith("["):  # IPv6 literal: [2001:db8::1]:8443
        host, _, rest = hostport[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
        return host.lower(), port, has_userinfo
    host, sep, port_text = hostport.rpartition(":")
    if sep and port_text.isascii() and port_text.isdigit():
        port = int(port_text)
    else:
        host = hostport
    return host.lower().rstrip("."), port, has_userinfo


def parse_ipv4_like(host: str) -> str | None:
    """Lê IPv4 nas notações que o navegador aceita e devolve a forma canônica.

    ``3405803777``, ``0xCB007101``, ``0313.0.0161.1`` e ``203.0.113.1`` são o
    mesmo endereço. Phishing usa as formas estranhas justamente porque quem
    lê não reconhece um IP. Segue as regras do ``inet_aton``: de 1 a 4
    partes, cada uma em decimal, hexadecimal (``0x``) ou octal (zero à
    esquerda), e a última parte ocupa os bytes que sobram.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for part in parts:
        if not part or not part.isascii():
            return None
        text = part.lower()
        try:
            if text.startswith("0x"):
                value = int(text[2:] or "0", 16)
            elif len(text) > 1 and text.startswith("0"):
                value = int(text[1:], 8)
            else:
                value = int(text, 10)
        except ValueError:
            return None
        values.append(value)
    *head, last = values
    if any(v > 255 for v in head) or last >= 256 ** (4 - len(head)):
        return None
    number = 0
    for value in head:
        number = number * 256 + value
    number = number * 256 ** (4 - len(head)) + last
    return str(ipaddress.IPv4Address(number))


def registrable_domain(host: str) -> str:
    """``a.b.exemplo.com.br`` -> ``exemplo.com.br``; ``x.example.com`` -> ``example.com``."""
    labels = [label for label in host.lower().rstrip(".").split(".") if label]
    if len(labels) < 2:
        return host.lower()
    size = 3 if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES and len(labels) >= 3 else 2
    return ".".join(labels[-size:])


def to_ascii_host(host: str) -> str:
    """Host Unicode (``exempl<U+043E>.com`` com "o" cirílico) para punycode (``xn--...``)."""
    if host.isascii():
        return host
    labels = []
    for label in host.split("."):
        if label.isascii():
            labels.append(label)
            continue
        try:
            labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError:
            labels.append(label)  # fica como veio; vai cair em "host inválido"
    return ".".join(labels)


def to_unicode_host(host: str) -> str:
    """Decodifica rótulos ``xn--`` para exibição. Rótulo inválido fica como está."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253 or not host.isascii():
        return False
    labels = host.split(".")
    return len(labels) >= 2 and all(0 < len(lb) <= 63 and _LABEL_RE.match(lb) for lb in labels)


def parse_url(raw: str) -> ParsedUrl | None:
    """Decompõe uma URL. ``www.site.com/x`` sem esquema é tratado como http.

    Devolve ``None`` se não houver host utilizável (link relativo, ``mailto:``,
    lixo). Esquemas como ``javascript:`` voltam com ``host`` vazio, para que
    a heurística de esquema perigoso os veja.
    """
    text = clean_url(raw)
    if not text:
        return None
    if not _SCHEME_RE.match(text):
        if not text.lower().startswith("www."):
            return None
        text = "http://" + text
    try:
        parts: SplitResult = urlsplit(text)
    except ValueError:  # ex.: "http://[::1" (colchete sem fechar)
        return None
    scheme = parts.scheme.lower()
    if scheme in {"javascript", "data", "vbscript"}:
        return ParsedUrl(
            raw=raw, scheme=scheme, host="", port=None, path="", has_userinfo=False,
            ip=None, ip_obfuscated=False, registrable_domain="",
        )  # fmt: skip
    if not parts.netloc:
        return None

    host, port, has_userinfo = split_host_port(parts.netloc)
    # O navegador decodifica "%xx" no host: "%70aypa1.test" é "paypa1.test".
    host = to_ascii_host(unquote(host).lower())
    ip, obfuscated = _ip_of(host)
    if ip is None and not is_valid_hostname(host):
        return None
    domain = "" if ip is not None else registrable_domain(host)
    sub: tuple[str, ...] = ()
    if ip is None and host != domain:
        # "a.b.example.com" menos ".example.com" -> ("a", "b")
        sub = tuple(host[: -len(domain) - 1].split("."))
    return ParsedUrl(
        raw=raw,
        scheme=scheme,
        host=host,
        port=port,
        path=parts.path,
        has_userinfo=has_userinfo,
        ip=ip,
        ip_obfuscated=obfuscated,
        registrable_domain=domain,
        subdomain_labels=sub,
        unicode_host=to_unicode_host(host) if ip is None else host,
    )


def clean_url(raw: str) -> str:
    """A URL como o navegador a enxerga, antes de qualquer análise.

    Tira o lixo das pontas e os tabs/quebras de linha e, em http(s), acerta
    barras e barras invertidas. ``http://golpe.test\\@banco.example/`` abre
    ``golpe.test`` no navegador (a barra invertida encerra o host), mas uma
    leitura ao pé da letra diria que o host é ``banco.example`` e que
    ``golpe.test\\`` é só um "usuário".
    """
    text = raw.strip(_EDGE_JUNK).translate(_REMOVED)
    match = _WEB_PREFIX_RE.match(text)
    if match is None:
        return text
    rest = text[match.end() :]
    # Só até o "?" ou "#": nos parâmetros a barra invertida é um caractere comum.
    cut = min((pos for pos in (rest.find("?"), rest.find("#")) if pos >= 0), default=len(rest))
    before_query = rest[:cut].replace("\\", "/")
    return f"{match.group(1).lower()}://{before_query}{rest[cut:]}"


def _ip_of(host: str) -> tuple[str | None, bool]:
    """(IP canônico, se está numa notação ofuscada)."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped), True
        return str(addr), False
    canonical = parse_ipv4_like(host)
    if canonical is None:
        return None, False
    return canonical, True
