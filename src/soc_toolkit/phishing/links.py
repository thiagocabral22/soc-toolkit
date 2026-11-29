"""Extração de links do corpo do e-mail, sem renderizar nada.

* **HTML**: ``<a href>``, ``<area href>`` e ``<form action>``, lidos com o
  ``html.parser`` da biblioteca padrão. Nada é baixado (imagens, CSS e
  scripts são ignorados) e nada é executado.
* **Texto puro**: URLs soltas (``https://...`` ou ``www....``).

O sinal mais forte aqui é o **texto do link diferente do destino**: o e-mail
mostra ``https://www.banco.example/seguranca`` e o ``href`` leva para
outro lugar. O usuário confere o texto, não o destino.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email.message import Message
from html.parser import HTMLParser

from soc_toolkit.common import mitre
from soc_toolkit.common.output import safe_text
from soc_toolkit.phishing.message import text_of, walk_parts
from soc_toolkit.phishing.scoring import Category, Reason
from soc_toolkit.phishing.urls.defang import defang_url
from soc_toolkit.phishing.urls.heuristics import UrlContext, analyze_url
from soc_toolkit.phishing.urls.parse import ParsedUrl, parse_url, registrable_domain

MAX_LINKS = 500  # um e-mail com milhares de links não trava a análise
MAX_TEXT = 200  # caracteres do texto do link guardados
_TEXT_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'()\[\]{}]+")
_TRAILING = ".,;:!?)]}>'\""
# Texto de link que "parece" um endereço: só host, ou URL completa, sem espaços.
_HOSTLIKE_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^\s/@]+@)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d+)?(?:[/?#]\S*)?$",
    re.IGNORECASE,
)


@dataclass(slots=True)
class Link:
    url: str
    text: str  # texto visível do link ("" para URL solta ou form)
    source: str  # "html", "texto" ou "form"
    parsed: ParsedUrl | None
    reasons: list[Reason] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "defanged": defang_url(self.url),
            "text": self.text,
            "source": self.source,
            "host": self.parsed.host if self.parsed else "",
            "registrable_domain": self.parsed.registrable_domain if self.parsed else "",
            "reasons": [r.code for r in self.reasons],
        }


class _LinkCollector(HTMLParser):
    """Coleta (href, texto visível) de cada ``<a>`` e o ``action`` de cada ``<form>``."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str, str]] = []  # (url, texto, origem)
        self.outside_text: list[str] = []  # texto fora de <a>, para achar URLs soltas
        self._href: str | None = None
        self._text: list[str] = []
        self._skip_depth = 0  # dentro de <script>/<style>: não é texto visível

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): (value or "") for name, value in attrs}
        if tag in {"script", "style"}:
            self._skip_depth += 1
        elif tag == "a":
            self._close_anchor()
            self._href = values.get("href", "").strip()
            self._text = []
        elif tag == "area" and values.get("href"):
            self.links.append((values["href"].strip(), values.get("alt", ""), "html"))
        elif tag == "form":
            self.links.append((values.get("action", "").strip(), "", "form"))

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self._skip_depth:
            self._skip_depth -= 1
        elif tag == "a":
            self._close_anchor()

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._href is not None:
            self._text.append(data)
        else:
            self.outside_text.append(data)

    def close(self) -> None:
        super().close()
        self._close_anchor()  # <a> sem </a> no fim do documento

    def _close_anchor(self) -> None:
        if self._href is not None:
            text = " ".join("".join(self._text).split())
            self.links.append((self._href, text[:MAX_TEXT], "html"))
        self._href = None
        self._text = []


def urls_in_text(text: str) -> list[str]:
    return [match.group().rstrip(_TRAILING) for match in _TEXT_URL_RE.finditer(text)]


def text_host(text: str) -> str | None:
    """Host que o texto do link aparenta ser, ou ``None`` se não parecer endereço."""
    match = _HOSTLIKE_RE.match(text.strip())
    return match.group(1).lower().rstrip(".") if match else None


def collect_links(message: Message) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Todos os (url, texto, origem) do corpo, e problemas de leitura encontrados."""
    found: list[tuple[str, str, str]] = []
    problems: list[str] = []
    for part in walk_parts(message):
        if part.is_multipart() or part.get_content_maintype() != "text":
            continue
        if (part.get_content_disposition() or "") == "attachment":
            continue  # anexo .html é tratado como anexo, não como corpo
        content = text_of(part)
        if part.get_content_subtype() == "html":
            collector = _LinkCollector()
            try:
                collector.feed(content)
                collector.close()
            except Exception as exc:  # HTML hostil não derruba a análise
                problems.append(f"HTML ilegível: {type(exc).__name__}")
            found += collector.links
            # URLs escritas como texto visível, fora de <a>. O texto DENTRO de um
            # <a> não entra aqui: ele é comparado com o destino (link_text_mismatch).
            outside = " ".join(collector.outside_text)
            found += [(url, "", "texto") for url in urls_in_text(outside)]
        else:
            found += [(url, "", "texto") for url in urls_in_text(content)]
    return found, problems


def analyze_links(message: Message, ctx: UrlContext) -> tuple[list[Link], list[str]]:
    raw_links, problems = collect_links(message)
    # Links de HTML primeiro: a mesma URL solta na parte de texto vira repetição.
    raw_links.sort(key=lambda item: item[2] == "texto")
    links: list[Link] = []
    seen: set[tuple[str, str]] = set()
    for url, text, source in raw_links:
        if not url or url.startswith(("#", "mailto:", "cid:", "tel:")):
            continue
        key = (url, text)
        if key in seen:
            continue
        seen.add(key)
        if any(link.url == url and source == "texto" for link in links):
            continue  # URL solta repetida de um <a> já visto
        if len(links) >= MAX_LINKS:
            problems.append(f"mais de {MAX_LINKS} links: os excedentes não foram analisados")
            break
        parsed = parse_url(url)
        link = Link(url=url, text=text, source=source, parsed=parsed)
        if parsed is not None:
            link.reasons = analyze_url(parsed, ctx)
            link.reasons += _mismatch_reasons(link, parsed)
            if source == "form" and parsed.is_web:
                link.reasons.append(
                    Reason(
                        "html_form",
                        Category.LINK,
                        "formulário no corpo do e-mail envia dados para um servidor",
                        defang_url(url),
                        (mitre.PHISHING_LINK,),
                    )
                )
        links.append(link)
    return links, problems


def _mismatch_reasons(link: Link, parsed: ParsedUrl) -> list[Reason]:
    if link.source != "html" or not link.text or not parsed.host:
        return []
    shown_host = text_host(link.text)
    if shown_host is None:
        return []
    real = parsed.registrable_domain or parsed.host
    if registrable_domain(shown_host) == real:
        return []
    # O texto também é um endereço (é esse o ponto): sai desarmado.
    text = safe_text(link.text[:80])
    shown_text = defang_url(text) if "://" in text else text.replace(".", "[.]")
    return [
        Reason(
            "link_text_mismatch",
            Category.LINK,
            "texto do link mostra um endereço, mas o link leva para outro",
            f'texto "{shown_text}" leva a {defang_url(link.url)}',
            (mitre.PHISHING_LINK,),
        )
    ]
