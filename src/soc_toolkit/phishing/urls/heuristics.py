"""Heurísticas offline sobre uma URL ou um domínio.

Nenhuma função aqui acessa a rede: tudo sai do próprio texto da URL. Cada
heurística vira um ``Reason`` com motivo e evidência desarmada. O peso de
cada código está em ``scoring.WEIGHTS``.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from pathlib import Path

from soc_toolkit.common import mitre
from soc_toolkit.phishing.scoring import Category, Reason
from soc_toolkit.phishing.urls.brands import (
    Brand,
    MatchKind,
    load_brands,
    load_word_list,
    match_host,
)
from soc_toolkit.phishing.urls.defang import defang_host, defang_url
from soc_toolkit.phishing.urls.parse import ParsedUrl, registrable_domain

STANDARD_PORTS = frozenset({80, 443})
MANY_SUBDOMAINS = 3  # sem contar "www"

_LINK = (mitre.PHISHING_LINK,)
_IMPERSONATION_LINK = (mitre.IMPERSONATION, mitre.PHISHING_LINK)


@dataclass(frozen=True, slots=True)
class UrlContext:
    """Listas usadas pelas heurísticas. Carregadas uma vez por execução."""

    brands: tuple[Brand, ...]
    shorteners: frozenset[str]
    suspicious_tlds: frozenset[str]

    @classmethod
    def load(cls, extra_brands: Path | None = None) -> UrlContext:
        return cls(
            brands=load_brands(extra_brands),
            shorteners=load_word_list("shorteners.txt"),
            suspicious_tlds=load_word_list("suspicious_tlds.txt"),
        )


def scripts_of(text: str) -> list[str]:
    """Alfabetos usados nas letras de um texto: ``["CYRILLIC", "LATIN"]``."""
    found = set()
    for ch in text:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            found.add(name.split(" ")[0] if name else "UNKNOWN")
    return sorted(found)


def brand_reasons(
    host: str,
    registrable: str,
    ctx: UrlContext,
    *,
    sender: bool,
    where: str,
    unicode_host: str = "",
) -> list[Reason]:
    """Uso de marca num host: imitação ou nome exato fora do domínio oficial.

    ``sender=True`` para o domínio do remetente (códigos ``sender_*``);
    ``where`` entra na evidência ("remetente", "Reply-To", a URL...).
    ``unicode_host`` é o host com o punycode decodificado: a imitação por
    homógrafo (letra cirílica no lugar da latina) só aparece nessa forma.
    """
    matches = {m.brand.name: m for m in match_host(host, registrable, ctx.brands)}
    if unicode_host and unicode_host != host:
        decoded = match_host(unicode_host, registrable_domain(unicode_host), ctx.brands)
        for m in decoded:  # a forma decodificada é a que o usuário vê: ela manda
            matches[m.brand.name] = m
    reasons = []
    for match in matches.values():
        brand = match.brand
        shown = defang_host(host)
        if match.kind is MatchKind.LOOKALIKE:
            code = "sender_lookalike" if sender else "url_lookalike"
            message = "domínio imita uma marca conhecida"
            evidence = f"{where}: {shown} imita {brand.name} ({defang_host(brand.main_domain)})"
        else:
            code = "sender_brand_in_domain" if sender else "url_brand_in_domain"
            message = "nome de marca usado fora do domínio oficial"
            evidence = (
                f"{where}: {shown} usa '{match.label}' ({brand.name}), mas quem controla o "
                f"endereço é {defang_host(registrable or host)}"
            )
        techniques = (mitre.IMPERSONATION,) if sender else _IMPERSONATION_LINK
        category = Category.HEADER if sender else Category.LINK
        reasons.append(Reason(code, category, message, evidence, techniques))
    return reasons


def analyze_url(url: ParsedUrl, ctx: UrlContext) -> list[Reason]:
    """Todas as heurísticas de URL. A URL nunca é acessada."""
    shown = defang_url(url.raw)
    if url.scheme in {"javascript", "data", "vbscript"}:
        return [
            Reason(
                "link_script_scheme",
                Category.LINK,
                "link executa código ou embute conteúdo em vez de levar a um site",
                f"{url.scheme}: {shown[:80]}",
                _LINK,
            )
        ]

    reasons: list[Reason] = []
    if url.ip is not None:
        if url.ip_obfuscated:
            reasons.append(
                Reason(
                    "url_numeric_ip",
                    Category.LINK,
                    "IP escrito numa notação ofuscada (decimal, hexadecimal ou octal)",
                    f"{shown} é o IP {defang_host(url.ip)}",
                    _LINK,
                )
            )
        else:
            reasons.append(Reason("url_ip", Category.LINK, "IP no lugar do domínio", shown, _LINK))
    if url.has_userinfo:
        reasons.append(
            Reason(
                "url_userinfo",
                Category.LINK,
                "URL com 'algo@' antes do host: o navegador ignora o que vem antes do @",
                shown,
                _LINK,
            )
        )
    if url.port is not None and url.port not in STANDARD_PORTS:
        reasons.append(
            Reason("url_nonstandard_port", Category.LINK, "porta fora do padrão web", shown, _LINK)
        )
    if url.ip is not None:
        return reasons  # as heurísticas abaixo são sobre nomes de domínio

    if any(label.startswith("xn--") for label in url.host.split(".")):
        scripts = scripts_of(url.unicode_host)
        mixed = " (mistura de alfabetos: " + ", ".join(scripts) + ")" if len(scripts) > 1 else ""
        reasons.append(
            Reason(
                "url_punycode",
                Category.LINK,
                "domínio internacionalizado (punycode), que pode imitar letras latinas",
                f"{defang_host(url.host)}{mixed}",
                _LINK,
            )
        )
    reasons += brand_reasons(
        url.host,
        url.registrable_domain,
        ctx,
        sender=False,
        where=shown,
        unicode_host=url.unicode_host,
    )

    subdomains = [label for label in url.subdomain_labels if label != "www"]
    if len(subdomains) >= MANY_SUBDOMAINS:
        reasons.append(
            Reason(
                "url_many_subdomains",
                Category.LINK,
                f"{MANY_SUBDOMAINS} ou mais subdomínios, um jeito de esconder o domínio real",
                f"{defang_host(url.host)} (domínio real: {defang_host(url.registrable_domain)})",
                _LINK,
            )
        )
    if url.registrable_domain in ctx.shorteners:
        reasons.append(
            Reason(
                "url_shortener",
                Category.LINK,
                "encurtador de URL esconde o destino real",
                shown,
                _LINK,
            )
        )
    tld = url.host.rsplit(".", 1)[-1]
    if tld in ctx.suspicious_tlds:
        reasons.append(
            Reason(
                "url_suspicious_tld",
                Category.LINK,
                "TLD com muito abuso em relatórios públicos (não prova nada sozinho)",
                f".{tld} em {defang_host(url.host)}",
                _LINK,
            )
        )
    return reasons
