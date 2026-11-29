"""Junta as análises de um e-mail e calcula a nota.

Fluxo::

    .eml (bytes) -> message.py -> headers.py      \\
                                -> attachments.py  >-- Reason[] --> scoring.assess --> relatório
                                -> links.py        /
                   (--online)   -> online/lookups.py

Cada etapa só produz ``Reason``; a nota é calculada num lugar só.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from email.utils import parsedate_to_datetime

from soc_toolkit.phishing.attachments import Attachment, analyze_attachments
from soc_toolkit.phishing.headers import HeaderAnalysis, analyze_headers
from soc_toolkit.phishing.links import Link, analyze_links
from soc_toolkit.phishing.message import defects, parse_message, too_many_parts
from soc_toolkit.phishing.online.http import Transport, urllib_transport
from soc_toolkit.phishing.online.lookups import (
    DEFAULT_MAX_LOOKUPS,
    OnlineResult,
    Target,
    run_lookups,
)
from soc_toolkit.phishing.scoring import Assessment, Reason, assess
from soc_toolkit.phishing.urls.heuristics import UrlContext


@dataclass(frozen=True, slots=True)
class OnlineOptions:
    vt_key: str | None
    urlhaus_key: str | None
    max_lookups: int = DEFAULT_MAX_LOOKUPS
    transport: Transport = urllib_transport


@dataclass(slots=True)
class EmailReport:
    source: str
    headers: HeaderAnalysis
    links: list[Link]
    attachments: list[Attachment]
    assessment: Assessment
    defects: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    online: OnlineResult | None = None


def _email_date(text: str) -> datetime | None:
    try:
        value = parsedate_to_datetime(text) if text else None
    except (TypeError, ValueError, IndexError):
        return None
    return value if value is not None and value.tzinfo is not None else None


def online_targets(
    headers: HeaderAnalysis, links: list[Link], attachments: list[Attachment]
) -> list[Target]:
    """O que consultar, na ordem de prioridade. Nunca a URL completa."""
    targets = [Target(item.sha256, "file", "anexo") for item in attachments if item.size]
    for link in links:
        parsed = link.parsed
        if parsed is None or not parsed.is_web:
            continue
        if parsed.ip is not None:
            targets.append(Target(parsed.ip, "ip", "link"))
        elif parsed.registrable_domain:
            targets.append(Target(parsed.registrable_domain, "domain", "link"))
    for address in [*headers.from_addrs[:1], *headers.reply_to]:
        if address.registrable:
            targets.append(Target(address.registrable, "domain", "remetente"))
    return targets


def analyze_email(
    data: bytes,
    source: str,
    ctx: UrlContext,
    online: OnlineOptions | None = None,
) -> EmailReport:
    message = parse_message(data)
    headers = analyze_headers(message, ctx)
    attachments = analyze_attachments(message)
    links, problems = analyze_links(message, ctx)
    limit = too_many_parts(message)
    if limit is not None:
        problems.append(f"mais de {limit} partes MIME: as excedentes não foram analisadas")

    reasons: list[Reason] = [*headers.reasons]
    for item in attachments:
        reasons += item.reasons
    for link in links:
        reasons += link.reasons

    online_result: OnlineResult | None = None
    if online is not None:
        online_result = run_lookups(
            online_targets(headers, links, attachments),
            vt_key=online.vt_key,
            urlhaus_key=online.urlhaus_key,
            reference=_email_date(headers.date),
            max_lookups=online.max_lookups,
            transport=online.transport,
        )
        reasons += online_result.reasons

    return EmailReport(
        source=source,
        headers=headers,
        links=links,
        attachments=attachments,
        assessment=assess(reasons),
        defects=defects(message),
        problems=problems,
        online=online_result,
    )
