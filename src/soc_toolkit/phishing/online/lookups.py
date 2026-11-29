"""Orquestra as consultas do ``--online`` e transforma resultados em motivos.

Ordem de prioridade, porque o plano gratuito do VirusTotal permite poucas
consultas por minuto: **anexos** primeiro (o hash é o sinal mais decisivo),
depois os **hosts dos links**, depois os **domínios do remetente**. Cada
serviço faz no máximo ``max_lookups`` consultas por e-mail; o resto aparece
como "pulado" no relatório.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from soc_toolkit.phishing.online.http import Transport, urllib_transport
from soc_toolkit.phishing.online.providers import (
    Lookup,
    LookupStatus,
    Rdap,
    URLhaus,
    VirusTotal,
)
from soc_toolkit.phishing.scoring import Category, Reason
from soc_toolkit.phishing.urls.defang import defang_host

DEFAULT_MAX_LOOKUPS = 4
NEW_DOMAIN_DAYS = 30
VT_KEY_ENV = "VIRUSTOTAL_API_KEY"
URLHAUS_KEY_ENV = "URLHAUS_AUTH_KEY"


@dataclass(frozen=True, slots=True)
class Target:
    value: str  # domínio, IP ou SHA-256
    kind: str  # "domain", "ip" ou "file"
    origin: str  # "anexo", "link", "remetente"


@dataclass(slots=True)
class OnlineResult:
    lookups: list[Lookup] = field(default_factory=list)
    reasons: list[Reason] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "lookups": [lookup.to_dict() for lookup in self.lookups],
            "notes": self.notes,
        }


def _shown(target: Target) -> str:
    return target.value if target.kind == "file" else defang_host(target.value)


def _new_domain_note(
    registered: datetime, email_date: datetime | None, now: datetime
) -> str | None:
    """Texto da evidência se o domínio é "novo"; ``None`` se não é.

    Duas contas, e basta uma dar menos de ``NEW_DOMAIN_DAYS``:

    * idade **hoje** (momento da análise): não depende de nada do e-mail;
    * idade **na data do e-mail**: serve para analisar um e-mail antigo,
      quando o domínio já "envelheceu".

    A data do e-mail (cabeçalho ``Date``) é escrita pelo remetente. Por isso
    ela só pode *acrescentar* suspeita, nunca tirar: uma data no futuro é
    ignorada, e uma data anterior ao registro do domínio não esconde que ele
    é novo hoje.
    """
    limit = timedelta(days=NEW_DOMAIN_DAYS)
    age_now = now - registered
    if timedelta(days=-1) <= age_now < limit:  # -1 dia: tolera relógio adiantado
        return f"{max(age_now.days, 0)} dia(s) antes desta análise"
    if email_date is not None and email_date <= now:
        age_then = email_date - registered
        if timedelta(0) <= age_then < limit:
            return f"{age_then.days} dia(s) antes do e-mail"
    return None


def _reasons_for(
    lookup: Lookup, target: Target, email_date: datetime | None, now: datetime
) -> list[Reason]:
    where = f"{target.origin} {_shown(target)}"
    if lookup.status is LookupStatus.MALICIOUS:
        return [
            Reason(
                "online_malicious",
                Category.ONLINE,
                "serviço de reputação aponta como malicioso",
                f"{lookup.provider}: {where}: {lookup.detail}",
            )
        ]
    if lookup.status is LookupStatus.LISTED:
        return [
            Reason(
                "online_listed_urlhaus",
                Category.ONLINE,
                "presente na lista de distribuição de malware do URLhaus",
                f"{where}: {lookup.detail}",
            )
        ]
    registered = lookup.data.get("registered") if lookup.provider == Rdap.name else None
    if isinstance(registered, str):
        note = _new_domain_note(datetime.fromisoformat(registered), email_date, now)
        if note is not None:
            return [
                Reason(
                    "online_new_domain",
                    Category.ONLINE,
                    f"domínio registrado há menos de {NEW_DOMAIN_DAYS} dias",
                    f"{where}: {lookup.detail} ({note})",
                )
            ]
    return []


def run_lookups(
    targets: list[Target],
    *,
    vt_key: str | None,
    urlhaus_key: str | None,
    reference: datetime | None = None,
    max_lookups: int = DEFAULT_MAX_LOOKUPS,
    transport: Transport = urllib_transport,
    now: datetime | None = None,
) -> OnlineResult:
    """Consulta cada alvo nos serviços disponíveis, respeitando o limite.

    ``reference`` é a data do e-mail e ``now`` o momento da análise (os
    testes fixam um valor). As duas entram na idade do domínio: veja
    :func:`_new_domain_note`.
    """
    result = OnlineResult()
    now = now or datetime.now(UTC)
    # Mesmo domínio vindo do link e do remetente: uma consulta só (vale a 1ª origem).
    unique: list[Target] = []
    seen: set[tuple[str, str]] = set()
    for target in targets:
        if (target.value, target.kind) not in seen:
            seen.add((target.value, target.kind))
            unique.append(target)

    every_kind = {"domain", "ip", "file"}
    providers: list[tuple[VirusTotal | URLhaus | Rdap, set[str]]] = []
    if vt_key:
        providers.append((VirusTotal(vt_key, transport), every_kind))
    else:
        result.notes.append(f"VirusTotal pulado: defina {VT_KEY_ENV} (ambiente ou .env)")
    if urlhaus_key:
        providers.append((URLhaus(urlhaus_key, transport), every_kind))
    else:
        result.notes.append(f"URLhaus pulado: defina {URLHAUS_KEY_ENV} (ambiente ou .env)")
    providers.append((Rdap(transport), {"domain"}))

    for provider, kinds in providers:
        used = 0
        skipped = 0
        for target in unique:
            if target.kind not in kinds:
                continue
            if used >= max_lookups:
                skipped += 1
                continue
            used += 1
            lookup = provider.lookup(target.value, target.kind)
            result.lookups.append(lookup)
            result.reasons += _reasons_for(lookup, target, reference, now)
        if skipped:
            result.notes.append(
                f"{provider.name}: {skipped} consulta(s) não feita(s) "
                f"(limite de {max_lookups} por e-mail; ajuste com --max-lookups)"
            )
    return result
