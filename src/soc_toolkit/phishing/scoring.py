"""Pontuação de risco: cada sinal é um ``Reason`` com peso e motivo.

Como a nota é calculada:

1. Cada analisador (cabeçalhos, autenticação, anexos, links, consultas
   online) devolve uma lista de ``Reason``: código, peso, motivo em
   português, técnica do ATT&CK e a evidência que gerou o sinal.
2. Sinais com o **mesmo código contam uma vez só**, com o maior peso entre
   eles. Um e-mail com 30 links para o mesmo IP não pode somar 30 vezes o
   mesmo indício; as 30 evidências aparecem juntas no motivo.
3. A nota é a soma dos pesos, limitada a 100.
4. Nível: **baixo** abaixo de 30, **médio** de 30 a 59, **alto** de 60 para
   cima.

Os pesos estão todos em ``WEIGHTS``, num lugar só, para que dê para
explicar e ajustar cada um. Eles são uma escolha de projeto, não uma
estatística: refletem o quanto cada sinal costuma separar phishing de
e-mail legítimo, e estão justificados em ``docs/phishing.md``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from soc_toolkit.common.mitre import Technique

MAX_SCORE = 100
MEDIUM_FROM = 30
HIGH_FROM = 60
MAX_EVIDENCE = 10  # por motivo; o JSON traz a contagem total

WEIGHTS: dict[str, int] = {
    # cabeçalhos
    "from_missing": 10,
    "reply_to_mismatch": 15,
    "return_path_mismatch": 5,
    "display_name_brand": 25,
    "display_name_address": 20,
    "sender_lookalike": 35,
    "sender_brand_in_domain": 30,
    # autenticação
    "spf_fail": 15,
    "spf_softfail": 8,
    "dkim_fail": 10,
    "dmarc_fail": 25,
    "received_out_of_order": 5,
    # anexos
    "attachment_dangerous": 30,
    "attachment_disk_image": 30,
    "attachment_macro": 20,
    "attachment_html": 20,
    "attachment_archive": 5,
    "attachment_double_extension": 30,
    "attachment_rtlo": 35,
    "attachment_type_mismatch": 30,
    # links e URLs
    "link_text_mismatch": 25,
    "link_script_scheme": 20,
    "html_form": 15,
    "url_lookalike": 35,
    "url_brand_in_domain": 30,
    "url_numeric_ip": 35,
    "url_ip": 25,
    "url_userinfo": 25,
    "url_punycode": 20,
    "url_many_subdomains": 10,
    "url_shortener": 10,
    "url_suspicious_tld": 10,
    "url_nonstandard_port": 5,
    # consultas online (--online)
    "online_malicious": 40,
    "online_listed_urlhaus": 40,
    "online_new_domain": 25,
}


class Category(StrEnum):
    HEADER = "cabeçalho"
    AUTH = "autenticação"
    ATTACHMENT = "anexo"
    LINK = "link"
    ONLINE = "online"


class RiskLevel(StrEnum):
    LOW = "baixo"
    MEDIUM = "médio"
    HIGH = "alto"

    @property
    def label(self) -> str:
        return self.value.upper()


@dataclass(frozen=True, slots=True)
class Reason:
    """Um sinal encontrado por um analisador.

    ``message`` descreve o tipo de sinal ("domínio imita uma marca
    conhecida") e ``evidence`` diz onde ("paypa1[.]test imita PayPal"). A
    evidência já vem desarmada, porque vai direto para o relatório.
    """

    code: str
    category: Category
    message: str
    evidence: str = ""
    techniques: tuple[Technique, ...] = ()

    @property
    def weight(self) -> int:
        return WEIGHTS[self.code]


@dataclass(slots=True)
class Finding:
    """Motivos de um mesmo código, agrupados para o relatório."""

    code: str
    weight: int
    category: Category
    message: str
    techniques: tuple[Technique, ...]
    evidence: list[str] = field(default_factory=list)
    occurrences: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "weight": self.weight,
            "category": self.category.value,
            "message": self.message,
            "evidence": self.evidence,
            "occurrences": self.occurrences,
            "mitre_attack": [t.to_dict() for t in self.techniques],
        }


@dataclass(slots=True)
class Assessment:
    score: int
    level: RiskLevel
    findings: list[Finding]

    @property
    def techniques(self) -> list[Technique]:
        seen: dict[str, Technique] = {}
        for finding in self.findings:
            for technique in finding.techniques:
                seen.setdefault(technique.id, technique)
        return sorted(seen.values(), key=lambda t: t.id)


def level_for(score: int) -> RiskLevel:
    if score >= HIGH_FROM:
        return RiskLevel.HIGH
    if score >= MEDIUM_FROM:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def assess(reasons: Iterable[Reason]) -> Assessment:
    """Agrupa os motivos por código, soma uma vez cada código e classifica."""
    by_code: dict[str, Finding] = {}
    for reason in reasons:
        finding = by_code.get(reason.code)
        if finding is None:
            finding = by_code[reason.code] = Finding(
                code=reason.code,
                weight=reason.weight,
                category=reason.category,
                message=reason.message,
                techniques=reason.techniques,
            )
        finding.occurrences += 1
        new_evidence = reason.evidence and reason.evidence not in finding.evidence
        if new_evidence and len(finding.evidence) < MAX_EVIDENCE:
            finding.evidence.append(reason.evidence)
        for technique in reason.techniques:
            if technique not in finding.techniques:
                finding.techniques = (*finding.techniques, technique)

    findings = sorted(by_code.values(), key=lambda f: (-f.weight, f.code))
    score = min(MAX_SCORE, sum(f.weight for f in findings))
    return Assessment(score=score, level=level_for(score), findings=findings)
