"""O que a ferramenta reporta: tipos de achado, severidade e o ``Finding``."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from enum import StrEnum

from soc_toolkit.common.mitre import Technique


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Número para ordenar (maior = mais grave)."""
        return _SEVERITY_RANK[self]

    @property
    def label(self) -> str:
        return _SEVERITY_LABEL[self]


_SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
_SEVERITY_LABEL = {
    Severity.LOW: "BAIXA",
    Severity.MEDIUM: "MÉDIA",
    Severity.HIGH: "ALTA",
    Severity.CRITICAL: "CRÍTICA",
}


class FindingKind(StrEnum):
    SUCCESS_AFTER_FAILURES = "success_after_failures"
    PASSWORD_SPRAYING = "password_spraying"
    BRUTE_FORCE = "brute_force"

    @property
    def label(self) -> str:
        return _KIND_LABEL[self]


_KIND_LABEL = {
    FindingKind.SUCCESS_AFTER_FAILURES: "sucesso após falhas",
    FindingKind.PASSWORD_SPRAYING: "password spraying",
    FindingKind.BRUTE_FORCE: "força bruta",
}


@dataclass(slots=True)
class Finding:
    """Um achado sobre um IP.

    Campos de contagem:

    * ``failure_count``: em força bruta e spraying, o total de falhas do IP
      no arquivo inteiro. Em sucesso após falhas, as falhas dentro da janela
      anterior ao login aceito.
    * ``peak_window_failures``: maior número de falhas dentro de uma única
      janela. É o valor comparado com o limite.
    """

    kind: FindingKind
    ip: str
    severity: Severity
    techniques: list[Technique]
    failure_count: int
    peak_window_failures: int
    first_seen: datetime
    last_seen: datetime
    users: list[str]
    reason: str  # explicação em português, para quem lê o relatório
    evidence_lines: list[int] = field(default_factory=list)
    compromised_user: str | None = None  # só em sucesso após falhas
    user_was_targeted: bool | None = None  # o usuário que entrou estava entre os alvos?
    success_count: int = 0  # quantos logins aceitos se encaixaram na regra

    def sort_key(self) -> tuple[int, int, datetime]:
        kind_order = list(FindingKind).index(self.kind)
        return (-self.severity.rank, kind_order, self.first_seen)

    def to_dict(self, tz: tzinfo) -> dict[str, object]:
        return {
            "kind": self.kind.value,
            "severity": self.severity.value,
            "ip": self.ip,
            "failure_count": self.failure_count,
            "peak_window_failures": self.peak_window_failures,
            "first_seen": self.first_seen.astimezone(tz).isoformat(),
            "last_seen": self.last_seen.astimezone(tz).isoformat(),
            "users": self.users,
            "compromised_user": self.compromised_user,
            "user_was_targeted": self.user_was_targeted,
            "success_count": self.success_count,
            "mitre_attack": [t.to_dict() for t in self.techniques],
            "reason": self.reason,
            "evidence_lines": self.evidence_lines,
        }
