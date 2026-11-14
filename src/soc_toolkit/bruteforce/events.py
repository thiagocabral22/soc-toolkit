"""Formato comum de evento de autenticação.

Todo parser (auth.log do Linux, eventos 4625/4624 do Windows, no futuro
alertas do Wazuh) converte sua entrada em ``AuthEvent``. Os detectores só
conhecem este tipo, então dá para adicionar uma fonte nova sem mexer em
nenhuma regra de detecção.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class Outcome(StrEnum):
    FAILURE = "failure"
    SUCCESS = "success"


@dataclass(frozen=True, slots=True)
class AuthEvent:
    timestamp: datetime  # sempre com fuso (aware)
    ip: str  # já normalizado: forma canônica do ipaddress
    user: str
    outcome: Outcome
    source: str  # ex.: "sshd"
    line_no: int  # linha no arquivo de origem, usada como evidência
    method: str = ""  # ex.: "password", "publickey"


@dataclass(slots=True)
class ParseStats:
    """Contadores do parse, exibidos no resumo da saída."""

    lines: int = 0
    events: int = 0
    irrelevant: int = 0  # linhas válidas que não são de autenticação (cron, sudo...)
    malformed: int = 0  # linhas que parecem relevantes, mas não puderam ser lidas
    malformed_examples: list[int] = field(default_factory=list)  # primeiras N linhas

    MAX_EXAMPLES = 20

    def add_malformed(self, line_no: int) -> None:
        self.malformed += 1
        if len(self.malformed_examples) < self.MAX_EXAMPLES:
            self.malformed_examples.append(line_no)

    def to_dict(self) -> dict[str, object]:
        return {
            "lines": self.lines,
            "events": self.events,
            "irrelevant": self.irrelevant,
            "malformed": self.malformed,
            "malformed_examples": self.malformed_examples,
        }
