"""Catálogo mínimo de técnicas do MITRE ATT&CK usadas pelas ferramentas.

Ficam num só lugar para que IDs e nomes não sejam digitados em vários
arquivos. Um erro de digitação aqui apareceria em todos os relatórios.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Technique:
    id: str
    name: str

    @property
    def url(self) -> str:
        # T1110.003 -> https://attack.mitre.org/techniques/T1110/003/
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name, "url": self.url}


BRUTE_FORCE = Technique("T1110", "Brute Force")
PASSWORD_GUESSING = Technique("T1110.001", "Brute Force: Password Guessing")
PASSWORD_SPRAYING = Technique("T1110.003", "Brute Force: Password Spraying")
VALID_ACCOUNTS = Technique("T1078", "Valid Accounts")
