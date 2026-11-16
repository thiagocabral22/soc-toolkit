"""Regras de detecção, com janela deslizante por IP e uma única passada.

Ideia central: para cada IP guardamos só as falhas que ainda estão DENTRO
da janela (um ``deque``: entra pela direita, sai pela esquerda quando fica
velha demais). A memória cresce com o número de IPs atacantes, não com o
tamanho do log. Um auth.log de vários GB passa sem problema.

Regras (todos os números são configuráveis em ``DetectionConfig``):

1. **Sucesso após falhas** (crítica): um login aceito de um IP que teve
   ``success_after`` falhas ou mais dentro da janela anterior. É o achado mais
   importante, porque indica que o ataque pode ter funcionado.
2. **Password spraying** (alta): ``spray_users`` usuários distintos ou mais
   falhando a partir do mesmo IP dentro de uma janela.
3. **Força bruta** (média; alta se o pico chegar a 4x o limite ou se mirar
   a conta privilegiada padrão da plataforma, ``root`` ou ``Administrator``):
   ``threshold`` falhas ou mais dentro de uma janela, sem atingir o critério
   de spraying.

Se um IP se encaixa em 2 e em 3, ele vira spraying (classificação mais
específica). A regra 1 é independente: um IP pode ter um achado de spraying
E um de sucesso após falhas.

Fronteira da janela: é inclusiva. Falhas a exatamente ``window`` de distância
contam juntas (5 falhas entre 10:00:00 e 10:10:00 disparam com janela de
10 min).
"""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import islice

from soc_toolkit.bruteforce.events import AuthEvent, Outcome
from soc_toolkit.bruteforce.findings import Finding, FindingKind, Severity
from soc_toolkit.common import mitre

MAX_EVIDENCE = 10  # linhas de evidência guardadas por achado
HIGH_VOLUME_FACTOR = 4  # força bruta vira ALTA com pico >= 4x o limite
# Conta privilegiada padrão de cada plataforma, pela fonte do evento.
# "administrator" no SSH é só mais um nome que o atacante chuta, não uma
# conta privilegiada do Linux. O parser do Windows entrega minúsculas.
PRIVILEGED_USERS: dict[str, frozenset[str]] = {
    "windows-security": frozenset({"administrator", "administrador"}),
}
DEFAULT_PRIVILEGED_USERS = frozenset({"root"})  # sshd e demais fontes Unix


@dataclass(frozen=True, slots=True)
class DetectionConfig:
    window: timedelta = timedelta(minutes=10)
    threshold: int = 5  # falhas na janela -> força bruta
    spray_users: int = 5  # usuários distintos na janela -> spraying
    success_after: int = 3  # falhas na janela antes de um sucesso -> crítico

    def __post_init__(self) -> None:
        if self.window <= timedelta(0):
            raise ValueError("a janela precisa ser maior que zero")
        for name in ("threshold", "spray_users", "success_after"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} precisa ser pelo menos 1")

    def to_dict(self) -> dict[str, int]:
        return {
            "window_minutes": int(self.window.total_seconds() // 60),
            "threshold": self.threshold,
            "spray_users": self.spray_users,
            "success_after": self.success_after,
        }


@dataclass(slots=True)
class _IpState:
    """Estado de um IP durante a passada pelo log."""

    # Falhas dentro da janela atual: (timestamp, usuário, linha)
    window: deque[tuple[datetime, str, int]] = field(default_factory=deque)
    # Quantas vezes cada usuário aparece na janela. Contar usuários distintos
    # vira len(window_users), O(1), em vez de montar um set a cada evento.
    window_users: Counter[str] = field(default_factory=Counter)

    total_failures: int = 0
    first_failure: datetime | None = None
    last_failure: datetime | None = None
    users: set[str] = field(default_factory=set)
    privileged_users: set[str] = field(default_factory=set)
    peak_failures: int = 0
    peak_users: int = 0
    # Linhas da janela no momento em que o pico foi atingido (evidência).
    peak_evidence: list[int] = field(default_factory=list)

    def expire(self, now: datetime, window: timedelta) -> None:
        """Remove da esquerda as falhas que saíram da janela."""
        if self.window and self.window[-1][0] - now > window:
            # O tempo "voltou" mais que uma janela inteira (ex.: auth.log.1 e
            # auth.log concatenados na ordem errada). Sem isto, nada expiraria
            # mais e a janela cresceria sem limite. Recomeça a janela; os
            # totais e picos já registrados são mantidos.
            self.window.clear()
            self.window_users.clear()
            return
        while self.window and now - self.window[0][0] > window:
            _, user, _ = self.window.popleft()
            self.window_users[user] -= 1
            if self.window_users[user] == 0:
                del self.window_users[user]


class BruteForceDetector:
    """Recebe eventos em ordem cronológica e produz achados.

    Uso::

        detector = BruteForceDetector(DetectionConfig())
        for event in events:
            detector.feed(event)
        findings = detector.findings()
    """

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()
        self._ips: dict[str, _IpState] = {}
        # Sucesso após falhas, agregado por (ip, usuário que entrou)
        self._successes: dict[tuple[str, str], Finding] = {}

    def feed(self, event: AuthEvent) -> None:
        state = self._ips.get(event.ip)
        if state is None:
            if event.outcome is Outcome.SUCCESS:
                return  # sucesso sem nenhuma falha antes: comportamento normal
            state = self._ips[event.ip] = _IpState()

        state.expire(event.timestamp, self.config.window)
        if event.outcome is Outcome.FAILURE:
            self._on_failure(state, event)
        else:
            self._on_success(state, event)

    def _on_failure(self, state: _IpState, event: AuthEvent) -> None:
        state.window.append((event.timestamp, event.user, event.line_no))
        state.window_users[event.user] += 1
        state.total_failures += 1
        state.users.add(event.user)
        if event.user in PRIVILEGED_USERS.get(event.source, DEFAULT_PRIVILEGED_USERS):
            state.privileged_users.add(event.user)
        # min/max em vez de "primeiro/último visto": continua certo mesmo se
        # o log vier fora de ordem.
        ts = event.timestamp
        state.first_failure = ts if state.first_failure is None else min(state.first_failure, ts)
        state.last_failure = ts if state.last_failure is None else max(state.last_failure, ts)

        in_window = len(state.window)
        if in_window > state.peak_failures:
            state.peak_failures = in_window
            state.peak_evidence = _last_lines(state.window, MAX_EVIDENCE)
        state.peak_users = max(state.peak_users, len(state.window_users))

    def _on_success(self, state: _IpState, event: AuthEvent) -> None:
        failures = len(state.window)
        if failures < self.config.success_after:
            return

        key = (event.ip, event.user)
        existing = self._successes.get(key)
        if existing is not None:
            # Mesmo IP entrando de novo com o mesmo usuário: agrega.
            existing.success_count += 1
            existing.last_seen = event.timestamp
            return

        window_users = sorted(state.window_users)
        targeted = event.user in state.window_users
        evidence = _last_lines(state.window, MAX_EVIDENCE - 1)
        minutes = _minutes(self.config.window)
        if targeted:
            reason = (
                f"login aceito como '{event.user}' depois de {failures} falhas em até "
                f"{minutes} min do mesmo IP, e '{event.user}' estava entre os alvos: "
                f"a senha pode ter sido adivinhada"
            )
        else:
            reason = (
                f"login aceito como '{event.user}' depois de {failures} falhas em até "
                f"{minutes} min do mesmo IP (usuários tentados: {', '.join(window_users)})"
            )
        self._successes[key] = Finding(
            kind=FindingKind.SUCCESS_AFTER_FAILURES,
            ip=event.ip,
            severity=Severity.CRITICAL,
            techniques=[mitre.BRUTE_FORCE, mitre.VALID_ACCOUNTS],
            failure_count=failures,
            peak_window_failures=failures,
            first_seen=state.window[0][0],
            last_seen=event.timestamp,
            users=window_users,
            reason=reason,
            evidence_lines=[*evidence, event.line_no],
            compromised_user=event.user,
            user_was_targeted=targeted,
            success_count=1,
        )

    def findings(self) -> list[Finding]:
        """Achados ordenados: mais grave primeiro."""
        results: list[Finding] = list(self._successes.values())
        for ip, state in self._ips.items():
            finding = self._volume_finding(ip, state)
            if finding is not None:
                results.append(finding)
        return sorted(results, key=Finding.sort_key)

    def _volume_finding(self, ip: str, state: _IpState) -> Finding | None:
        """Força bruta ou spraying, com base nos picos de janela do IP."""
        cfg = self.config
        if state.first_failure is None or state.last_failure is None:
            return None
        minutes = _minutes(cfg.window)

        if state.peak_users >= cfg.spray_users:
            kind = FindingKind.PASSWORD_SPRAYING
            severity = Severity.HIGH
            techniques = [mitre.PASSWORD_SPRAYING]
            reason = (
                f"{state.peak_users} usuários distintos falharam em até {minutes} min "
                f"a partir do mesmo IP (limite: {cfg.spray_users})"
            )
        elif state.peak_failures >= cfg.threshold:
            kind = FindingKind.BRUTE_FORCE
            high_volume = state.peak_failures >= HIGH_VOLUME_FACTOR * cfg.threshold
            privileged = sorted(state.privileged_users)
            severity = Severity.HIGH if (high_volume or privileged) else Severity.MEDIUM
            techniques = [mitre.PASSWORD_GUESSING]
            reason = f"{state.peak_failures} falhas em até {minutes} min (limite: {cfg.threshold})"
            if privileged:
                reason += f"; alvo inclui conta privilegiada ({', '.join(privileged)})"
        else:
            return None

        return Finding(
            kind=kind,
            ip=ip,
            severity=severity,
            techniques=techniques,
            failure_count=state.total_failures,
            peak_window_failures=state.peak_failures,
            first_seen=state.first_failure,
            last_seen=state.last_failure,
            users=sorted(state.users),
            reason=reason,
            evidence_lines=state.peak_evidence,
        )


def _minutes(window: timedelta) -> int:
    return int(window.total_seconds() // 60)


def detect(events: Iterable[AuthEvent], config: DetectionConfig | None = None) -> list[Finding]:
    """Atalho: passa todos os eventos pelo detector e devolve os achados."""
    detector = BruteForceDetector(config)
    for event in events:
        detector.feed(event)
    return detector.findings()


def _last_lines(window: deque[tuple[datetime, str, int]], limit: int) -> list[int]:
    """Números de linha das últimas ``limit`` falhas da janela, em ordem.

    Percorre o deque de trás para frente e para em ``limit``, sem copiar a
    janela inteira (que pode ser grande com --window alto). Linhas repetidas
    (um "message repeated 3 times" gera 3 eventos da mesma linha) aparecem
    uma vez só.
    """
    newest_first = [line for _, _, line in islice(reversed(window), limit)]
    return list(dict.fromkeys(reversed(newest_first)))
