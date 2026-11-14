"""Parser do ``/var/log/auth.log`` (OpenSSH via syslog).

Linhas aproveitadas::

    Nov 14 03:10:01 srv01 sshd[812]: Failed password for root from 203.0.113.50 port 50122 ssh2
    Nov 14 03:10:01 srv01 sshd[812]: Failed password for invalid user admin from ... port ... ssh2
    Nov 14 03:12:44 srv01 sshd[812]: Accepted password for deploy from ... port ... ssh2
    Nov 14 03:10:09 srv01 sshd[812]: message repeated 3 times: [ Failed password for root ...]

Linhas ignoradas DE PROPÓSITO, para não contar a mesma tentativa duas vezes:

* ``Invalid user admin from ...``: o sshd registra isso *e também* o
  ``Failed password for invalid user admin``.
* ``pam_unix(sshd:auth): authentication failure; ... rhost=...``: o PAM
  registra a mesma falha que o sshd.
* ``Failed publickey``: clientes SSH testam várias chaves por padrão, e cada
  chave recusada gera uma linha. Contar isso daria falso positivo para
  qualquer usuário legítimo com várias chaves no ``~/.ssh``.

Classificação de cada linha:

* **evento**: falha ou sucesso de login, vira ``AuthEvent``;
* **irrelevante**: linha syslog válida, mas de outro assunto (cron, sudo,
  ``Connection closed``...);
* **malformada**: sem cabeçalho syslog reconhecível, ou com cara de
  ``Failed``/``Accepted`` mas que não dá para ler (truncada, IP inválido, data
  impossível). Nunca levanta exceção: só conta e segue.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, tzinfo

from soc_toolkit.bruteforce.events import AuthEvent, Outcome, ParseStats
from soc_toolkit.common.timeutils import MONTHS, YearInference, parse_iso_timestamp

# Cabeçalho syslog clássico: "Nov  4 07:35:01 host processo[pid]: mensagem"
# (dia com 1 dígito vem com espaço duplo, por isso " {1,2}").
_CLASSIC_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) "
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2}) "
    r"(?P<host>\S+) (?P<proc>[^\s\[:]+)(?:\[\d+\])?: (?P<msg>.*)$"
)
# Cabeçalho ISO 8601: "2026-11-14T03:10:01.123456-03:00 host processo[pid]: mensagem"
_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+) "
    r"(?P<host>\S+) (?P<proc>[^\s\[:]+)(?:\[\d+\])?: (?P<msg>.*)$"
)

# OpenSSH 9.8+ registra a autenticação como "sshd-session" em vez de "sshd".
_SSHD_PROCESSES = frozenset({"sshd", "sshd-session"})

# Log injection: o nome de usuário é escolhido pelo atacante. Um usuário
# chamado "root from 192.0.2.1 port 22" tenta forjar o IP de origem na linha.
# O IP verdadeiro é o que o sshd anexa no FINAL. Duas defesas garantem que é
# esse o capturado:
#   1. âncora "$": o "port N ssh2" precisa ser o fim da linha;
#   2. ".*" guloso no usuário: a regex prefere a ÚLTIMA ocorrência de "from".
# Cada uma sozinha já resolve; as duas juntas deixam a intenção explícita
# (o teste test_username_cannot_spoof_source_ip quebra se as duas sumirem).
_FAILED_RE = re.compile(
    r"^Failed (?P<method>password|keyboard-interactive/pam) for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?\s*$"
)
_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?"
    r"(?:: .*)?\s*$"  # publickey pode terminar com ": ED25519 SHA256:..."
)
_REPEATED_RE = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<inner>.*?) ?\]\s*$")

# Prefixos que indicam que a linha DEVERIA virar evento. Se a regex não casar,
# a linha é malformada (e não simplesmente irrelevante).
_AUTH_PREFIXES = ("Failed password", "Failed keyboard-interactive", "Accepted ", "message repeated")


def normalize_ip(text: str) -> str | None:
    """Forma canônica do IP, ou ``None`` se não for um IP válido.

    ``2001:0db8:0:0::1`` vira ``2001:db8::1``, e ``::ffff:203.0.113.5``
    (IPv4 mapeado em IPv6) vira ``203.0.113.5``. Sem isso, o mesmo atacante
    poderia aparecer como dois IPs diferentes e ficar abaixo do limite.
    """
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


class LinuxAuthParser:
    """Lê linhas do auth.log e gera ``AuthEvent`` sob demanda (generator).

    Uso::

        parser = LinuxAuthParser(tz=UTC, year=2026)
        with open("auth.log") as f:
            for event in parser.parse(f):
                ...
        print(parser.stats.malformed)
    """

    source_name = "sshd"

    def __init__(self, tz: tzinfo = UTC, year: int | None = None) -> None:
        self.tz = tz
        start_year = year if year is not None else datetime.now(tz).year
        self.start_year = start_year
        self._years = YearInference(start_year, tz)
        self.stats = ParseStats()

    def parse(self, lines: Iterable[str]) -> Iterator[AuthEvent]:
        """Processa as linhas uma a uma. Nada é guardado além dos contadores."""
        for line_no, raw in enumerate(lines, start=1):
            self.stats.lines += 1
            line = raw.rstrip("\r\n")
            if not line.strip():
                self.stats.irrelevant += 1
                continue
            for event in self._parse_line(line, line_no):
                self.stats.events += 1
                yield event

    # ------------------------------------------------------------------ #

    def _parse_line(self, line: str, line_no: int) -> list[AuthEvent]:
        header = self._parse_header(line)
        if header is None:
            self.stats.add_malformed(line_no)
            return []
        timestamp, proc, msg = header
        if timestamp is None:  # cabeçalho reconhecido, mas data inválida
            self.stats.add_malformed(line_no)
            return []

        if proc not in _SSHD_PROCESSES or not msg.startswith(_AUTH_PREFIXES):
            self.stats.irrelevant += 1
            return []

        repeat = 1
        if msg.startswith("message repeated"):
            match = _REPEATED_RE.match(msg)
            if match is None:
                self.stats.add_malformed(line_no)
                return []
            inner = match["inner"]
            if not inner.startswith(_AUTH_PREFIXES):
                # Ex.: "message repeated 2 times: [ Connection closed ...]"
                self.stats.irrelevant += 1
                return []
            # O rsyslog grava a linha original uma vez e depois resume as
            # repetições seguintes: "repeated 3 times" = mais 3 eventos.
            repeat = int(match["n"])
            msg = inner

        event = self._parse_message(msg, timestamp, proc, line_no)
        if event is None:
            self.stats.add_malformed(line_no)
            return []
        return [event] * repeat

    def _parse_header(self, line: str) -> tuple[datetime | None, str, str] | None:
        """Retorna (timestamp, processo, mensagem), ou ``None`` se não for syslog."""
        match = _CLASSIC_RE.match(line)
        if match is not None:
            month = MONTHS.get(match["mon"])
            if month is None:
                return None
            try:
                ts = self._years.build(
                    month, int(match["day"]), int(match["h"]), int(match["m"]), int(match["s"])
                )
            except ValueError:
                ts = None
            return ts, match["proc"], match["msg"]

        match = _ISO_RE.match(line)
        if match is not None:
            try:
                ts = parse_iso_timestamp(match["ts"], self.tz)
            except ValueError:
                ts = None
            return ts, match["proc"], match["msg"]
        return None

    def _parse_message(
        self, msg: str, timestamp: datetime, proc: str, line_no: int
    ) -> AuthEvent | None:
        for regex, outcome in ((_FAILED_RE, Outcome.FAILURE), (_ACCEPTED_RE, Outcome.SUCCESS)):
            match = regex.match(msg)
            if match is None:
                continue
            ip = normalize_ip(match["ip"])
            if ip is None:
                return None
            return AuthEvent(
                timestamp=timestamp,
                ip=ip,
                user=match["user"],
                outcome=outcome,
                source=proc,
                line_no=line_no,
                method=match["method"],
            )
        return None
