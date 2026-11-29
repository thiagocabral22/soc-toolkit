"""Tratamento de tempo em logs.

Dois formatos aparecem no auth.log:

* **Syslog clássico** (RFC 3164): ``Nov  4 07:35:01``. Não tem ano nem fuso
  horário, então os dois precisam ser *assumidos*. O fuso vem de ``--tz``
  (padrão UTC) e o ano é inferido por :class:`YearInference`.
* **ISO 8601** (padrão do rsyslog no Ubuntu 24.04+):
  ``2026-11-14T07:35:01.123456-03:00``. Traz o fuso na própria linha, que tem
  prioridade sobre ``--tz``.

Todos os ``datetime`` produzidos aqui são *aware* (têm fuso). Misturar
datetimes com e sem fuso gera ``TypeError`` em comparações, e comparar é
justamente o que os detectores mais fazem.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MONTHS: dict[str, int] = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}  # fmt: skip


def resolve_timezone(name: str) -> tzinfo:
    """Converte um nome IANA (``America/Sao_Paulo``) ou ``UTC`` em ``tzinfo``.

    Levanta ``ValueError`` com mensagem em português se o nome não existir.
    """
    if name.upper() == "UTC":
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(
            f"fuso horário desconhecido: {name!r} (use um nome IANA, ex.: America/Sao_Paulo)"
        ) from exc


def timezone_name(tz: tzinfo) -> str:
    """Nome legível de um fuso, para exibir na saída."""
    return getattr(tz, "key", None) or str(tz)


# Uma queda (ou um salto) de mês maior que isto só pode ser virada de ano.
_YEAR_WRAP_MONTHS = 6
# Folga para "data no futuro": relógios adiantados e fusos diferentes.
_FUTURE_TOLERANCE = timedelta(days=1)


class YearInference:
    """Atribui o ano a timestamps syslog, que não o trazem.

    Parte de ``start_year`` e compara o mês de cada linha com o da anterior:

    * o mês **cai muito** (``Dec`` seguido de ``Jan``): virou o ano, soma 1;
    * o mês **sobe muito** (``Jan`` seguido de ``Dec``): é uma linha atrasada
      do ano anterior, subtrai 1;
    * diferença pequena (``Nov`` seguido de ``Oct``): é só uma linha fora de
      ordem, o ano não muda. Vários processos gravam no mesmo log, e perto da
      meia-noite do último dia do mês uma linha pode chegar depois de outra
      mais nova. Se isso contasse como virada de ano, todas as linhas
      seguintes ficariam um ano à frente e a janela de detecção se partiria.

    É uma heurística: ela supõe que linhas vizinhas estão a menos de seis
    meses uma da outra. Por isso a ferramenta aceita ``--year``.

    ``not_after`` (opcional) é usado quando o ano inicial foi *suposto* (o
    ano atual): se a primeira linha cair depois desse instante, o log é do
    ano anterior. É o caso de analisar em janeiro o log de dezembro.

    Não usamos ``datetime.strptime("Feb 29 ...")`` sem ano: o Python assume
    1900 (que não é bissexto) e falha. O Python 3.13 inclusive passou a avisar
    contra esse uso. Aqui o ``datetime`` é montado já com o ano correto.
    """

    def __init__(self, start_year: int, tz: tzinfo, not_after: datetime | None = None) -> None:
        self.year = start_year
        self.tz = tz
        self._not_after = not_after
        self._last_month: int | None = None
        self.first_year: int | None = None  # ano dado à primeira linha válida

    def build(self, month: int, day: int, hour: int, minute: int, second: int) -> datetime:
        """Monta o datetime e atualiza o estado da virada de ano.

        Levanta ``ValueError`` para datas impossíveis (ex.: 29/02 em ano não
        bissexto, 31/04), que o parser trata como linha malformada.
        """
        year = self.year
        if self._last_month is not None:
            if self._last_month - month > _YEAR_WRAP_MONTHS:
                year += 1
            elif month - self._last_month > _YEAR_WRAP_MONTHS:
                year -= 1
        result = datetime(year, month, day, hour, minute, second, tzinfo=self.tz)
        if (
            self._last_month is None
            and self._not_after is not None
            and result > self._not_after + _FUTURE_TOLERANCE
        ):
            year -= 1
            result = datetime(year, month, day, hour, minute, second, tzinfo=self.tz)
        # Só grava o estado depois de validar: uma linha com data impossível
        # (descartada como malformada) não pode mexer no ano das seguintes.
        self.year = year
        self._last_month = month
        if self.first_year is None:
            self.first_year = year
        return result


def parse_iso_timestamp(text: str, default_tz: tzinfo) -> datetime:
    """Lê um timestamp ISO 8601. Sem offset na string, aplica ``default_tz``.

    Levanta ``ValueError`` se a string não for ISO 8601 válida.
    """
    # Python 3.11+ aceita o sufixo "Z" e frações de segundo em fromisoformat.
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        value = value.replace(tzinfo=default_tz)
    return value
