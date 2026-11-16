"""Parser de eventos de logon do Windows (log Security, IDs 4625 e 4624).

* **4625** (*An account failed to log on*) vira falha.
* **4624** (*An account was successfully logged on*) vira sucesso.
* Qualquer outro EventID é contado como irrelevante.

Formatos de entrada
-------------------

O Windows não tem um formato de exportação "oficial" com os campos que
importam (usuário, IP, tipo de logon) em colunas próprias. Por isso o parser
aceita um **esquema plano e documentado**, que o comando PowerShell de
``docs/bruteforce.md`` produz::

    EventID, TimeCreated, TargetUserName, IpAddress, LogonType

em **CSV** (separador ``,``, ``;`` ou tab, detectado pelo cabeçalho) ou
**JSON** (um array, um objeto por linha ou um objeto só). Os nomes não
diferenciam maiúsculas. No JSON também são aceitos os caminhos aninhados do
Winlogbeat (``winlog.event_id``, ``winlog.event_data.IpAddress``) e dos
alertas do Wazuh (``data.win.system.eventID``, ``data.win.eventdata.ipAddress``).

**Não** é aceito o CSV do "Salvar como" do Visualizador de Eventos: nele,
usuário e IP ficam só dentro do texto livre da coluna ``Message``. O parser
recusa esse arquivo com uma mensagem explicando o motivo.

Decisões
--------

* **Ordenação.** O ``Get-WinEvent`` devolve o evento *mais novo primeiro*, e
  o detector precisa de ordem cronológica (senão um "sucesso após falhas"
  apareceria *antes* das falhas). O parser então junta os eventos e os
  devolve ordenados por horário. O ``sort`` do Python (Timsort) é O(n) para
  entrada já ordenada ou invertida, que é o caso comum.
* **Memória.** Diferente do auth.log, o arquivo é lido inteiro, por causa do
  JSON e da ordenação. Para exportações de alguns milhões de eventos isso
  ainda cabe com folga; acima disso, exporte em partes.
* **Sem IP de origem.** Logon local (console, serviço, tarefa agendada) vem
  com ``IpAddress`` igual a ``-``, vazio ou loopback. Não há a quem atribuir
  a tentativa, e esta ferramenta procura ataques pela rede, então o registro
  conta como irrelevante.
* **Usuário em minúsculas.** Conta do Windows não diferencia maiúsculas:
  ``Admin``, ``admin`` e ``ADMIN`` são a mesma conta. Sem normalizar, um
  atacante variando a caixa pareceria spraying contra três contas.
* **Número da linha.** A evidência aponta a linha onde o registro começa
  (CSV, JSON Lines ou o elemento do array JSON).

Como no parser do Linux, nada levanta exceção por causa de um registro ruim:
ele é contado como malformado e a leitura segue. A única exceção é
:class:`InputFormatError`, quando o arquivo inteiro está no formato errado.
"""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, datetime, timedelta, tzinfo
from enum import StrEnum
from itertools import chain
from typing import Any

from soc_toolkit.bruteforce.events import AuthEvent, Outcome, ParseStats
from soc_toolkit.common.net import is_local_ip, normalize_ip
from soc_toolkit.common.timeutils import parse_iso_timestamp

EVENT_FAILURE = 4625
EVENT_SUCCESS = 4624
_OUTCOMES = {EVENT_FAILURE: Outcome.FAILURE, EVENT_SUCCESS: Outcome.SUCCESS}

# https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624
LOGON_TYPES = {
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network-cleartext",
    9: "new-credentials",
    10: "rdp",
    11: "cached-interactive",
}

# Onde cada campo pode estar, em ordem de prioridade. Os caminhos aninhados
# vêm primeiro: o alerta do Wazuh tem um "id" e um "timestamp" na raiz que
# são do ALERTA, não do evento, e não podem ganhar do campo certo.
_DATA_PREFIXES = ("data.win.eventdata.", "winlog.event_data.", "eventdata.", "")


def _event_data(name: str) -> tuple[str, ...]:
    return tuple(prefix + name for prefix in _DATA_PREFIXES)


_EVENT_ID_KEYS = ("data.win.system.eventid", "winlog.event_id", "eventid", "event_id")
# "Id" é o nome da propriedade no Get-WinEvent, mas "id" é genérico demais:
# todo alerta do Wazuh tem um ("1763096405.123"). Por isso ele é a última
# opção, e um "id" que não é número só diz que o registro não é um evento do
# Windows (irrelevante), enquanto um EventID inválido é registro malformado.
_GENERIC_ID_KEY = "id"
# "timecreated.value": o PowerShell 5.1 às vezes serializa DateTime como
# {"value": "/Date(...)/", "DisplayHint": 2, "DateTime": "sábado, 14 de..."}.
_TIME_KEYS = (
    "data.win.system.systemtime",
    "timecreated",
    "timecreated.value",
    "@timestamp",
    "timestamp",
)
_USER_KEYS = _event_data("targetusername")
_IP_KEYS = _event_data("ipaddress")
_LOGON_TYPE_KEYS = _event_data("logontype")
_REQUIRED = {
    "EventID": (*_EVENT_ID_KEYS, _GENERIC_ID_KEY),
    "TimeCreated": _TIME_KEYS,
    "IpAddress": _IP_KEYS,
}

_NO_SOURCE = frozenset({"", "-"})
# Colunas do CSV do "Salvar como" do Visualizador de Eventos (inglês e português),
# usadas só para dar uma mensagem de erro mais útil.
_EVENT_VIEWER_COLUMNS = frozenset({
    "keywords", "date and time", "event id", "task category", "message",
    "palavras-chave", "data e hora", "id do evento", "categoria da tarefa", "mensagem",
})  # fmt: skip
_MAX_DEPTH = 8  # data.win.eventdata.x tem 4 níveis; mais que isso é lixo

# ConvertTo-Json do PowerShell 5.1 grava DateTime como "\/Date(1731553801123)\/",
# às vezes com o fuso local no fim ("+0300"). O número já é UTC em milissegundos.
_MS_DATE_RE = re.compile(r"^/Date\((?P<ms>-?\d+)(?:[+-]\d{4})?\)/$")
_JSON_WS_RE = re.compile(r"[ \t\r\n]*")

_MALFORMED = object()  # marcador: registro que não pôde ser lido
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class WindowsFormat(StrEnum):
    JSON = "json"
    CSV = "csv"


class InputFormatError(ValueError):
    """O arquivo inteiro não está num formato que o parser entende."""


def parse_windows_time(value: object, default_tz: tzinfo) -> datetime:
    """Lê ``TimeCreated``: ISO 8601 (com ou sem fuso) ou ``/Date(ms)/``.

    Sem fuso na string, aplica ``default_tz`` (o ``--tz`` da CLI). Levanta
    ``ValueError`` para qualquer outra coisa. Datas no formato da cultura
    local (``14/11/2026 03:10:01``) são recusadas de propósito: ``03/04``
    é março ou abril dependendo do computador que exportou.
    """
    if not isinstance(value, str):
        raise ValueError(f"horário precisa ser texto, recebido {type(value).__name__}")
    text = value.strip()
    match = _MS_DATE_RE.match(text)
    if match is not None:
        # Soma em vez de datetime.fromtimestamp: no Windows, fromtimestamp
        # levanta OSError fora da faixa que o sistema aceita.
        try:
            return _EPOCH + timedelta(milliseconds=int(match["ms"]))
        except OverflowError as exc:
            raise ValueError(f"data fora da faixa: {text!r}") from exc
    return parse_iso_timestamp(text, default_tz)


def _as_int(value: object) -> int | None:
    """Inteiro a partir de ``4625`` ou ``"4625"``; ``None`` para o resto."""
    if isinstance(value, bool):  # bool é subclasse de int no Python
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        # isascii: "²".isdigit() é True, mas int("²") levanta ValueError.
        if text.isascii() and text.isdigit():
            return int(text)
    return None


def _flatten(record: Mapping[Any, Any], prefix: str = "", depth: int = 0) -> dict[str, object]:
    """``{"Winlog": {"Event_ID": 1}}`` vira ``{"winlog.event_id": 1}``.

    Listas são ignoradas (nenhum campo que interessa está dentro de uma).
    """
    flat: dict[str, object] = {}
    for key, value in record.items():
        path = f"{prefix}{str(key).strip().lower()}"
        if isinstance(value, Mapping):
            if depth < _MAX_DEPTH:
                for sub_key, sub_value in _flatten(value, path + ".", depth + 1).items():
                    flat.setdefault(sub_key, sub_value)
        else:
            flat.setdefault(path, value)
    return flat


def _lookup(flat: Mapping[str, object], keys: tuple[str, ...]) -> tuple[bool, object]:
    """``(achou, valor)`` do primeiro caminho de ``keys`` presente em ``flat``."""
    for key in keys:
        if key in flat:
            return True, flat[key]
    return False, None


class WindowsSecurityParser:
    """Lê uma exportação de eventos 4625/4624 e gera ``AuthEvent`` ordenados.

    Uso::

        parser = WindowsSecurityParser(WindowsFormat.CSV, tz=UTC)
        with open_text("eventos.csv", newline="") as f:
            for event in parser.parse(f):
                ...
    """

    source_name = "windows-security"

    def __init__(self, fmt: WindowsFormat, tz: tzinfo = UTC) -> None:
        self.format = fmt
        self.tz = tz
        self.stats = ParseStats()

    def parse(self, lines: Iterable[str]) -> Iterator[AuthEvent]:
        """Lê tudo, converte e devolve os eventos em ordem cronológica.

        Levanta :class:`InputFormatError` se o CSV não tiver as colunas
        necessárias (o erro aparece na primeira iteração, pois é um generator).
        """
        records = _iter_csv(lines) if self.format is WindowsFormat.CSV else _iter_json(lines)
        events: list[AuthEvent] = []
        for line_no, record in records:
            self.stats.lines += 1
            event = self._to_event(record, line_no)
            if event is not None:
                events.append(event)
        self.stats.events = len(events)
        # Chave com line_no: empate de horário mantém a ordem do arquivo.
        events.sort(key=lambda e: (e.timestamp, e.line_no))
        yield from events

    def _to_event(self, record: object, line_no: int) -> AuthEvent | None:
        if not isinstance(record, Mapping):
            self.stats.add_malformed(line_no)
            return None
        flat = _flatten(record)

        found_id, raw_id = _lookup(flat, _EVENT_ID_KEYS)
        if found_id:
            event_id = _as_int(raw_id)
            if event_id is None:
                self.stats.add_malformed(line_no)
                return None
        else:
            event_id = _as_int(flat.get(_GENERIC_ID_KEY))
        outcome = _OUTCOMES.get(event_id) if event_id is not None else None
        if outcome is None:
            self.stats.irrelevant += 1
            return None

        _, raw_time = _lookup(flat, _TIME_KEYS)
        try:
            timestamp = parse_windows_time(raw_time, self.tz)
        except ValueError:
            self.stats.add_malformed(line_no)
            return None

        found_ip, raw_ip = _lookup(flat, _IP_KEYS)
        if not found_ip:
            self.stats.add_malformed(line_no)  # o campo precisa existir
            return None
        # null no JSON é o mesmo que "" no CSV: um <Data> vazio no XML do evento.
        if raw_ip is None or (isinstance(raw_ip, str) and raw_ip.strip() in _NO_SOURCE):
            self.stats.irrelevant += 1
            return None
        if not isinstance(raw_ip, str):
            self.stats.add_malformed(line_no)
            return None
        ip = normalize_ip(raw_ip)
        if ip is None:
            self.stats.add_malformed(line_no)
            return None
        if is_local_ip(ip):
            self.stats.irrelevant += 1
            return None

        _, raw_user = _lookup(flat, _USER_KEYS)
        user = raw_user.strip().lower() if isinstance(raw_user, str) else ""
        _, raw_type = _lookup(flat, _LOGON_TYPE_KEYS)
        logon_type = _as_int(raw_type)
        if logon_type is None:
            method = ""
        else:
            method = LOGON_TYPES.get(logon_type, f"logon-type-{logon_type}")

        return AuthEvent(
            timestamp=timestamp,
            ip=ip,
            user=user,
            outcome=outcome,
            source=self.source_name,
            line_no=line_no,
            method=method,
        )


# --------------------------------------------------------------------- #
# Leitura dos registros: cada função gera (linha, registro ou _MALFORMED)


def _iter_csv(lines: Iterable[str]) -> Iterator[tuple[int, object]]:
    iterator = iter(lines)
    # O BOM sai antes do csv.reader: com '\ufeff"EventID"' o módulo csv não
    # reconhece as aspas, e o nome da coluna viria com aspas e tudo.
    header_line = next(iterator, "").lstrip("\ufeff")
    if not header_line.strip():
        return
    # Export-Csv usa ","; com -UseCulture em pt-BR usa ";". O separador
    # mais frequente no cabeçalho ganha.
    delimiter = max(",;\t", key=header_line.count)
    reader = csv.reader(chain([header_line], iterator), delimiter=delimiter)
    header = [name.strip().lower() for name in next(reader)]
    _check_columns(header)

    while True:
        start = reader.line_num + 1
        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error:  # ex.: campo maior que o limite do módulo csv
            yield start, _MALFORMED
            continue
        if not row or (len(row) == 1 and not row[0].strip()):
            continue  # linha em branco não é registro
        if len(row) != len(header):
            yield start, _MALFORMED
            continue
        yield start, dict(zip(header, row, strict=True))


def _check_columns(header: list[str]) -> None:
    columns = set(header)
    missing = [name for name, keys in _REQUIRED.items() if columns.isdisjoint(keys)]
    if not missing:
        return
    hint = ""
    if not columns.isdisjoint(_EVENT_VIEWER_COLUMNS):
        hint = (
            " Parece o CSV do 'Salvar como' do Visualizador de Eventos, que guarda usuário e IP"
            " só no texto da mensagem."
        )
    raise InputFormatError(
        f"o CSV não tem a(s) coluna(s) {', '.join(missing)}.{hint}"
        " Exporte com o comando PowerShell descrito em docs/bruteforce.md."
    )


def _iter_json(lines: Iterable[str]) -> Iterator[tuple[int, object]]:
    """Lê uma sequência de valores JSON: arrays de objetos ou objetos soltos.

    Cobre, com o mesmo código, um array (``ConvertTo-Json``), um objeto por
    linha (JSON Lines, como o ``alerts.json`` do Wazuh) e um objeto único com
    várias linhas (``ConvertTo-Json`` com um evento só não gera array).

    Fora de um array, um trecho inválido é pulado até a próxima linha e a
    leitura continua. Dentro de um array não dá para saber onde o próximo
    elemento começa, então a leitura para ali. É o caso de uma exportação
    interrompida no meio: os registros anteriores são aproveitados.
    """
    text = "".join(lines).lstrip("\ufeff")
    decoder = json.JSONDecoder()
    counter = _LineCounter(text)
    pos = 0

    def skip_ws(at: int) -> int:
        return _JSON_WS_RE.match(text, at).end()  # type: ignore[union-attr]

    while (pos := skip_ws(pos)) < len(text):
        if text[pos] != "[":
            try:
                value, pos_end = decoder.raw_decode(text, pos)
            except (ValueError, RecursionError):
                yield counter.line_at(pos), _MALFORMED
                newline = text.find("\n", pos)
                pos = len(text) if newline == -1 else newline + 1
                continue
            yield counter.line_at(pos), value
            pos = pos_end
            continue

        pos = skip_ws(pos + 1)  # dentro do array
        if pos < len(text) and text[pos] == "]":
            pos += 1
            continue
        while pos < len(text):
            try:
                value, pos_end = decoder.raw_decode(text, pos)
            except (ValueError, RecursionError):
                yield counter.line_at(pos), _MALFORMED
                return
            yield counter.line_at(pos), value
            pos = skip_ws(pos_end)
            if pos < len(text) and text[pos] == ",":
                pos = skip_ws(pos + 1)
                continue
            if pos < len(text) and text[pos] == "]":
                pos += 1
                break
            yield counter.line_at(pos), _MALFORMED  # array sem "]" ou sem ","
            return


class _LineCounter:
    """Número da linha de uma posição do texto, sem recontar desde o início.

    As posições consultadas só avançam, então cada caractere é contado uma
    vez só (``str.count`` roda em C).
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._pos = 0
        self._line = 1

    def line_at(self, pos: int) -> int:
        self._line += self._text.count("\n", self._pos, pos)
        self._pos = pos
        return self._line
