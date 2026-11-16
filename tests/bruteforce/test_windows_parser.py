from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from soc_toolkit.bruteforce.events import AuthEvent, Outcome, ParseStats
from soc_toolkit.bruteforce.parsers.windows_security import (
    InputFormatError,
    WindowsFormat,
    WindowsSecurityParser,
    parse_windows_time,
)
from soc_toolkit.common.timeutils import resolve_timezone

CSV_HEADER = '"EventID","TimeCreated","TargetUserName","IpAddress","LogonType"'


def record(
    event_id: object = 4625,
    time: object = "2026-11-14T03:10:01.1234567Z",
    user: object = "maria.silva",
    ip: object = "203.0.113.50",
    logon_type: object = 3,
) -> dict[str, object]:
    return {
        "EventID": event_id,
        "TimeCreated": time,
        "TargetUserName": user,
        "IpAddress": ip,
        "LogonType": logon_type,
    }


def parse_text(
    text: str, fmt: WindowsFormat = WindowsFormat.JSON, **kwargs: object
) -> tuple[list[AuthEvent], ParseStats]:
    parser = WindowsSecurityParser(fmt, **kwargs)  # type: ignore[arg-type]
    events = list(parser.parse(text.splitlines(keepends=True)))
    return events, parser.stats


def parse_json(*records: object, **kwargs: object) -> tuple[list[AuthEvent], ParseStats]:
    return parse_text(json.dumps(list(records), indent=4), **kwargs)


def parse_csv(*rows: str, header: str = CSV_HEADER) -> tuple[list[AuthEvent], ParseStats]:
    return parse_text("\n".join([header, *rows]) + "\n", WindowsFormat.CSV)


class TestEventMapping:
    def test_4625_is_failure(self) -> None:
        events, stats = parse_json(record())
        assert events == [
            AuthEvent(
                timestamp=datetime(2026, 11, 14, 3, 10, 1, 123456, tzinfo=UTC),
                ip="203.0.113.50",
                user="maria.silva",
                outcome=Outcome.FAILURE,
                source="windows-security",
                line_no=2,
                method="network",
            )
        ]
        assert (stats.lines, stats.events, stats.irrelevant, stats.malformed) == (1, 1, 0, 0)

    def test_4624_is_success(self) -> None:
        events, _ = parse_json(record(event_id=4624, logon_type=10))
        assert events[0].outcome is Outcome.SUCCESS
        assert events[0].method == "rdp"

    @pytest.mark.parametrize("event_id", [4634, 4648, 4771, "4672"])
    def test_other_event_ids_are_irrelevant(self, event_id: object) -> None:
        events, stats = parse_json(record(event_id=event_id))
        assert events == []
        assert (stats.irrelevant, stats.malformed) == (1, 0)

    def test_event_id_as_string(self) -> None:
        events, _ = parse_json(record(event_id="4625"))
        assert len(events) == 1

    def test_unknown_logon_type_is_kept(self) -> None:
        events, _ = parse_json(record(logon_type=13))
        assert events[0].method == "logon-type-13"

    def test_missing_logon_type_and_user(self) -> None:
        rec = record()
        del rec["LogonType"], rec["TargetUserName"]
        events, _ = parse_json(rec)
        assert (events[0].method, events[0].user) == ("", "")

    def test_user_is_lowercased(self) -> None:
        # Conta do Windows não diferencia maiúsculas: "Admin" e "ADMIN" são a mesma.
        events, _ = parse_json(record(user="ADMIN"), record(user="Admin"))
        assert {e.user for e in events} == {"admin"}

    def test_field_names_are_case_insensitive(self) -> None:
        rec = {"eventid": 4625, "TIMECREATED": "2026-11-14T03:10:01Z", "ipaddress": "192.0.2.1"}
        events, _ = parse_json(rec)
        assert events[0].ip == "192.0.2.1"


class TestOrdering:
    def test_newest_first_export_is_sorted(self) -> None:
        # Get-WinEvent devolve o mais novo primeiro; o detector precisa do contrário.
        base = datetime(2026, 11, 14, 3, 0, tzinfo=UTC)
        times = [(base + timedelta(seconds=s)).isoformat() for s in (30, 20, 10)]
        events, _ = parse_json(*(record(time=t) for t in times))
        assert [e.timestamp.second for e in events] == [10, 20, 30]
        assert [e.line_no for e in events] == [16, 9, 2]

    def test_ties_keep_file_order(self) -> None:
        events, _ = parse_json(record(user="a"), record(user="b"), record(user="c"))
        assert [e.user for e in events] == ["a", "b", "c"]


class TestSourceAddress:
    @pytest.mark.parametrize(
        "ip", ["-", "", "  ", None, "127.0.0.1", "::1", "::ffff:127.0.0.1", "::"]
    )
    def test_local_logon_is_irrelevant(self, ip: str | None) -> None:
        events, stats = parse_json(record(ip=ip))
        assert events == []
        assert (stats.irrelevant, stats.malformed) == (1, 0)

    def test_ipv6_is_normalized(self) -> None:
        events, _ = parse_json(record(ip="2001:0db8:0:0::77"), record(ip="::ffff:203.0.113.5"))
        assert [e.ip for e in events] == ["2001:db8::77", "203.0.113.5"]

    @pytest.mark.parametrize("ip", ["999.0.2.1", "servidor01", 3232235777, ["192.0.2.1"]])
    def test_invalid_ip_is_malformed(self, ip: object) -> None:
        _, stats = parse_json(record(ip=ip))
        assert stats.malformed == 1

    def test_missing_ip_field_is_malformed(self) -> None:
        # Sem a coluna, é esquema errado (ex.: Get-WinEvent | ConvertTo-Json cru).
        rec = record()
        del rec["IpAddress"]
        _, stats = parse_json(rec)
        assert stats.malformed == 1


class TestTimestamps:
    def test_naive_time_uses_tz(self) -> None:
        tz = resolve_timezone("America/Sao_Paulo")
        events, _ = parse_json(record(time="2026-11-14T03:10:01"), tz=tz)
        assert events[0].timestamp.isoformat() == "2026-11-14T03:10:01-03:00"

    def test_offset_in_string_wins_over_tz(self) -> None:
        tz = resolve_timezone("America/Sao_Paulo")
        events, _ = parse_json(record(time="2026-11-14T03:10:01+00:00"), tz=tz)
        assert events[0].timestamp.utcoffset() == timedelta(0)

    @pytest.mark.parametrize("text", ["/Date(1794625801123)/", "/Date(1794625801123+0300)/"])
    def test_powershell_51_date_format(self, text: str) -> None:
        # O número é UTC em milissegundos; o "+0300" é só o fuso de quem exportou.
        value = parse_windows_time(text, UTC)
        assert value == datetime(2026, 11, 14, 3, 10, 1, 123000, tzinfo=UTC)

    def test_powershell_51_date_escaped_in_json(self) -> None:
        # Como o ConvertTo-Json grava: "\/Date(...)\/"
        text = (
            '[{"EventID": 4625, "TimeCreated": "\\/Date(1794625801123)\\/", '
            '"IpAddress": "192.0.2.1"}]'
        )
        events, _ = parse_text(text)
        assert events[0].timestamp == datetime(2026, 11, 14, 3, 10, 1, 123000, tzinfo=UTC)

    def test_powershell_51_datetime_object(self) -> None:
        time = {"value": "/Date(1794625801123)/", "DisplayHint": 2, "DateTime": "sábado, 14..."}
        events, _ = parse_json(record(time=time))
        assert events[0].timestamp == datetime(2026, 11, 14, 3, 10, 1, 123000, tzinfo=UTC)

    def test_pre_1970_date_works(self) -> None:
        # datetime.fromtimestamp levantaria OSError no Windows.
        assert parse_windows_time("/Date(-1000)/", UTC).year == 1969

    @pytest.mark.parametrize(
        "value",
        [
            "14/11/2026 03:10:01",
            "11/14/2026 3:10:01 AM",
            "ontem",
            "",
            1794625801,
            None,
            "/Date(99999999999999999999)/",  # fora da faixa do datetime
        ],
    )
    def test_ambiguous_or_invalid_time_is_malformed(self, value: object) -> None:
        _, stats = parse_json(record(time=value))
        assert stats.malformed == 1


class TestJsonShapes:
    def test_json_lines(self) -> None:
        text = "\n".join(json.dumps(record(user=u)) for u in ("a", "b", "c")) + "\n"
        events, _ = parse_text(text)
        assert [(e.user, e.line_no) for e in events] == [("a", 1), ("b", 2), ("c", 3)]

    def test_single_pretty_printed_object(self) -> None:
        # ConvertTo-Json com um evento só não gera array.
        events, _ = parse_text(json.dumps(record(), indent=4))
        assert len(events) == 1

    def test_empty_array_and_empty_file(self) -> None:
        assert parse_text("[]")[1].lines == 0
        assert parse_text("")[1].lines == 0
        assert parse_text("  \n\n")[1].lines == 0

    def test_bad_json_line_is_skipped(self) -> None:
        text = json.dumps(record()) + "\n{quebrado\n" + json.dumps(record()) + "\n"
        events, stats = parse_text(text)
        assert len(events) == 2
        assert stats.malformed_examples == [2]

    def test_truncated_array_keeps_previous_records(self) -> None:
        text = json.dumps([record(), record()], indent=4)
        events, stats = parse_text(text[: len(text) - 20])  # exportação interrompida
        assert len(events) == 1
        assert stats.malformed == 1

    def test_non_object_values_are_malformed(self) -> None:
        _, stats = parse_text('[1, "texto", null, [], {"EventID": 4625}]')
        assert stats.lines == 5
        assert stats.malformed == 5  # o último não tem horário

    def test_bom_is_ignored(self) -> None:
        events, _ = parse_text("\ufeff" + json.dumps([record()]))
        assert len(events) == 1

    def test_absurd_nesting_does_not_crash(self) -> None:
        events, stats = parse_text("[" * 100_000)
        assert events == []
        assert stats.malformed == 1


class TestNestedFormats:
    def test_winlogbeat(self) -> None:
        doc = {
            "@timestamp": "2026-11-14T03:10:01.123Z",
            "event": {"code": "4625"},
            "winlog": {
                "event_id": 4625,
                "event_data": {
                    "TargetUserName": "Maria.Silva",
                    "IpAddress": "198.51.100.23",
                    "LogonType": "3",
                },
            },
        }
        events, _ = parse_text(json.dumps(doc))
        assert (events[0].ip, events[0].user, events[0].method) == (
            "198.51.100.23",
            "maria.silva",
            "network",
        )

    def test_wazuh_alert_uses_event_fields_not_alert_fields(self) -> None:
        # "id" e "timestamp" da raiz são do ALERTA; o evento está em data.win.
        alert = {
            "timestamp": "2026-11-14T02:10:09.500-0300",
            "id": "1763096405.123",
            "data": {
                "win": {
                    "system": {"eventID": "4625", "systemTime": "2026-11-14T05:10:01.1234567Z"},
                    "eventdata": {"targetUserName": "svc_backup", "ipAddress": "2001:db8::77"},
                }
            },
        }
        events, _ = parse_text(json.dumps(alert))
        assert events[0].timestamp == datetime(2026, 11, 14, 5, 10, 1, 123456, tzinfo=UTC)
        assert events[0].ip == "2001:db8::77"

    def test_non_windows_wazuh_alert_is_irrelevant(self) -> None:
        alert = {"timestamp": "2026-11-14T02:10:09.500-0300", "id": "1763096405.123"}
        events, stats = parse_text(json.dumps(alert))
        assert events == []
        assert (stats.irrelevant, stats.malformed) == (1, 0)

    def test_generic_numeric_id_is_accepted(self) -> None:
        # Select-Object Id, TimeCreated, ... do Get-WinEvent
        rec = {"Id": 4625, "TimeCreated": "2026-11-14T03:10:01Z", "IpAddress": "192.0.2.1"}
        events, _ = parse_text(json.dumps(rec))
        assert len(events) == 1

    @pytest.mark.parametrize(
        "event_id", ["quatro mil", "4625²", "\uff14\uff16\uff12\uff15", True, 4625.0, None]
    )
    def test_invalid_specific_event_id_is_malformed(self, event_id: object) -> None:
        # "²".isdigit() é True, mas int("²") levanta: não pode derrubar a leitura.
        _, stats = parse_json(record(event_id=event_id))
        assert stats.malformed == 1


class TestCsv:
    ROW = '"4625","2026-11-14T03:10:01.1234567Z","Maria.Silva","203.0.113.50","3"'

    def test_basic_row(self) -> None:
        events, stats = parse_csv(self.ROW)
        assert (events[0].user, events[0].ip, events[0].line_no) == (
            "maria.silva",
            "203.0.113.50",
            2,
        )
        assert stats.lines == 1

    def test_semicolon_and_tab_delimiters(self) -> None:
        for sep in (";", "\t"):
            header = CSV_HEADER.replace(",", sep)
            events, _ = parse_csv(self.ROW.replace(",", sep), header=header)
            assert len(events) == 1, sep

    def test_extra_columns_and_any_order(self) -> None:
        header = "IpAddress,TargetDomainName,EventID,TimeCreated"
        events, _ = parse_csv("192.0.2.1,EXEMPLO,4625,2026-11-14T03:10:01Z", header=header)
        assert events[0].ip == "192.0.2.1"

    def test_wrong_column_count_is_malformed(self) -> None:
        events, stats = parse_csv('"4625","2026-11-14T03:10:01Z"', self.ROW)
        assert len(events) == 1
        assert stats.malformed_examples == [2]

    def test_blank_lines_are_skipped(self) -> None:
        events, stats = parse_csv("", self.ROW, "   ", self.ROW)
        assert len(events) == 2
        assert stats.lines == 2

    def test_quoted_newline_inside_field_keeps_line_numbers(self) -> None:
        row_with_newline = '"4625","2026-11-14T03:10:01Z","linha1\nlinha2","192.0.2.1","3"'
        events, _ = parse_csv(row_with_newline, self.ROW)
        assert [e.line_no for e in events] == [2, 4]

    def test_bom_in_header(self) -> None:
        events, _ = parse_csv(self.ROW, header="\ufeff" + CSV_HEADER)
        assert len(events) == 1

    def test_header_only(self) -> None:
        events, stats = parse_csv()
        assert (events, stats.lines) == ([], 0)

    def test_empty_file(self) -> None:
        events, stats = parse_text("", WindowsFormat.CSV)
        assert (events, stats.lines) == ([], 0)

    def test_missing_columns_raise(self) -> None:
        with pytest.raises(InputFormatError, match="IpAddress"):
            parse_csv("4625,2026-11-14T03:10:01Z", header="EventID,TimeCreated")

    def test_event_viewer_csv_gets_a_helpful_error(self) -> None:
        header = "Keywords,Date and Time,Source,Event ID,Task Category"
        row = "Audit Failure,14/11/2026 03:10:01,Microsoft-Windows-Security-Auditing,4625,Logon"
        with pytest.raises(InputFormatError, match="Visualizador de Eventos"):
            parse_csv(row, header=header)
