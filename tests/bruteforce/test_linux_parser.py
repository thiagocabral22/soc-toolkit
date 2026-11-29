from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import islice

import pytest

from soc_toolkit.bruteforce.detectors import detect
from soc_toolkit.bruteforce.events import AuthEvent, Outcome, ParseStats
from soc_toolkit.bruteforce.findings import FindingKind
from soc_toolkit.bruteforce.parsers.linux_auth import MAX_REPEAT, LinuxAuthParser, normalize_ip
from soc_toolkit.common.timeutils import resolve_timezone

FAILED_ROOT = (
    "Nov 14 03:10:01 srv01 sshd[910]: Failed password for root from 203.0.113.50 port 50122 ssh2"
)


def parse(*lines: str, **kwargs: object) -> tuple[list[AuthEvent], ParseStats]:
    kwargs.setdefault("year", 2026)
    parser = LinuxAuthParser(**kwargs)  # type: ignore[arg-type]
    events = list(parser.parse(lines))
    return events, parser.stats


class TestRecognizedLines:
    def test_failed_password_valid_user(self) -> None:
        events, stats = parse(FAILED_ROOT)
        assert len(events) == 1
        event = events[0]
        assert event.outcome is Outcome.FAILURE
        assert event.user == "root"
        assert event.ip == "203.0.113.50"
        assert event.timestamp == datetime(2026, 11, 14, 3, 10, 1, tzinfo=UTC)
        assert event.line_no == 1
        assert stats.events == 1

    def test_failed_password_invalid_user(self) -> None:
        events, _ = parse(
            "Nov 14 03:01:09 srv01 sshd[710]: Failed password for invalid user admin "
            "from 203.0.113.10 port 41001 ssh2"
        )
        assert events[0].user == "admin"
        assert events[0].outcome is Outcome.FAILURE

    def test_keyboard_interactive_failure(self) -> None:
        events, _ = parse(
            "Nov 14 03:01:09 srv01 sshd[710]: Failed keyboard-interactive/pam for root "
            "from 203.0.113.10 port 41001 ssh2"
        )
        assert events[0].method == "keyboard-interactive/pam"

    def test_accepted_password(self) -> None:
        events, _ = parse(
            "Nov 14 03:12:44 srv01 sshd[913]: Accepted password for deploy "
            "from 203.0.113.50 port 50155 ssh2"
        )
        assert events[0].outcome is Outcome.SUCCESS
        assert events[0].method == "password"

    def test_accepted_publickey_with_fingerprint(self) -> None:
        events, _ = parse(
            "Nov 14 02:58:12 srv01 sshd[701]: Accepted publickey for deploy from 198.51.100.20 "
            "port 50010 ssh2: ED25519 SHA256:EXEMPLOexemplo0000"
        )
        assert events[0].outcome is Outcome.SUCCESS
        assert events[0].method == "publickey"

    def test_sshd_session_process_name(self) -> None:
        # OpenSSH 9.8+ registra como "sshd-session"
        events, _ = parse(FAILED_ROOT.replace("sshd[910]", "sshd-session[910]"))
        assert events[0].source == "sshd-session"

    def test_iso_timestamp_keeps_its_own_offset(self) -> None:
        line = (
            "2026-11-14T03:10:01.123456-03:00 srv01 sshd[1]: Failed password for root "
            "from 203.0.113.50 port 22 ssh2"
        )
        events, _ = parse(line, tz=UTC)
        assert events[0].timestamp.astimezone(UTC).hour == 6

    def test_message_repeated_expands_into_n_events(self) -> None:
        events, stats = parse(
            FAILED_ROOT,
            "Nov 14 03:10:05 srv01 sshd[910]: message repeated 3 times: "
            "[ Failed password for root from 203.0.113.50 port 50122 ssh2]",
        )
        assert len(events) == 4  # 1 original + 3 repetições
        assert [e.line_no for e in events] == [1, 2, 2, 2]
        assert stats.events == 4

    @pytest.mark.parametrize("count", ["99999999999", "9" * 5000])
    def test_absurd_repeat_count_is_capped_not_fatal(self, count: str) -> None:
        # [evento] * 99999999999 esgotaria a memória, e int() de um número com
        # 5000 dígitos levanta ValueError. Nenhum dos dois pode derrubar a análise.
        events, stats = parse(
            f"Nov 14 03:10:05 srv01 sshd[910]: message repeated {count} times: "
            "[ Failed password for root from 203.0.113.50 port 50122 ssh2]",
        )
        assert len(events) == stats.events == MAX_REPEAT
        assert stats.malformed == 0

    def test_repeated_events_are_generated_lazily(self) -> None:
        parser = LinuxAuthParser(year=2026)
        line = (
            "Nov 14 03:10:05 srv01 sshd[910]: message repeated 500 times: "
            "[ Failed password for root from 203.0.113.50 port 50122 ssh2]"
        )
        assert len(list(islice(parser.parse([line]), 3))) == 3
        assert parser.stats.events == 3  # os outros 497 nem chegaram a existir

    def test_repeated_zero_times_is_malformed(self) -> None:
        events, stats = parse(
            "Nov 14 03:10:05 srv01 sshd[910]: message repeated 0 times: "
            "[ Failed password for root from 203.0.113.50 port 50122 ssh2]",
        )
        assert events == [] and stats.malformed == 1

    def test_crlf_line_endings(self) -> None:
        events, stats = parse(FAILED_ROOT + "\r\n")
        assert len(events) == 1
        assert stats.malformed == 0


class TestTimezoneAndYear:
    def test_syslog_default_is_utc(self) -> None:
        events, _ = parse(FAILED_ROOT)
        assert events[0].timestamp.utcoffset().total_seconds() == 0  # type: ignore[union-attr]

    def test_syslog_with_tz_shifts_the_instant(self) -> None:
        tz = resolve_timezone("America/Sao_Paulo")
        utc_event = parse(FAILED_ROOT)[0][0]
        sp_event = parse(FAILED_ROOT, tz=tz)[0][0]
        # Mesmo texto, instantes diferentes: 03:10 em SP = 06:10 UTC.
        assert (sp_event.timestamp - utc_event.timestamp).total_seconds() == 3 * 3600

    def test_year_rollover_inside_file(self) -> None:
        events, _ = parse(
            "Dec 31 23:59:59 srv01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2",
            "Jan  1 00:00:05 srv01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2",
        )
        assert [e.timestamp.year for e in events] == [2026, 2027]

    def test_single_digit_day_with_double_space(self) -> None:
        events, _ = parse(FAILED_ROOT.replace("Nov 14", "Nov  4"))
        assert events[0].timestamp.day == 4

    def test_default_year_is_current_year(self) -> None:
        parser = LinuxAuthParser()
        assert parser.start_year == datetime.now(UTC).year

    def test_default_year_falls_back_when_the_log_would_be_in_the_future(self) -> None:
        # Sem --year: uma linha datada daqui a 60 dias só pode ser do ano passado.
        future = datetime.now(UTC) + timedelta(days=60)
        line = FAILED_ROOT.replace("Nov 14", future.strftime("%b %d"))
        parser = LinuxAuthParser()
        events = list(parser.parse([line]))
        assert events[0].timestamp.year == future.year - 1
        assert parser.start_year == future.year - 1  # é o que o relatório mostra

    def test_default_year_keeps_recent_lines_in_their_year(self) -> None:
        yesterday = datetime.now(UTC) - timedelta(days=1)
        line = FAILED_ROOT.replace("Nov 14", yesterday.strftime("%b %d"))
        events, _ = parse(line, year=None)
        assert events[0].timestamp.year == yesterday.year

    def test_out_of_order_lines_at_month_boundary_are_still_one_attack(self) -> None:
        # Antes, a linha atrasada de 31/10 "virava o ano", as seguintes iam
        # parar um ano à frente e 5 falhas em 5 segundos não disparavam nada.
        line = "{} srv01 sshd[1]: Failed password for root from 203.0.113.50 port 1 ssh2"
        events, _ = parse(
            line.format("Oct 31 23:59:58"),
            line.format("Nov  1 00:00:01"),
            line.format("Oct 31 23:59:59"),
            line.format("Nov  1 00:00:02"),
            line.format("Nov  1 00:00:03"),
        )
        assert {e.timestamp.year for e in events} == {2026}
        findings = detect(events)
        assert [f.kind for f in findings] == [FindingKind.BRUTE_FORCE]
        assert findings[0].peak_window_failures == 5


class TestIpHandling:
    def test_ipv6(self) -> None:
        events, _ = parse(FAILED_ROOT.replace("203.0.113.50", "2001:db8::5"))
        assert events[0].ip == "2001:db8::5"

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("2001:0db8:0000:0000:0000:0000:0000:0005", "2001:db8::5"),
            ("2001:db8:0:0::5", "2001:db8::5"),
            ("::ffff:203.0.113.5", "203.0.113.5"),  # IPv4 mapeado em IPv6
            ("203.0.113.5", "203.0.113.5"),
            ("999.0.2.1", None),
            ("not-an-ip", None),
        ],
    )
    def test_normalize_ip(self, raw: str, expected: str | None) -> None:
        assert normalize_ip(raw) == expected

    def test_username_cannot_spoof_source_ip(self) -> None:
        # O atacante escolhe o usuário. Aqui ele tenta pôr um IP falso no texto.
        line = (
            "Jan  1 00:20:00 srv01 sshd[1020]: Failed password for invalid user "
            "root from 192.0.2.1 port 22 from 203.0.113.99 port 60001 ssh2"
        )
        events, _ = parse(line)
        assert events[0].ip == "203.0.113.99"
        assert events[0].user == "root from 192.0.2.1 port 22"


class TestIgnoredAndMalformed:
    @pytest.mark.parametrize(
        "line",
        [
            "Nov 14 03:01:05 srv01 sshd[710]: Invalid user admin from 203.0.113.10 port 41001",
            "Nov 14 03:01:07 srv01 sshd[710]: pam_unix(sshd:auth): authentication failure; "
            "logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.10",
            "Nov 14 03:01:07 srv01 sshd[710]: Failed publickey for deploy from 198.51.100.20 "
            "port 50200 ssh2: ED25519 SHA256:EXEMPLO",
            "Nov 14 03:00:01 srv01 CRON[702]: pam_unix(cron:session): session opened for user root",
            "Nov 14 03:14:02 srv01 sudo:   deploy : TTY=pts/1 ; COMMAND=/usr/bin/id",
            "Nov 14 03:16:00 srv01 sshd[1]: message repeated 2 times: [ Connection closed ]",
            "",
            "   ",
        ],
    )
    def test_irrelevant_lines_are_not_events_nor_malformed(self, line: str) -> None:
        events, stats = parse(line)
        assert events == []
        assert stats.irrelevant == 1
        assert stats.malformed == 0

    @pytest.mark.parametrize(
        "line",
        [
            "esta linha é lixo e não tem cabeçalho syslog",
            "Nov 14 03:10:01 srv01 sshd[910]: Failed password for root from 203.0.1",
            "Nov 14 03:10:01 srv01 sshd[910]: Failed password for root from 999.0.2.1 port 22 ssh2",
            "Feb 30 00:00:00 srv01 sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2",
            "Foo 14 03:10:01 srv01 sshd[910]: Failed password for root from 192.0.2.10 port 1",
            "2026-99-99T00:00:00 srv01 sshd[1]: Failed password for root from 192.0.2.1 port 1",
            "Nov 14 03:10:05 srv01 sshd[910]: message repeated 3 times: sem colchetes",
            "\x00\x01\x02�� binário",
        ],
    )
    def test_malformed_lines_are_counted_never_raise(self, line: str) -> None:
        events, stats = parse(line)
        assert events == []
        assert stats.malformed == 1
        assert stats.malformed_examples == [1]

    def test_parsing_continues_after_malformed_line(self) -> None:
        events, stats = parse("lixo", FAILED_ROOT, "mais lixo", FAILED_ROOT)
        assert len(events) == 2
        assert stats.malformed == 2
        assert stats.malformed_examples == [1, 3]
        assert stats.lines == 4

    def test_malformed_examples_are_capped(self) -> None:
        _, stats = parse(*(["lixo"] * 50))
        assert stats.malformed == 50
        assert len(stats.malformed_examples) == ParseStats.MAX_EXAMPLES


class TestStreaming:
    def test_parser_is_lazy(self) -> None:
        """O parser consome só o necessário: aguenta uma entrada infinita."""
        consumed = 0

        def infinite_log() -> Iterator[str]:
            nonlocal consumed
            while True:
                consumed += 1
                yield FAILED_ROOT

        parser = LinuxAuthParser(year=2026)
        first = list(islice(parser.parse(infinite_log()), 5))
        assert len(first) == 5
        assert consumed == 5
