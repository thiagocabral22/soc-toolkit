from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from soc_toolkit.common.timeutils import (
    YearInference,
    parse_iso_timestamp,
    resolve_timezone,
    timezone_name,
)


class TestResolveTimezone:
    def test_utc(self) -> None:
        assert resolve_timezone("UTC") is UTC
        assert resolve_timezone("utc") is UTC

    def test_iana_name(self) -> None:
        tz = resolve_timezone("America/Sao_Paulo")
        assert timezone_name(tz) == "America/Sao_Paulo"
        # Sem horário de verão desde 2019: sempre UTC-3
        assert datetime(2026, 11, 14, tzinfo=tz).utcoffset() == timedelta(hours=-3)

    def test_unknown_name_raises_friendly_error(self) -> None:
        with pytest.raises(ValueError, match="fuso horário desconhecido"):
            resolve_timezone("Marte/Olympus_Mons")


class TestYearInference:
    def test_uses_start_year(self) -> None:
        years = YearInference(2026, UTC)
        assert years.build(11, 14, 3, 0, 0) == datetime(2026, 11, 14, 3, 0, 0, tzinfo=UTC)

    def test_year_rolls_over_from_december_to_january(self) -> None:
        years = YearInference(2026, UTC)
        dec = years.build(12, 31, 23, 59, 59)
        jan = years.build(1, 1, 0, 0, 1)
        assert dec.year == 2026
        assert jan.year == 2027
        assert jan - dec == timedelta(seconds=2)

    def test_same_month_does_not_roll_over(self) -> None:
        years = YearInference(2026, UTC)
        years.build(11, 14, 3, 0, 0)
        assert years.build(11, 14, 2, 0, 0).year == 2026  # hora menor, mesmo mês

    def test_february_29_in_leap_year(self) -> None:
        # strptime("Feb 29", ...) sem ano falharia: o Python assumiria 1900.
        assert YearInference(2028, UTC).build(2, 29, 12, 0, 0).day == 29

    def test_february_29_in_common_year_is_invalid(self) -> None:
        with pytest.raises(ValueError):
            YearInference(2026, UTC).build(2, 29, 12, 0, 0)

    def test_invalid_date_does_not_change_year(self) -> None:
        years = YearInference(2026, UTC)
        years.build(12, 31, 23, 0, 0)
        with pytest.raises(ValueError):
            years.build(2, 30, 0, 0, 0)  # data impossível, logo após dezembro
        # A virada de ano acontece uma vez só, na primeira linha válida:
        assert years.build(1, 1, 0, 0, 0).year == 2027

    def test_applies_timezone(self) -> None:
        tz = resolve_timezone("America/Sao_Paulo")
        local = YearInference(2026, tz).build(11, 14, 3, 0, 0)
        assert local.astimezone(UTC).hour == 6

    def test_out_of_order_line_across_months_does_not_roll_over(self) -> None:
        # Dois processos gravando perto da meia-noite: a linha de 31/10 chega
        # depois da de 01/11. Não é virada de ano.
        years = YearInference(2026, UTC)
        stamps = [years.build(11, 1, 0, 0, 1), years.build(10, 31, 23, 59, 59)]
        stamps.append(years.build(11, 1, 0, 0, 2))
        assert [s.year for s in stamps] == [2026, 2026, 2026]
        assert stamps[2] - stamps[1] == timedelta(seconds=3)

    def test_late_december_line_after_january_belongs_to_previous_year(self) -> None:
        years = YearInference(2026, UTC)
        years.build(12, 31, 23, 59, 58)
        jan = years.build(1, 1, 0, 0, 1)
        late = years.build(12, 31, 23, 59, 59)  # atrasada
        jan_again = years.build(1, 1, 0, 0, 2)
        assert (jan.year, late.year, jan_again.year) == (2027, 2026, 2027)

    def test_first_line_in_the_future_means_previous_year(self) -> None:
        # Ano inicial suposto (2027) e "hoje" = 05/01/2027: um log que começa
        # em 30/12 só pode ser de 2026.
        now = datetime(2027, 1, 5, 12, 0, 0, tzinfo=UTC)
        years = YearInference(2027, UTC, not_after=now)
        assert years.build(12, 30, 8, 0, 0).year == 2026
        assert years.first_year == 2026
        assert years.build(1, 2, 8, 0, 0).year == 2027  # virada normal depois

    def test_first_line_in_the_past_keeps_the_year(self) -> None:
        now = datetime(2027, 1, 5, 12, 0, 0, tzinfo=UTC)
        assert YearInference(2027, UTC, not_after=now).build(1, 4, 8, 0, 0).year == 2027
        # Um dia de folga para relógio adiantado ou fuso diferente:
        assert YearInference(2027, UTC, not_after=now).build(1, 6, 8, 0, 0).year == 2027

    def test_explicit_year_is_never_corrected(self) -> None:
        # Sem not_after (é o que o parser faz quando recebe --year).
        assert YearInference(2030, UTC).build(12, 30, 8, 0, 0).year == 2030


class TestParseIso:
    def test_offset_in_string_wins(self) -> None:
        value = parse_iso_timestamp("2026-11-14T03:10:01.123456-03:00", default_tz=UTC)
        assert value.utcoffset() == timedelta(hours=-3)
        assert value.astimezone(UTC).hour == 6

    def test_z_suffix(self) -> None:
        value = parse_iso_timestamp("2026-11-14T03:10:01Z", default_tz=UTC)
        assert value.utcoffset() == timedelta(0)

    def test_naive_gets_default_tz(self) -> None:
        tz = resolve_timezone("America/Sao_Paulo")
        value = parse_iso_timestamp("2026-11-14T03:10:01", default_tz=tz)
        assert value.tzinfo is tz

    def test_invalid_raises(self) -> None:
        with pytest.raises(ValueError):
            parse_iso_timestamp("2026-13-45T99:99:99", default_tz=UTC)
