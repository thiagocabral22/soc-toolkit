from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from soc_toolkit.bruteforce.detectors import BruteForceDetector, DetectionConfig, detect
from soc_toolkit.bruteforce.findings import FindingKind, Severity
from soc_toolkit.common import mitre

from helpers import failures, make_event, success


def kinds(findings: list) -> list[FindingKind]:
    return [f.kind for f in findings]


class TestBruteForce:
    def test_five_failures_in_ten_minutes_triggers(self) -> None:
        findings = detect(failures(5, every=60, user="admin"))
        assert kinds(findings) == [FindingKind.BRUTE_FORCE]
        finding = findings[0]
        assert finding.failure_count == 5
        assert finding.peak_window_failures == 5
        assert finding.severity is Severity.MEDIUM
        assert finding.techniques == [mitre.PASSWORD_GUESSING]
        assert finding.users == ["admin"]
        assert finding.evidence_lines == [1, 2, 3, 4, 5]

    def test_four_failures_do_not_trigger(self) -> None:
        assert detect(failures(4, every=10)) == []

    def test_five_failures_spread_over_eleven_minutes_do_not_trigger(self) -> None:
        # 0, 165, 330, 495, 660 s: da 1a à 5a são 11 min, nunca 5 numa janela de 10.
        assert detect(failures(5, every=165, user="admin")) == []

    def test_window_boundary_is_inclusive(self) -> None:
        # 0, 150, 300, 450, 600 s: exatamente 10 min entre a 1a e a 5a.
        findings = detect(failures(5, every=150, user="admin"))
        assert kinds(findings) == [FindingKind.BRUTE_FORCE]

    def test_one_second_past_boundary_does_not_trigger(self) -> None:
        events = [*failures(4, every=150, user="admin"), make_event(601, user="admin")]
        assert detect(events) == []

    def test_threshold_is_configurable(self) -> None:
        events = failures(3, every=10, user="admin")
        assert detect(events) == []
        assert kinds(detect(events, DetectionConfig(threshold=3))) == [FindingKind.BRUTE_FORCE]

    def test_window_is_configurable(self) -> None:
        events = failures(5, every=165, user="admin")  # 11 min
        config = DetectionConfig(window=timedelta(minutes=15))
        assert kinds(detect(events, config)) == [FindingKind.BRUTE_FORCE]

    def test_root_target_raises_severity(self) -> None:
        findings = detect(failures(5, every=10, user="root"))
        assert findings[0].severity is Severity.HIGH
        assert "root" in findings[0].reason

    def test_windows_administrator_raises_severity(self) -> None:
        events = [replace(e, source="windows-security") for e in failures(5, user="administrator")]
        findings = detect(events)
        assert findings[0].severity is Severity.HIGH
        assert "(administrator)" in findings[0].reason

    def test_administrator_over_ssh_is_not_privileged(self) -> None:
        # No Linux, "administrator" é só mais um nome chutado pelo atacante.
        findings = detect(failures(5, every=10, user="administrator"))
        assert findings[0].severity is Severity.MEDIUM
        assert "privilegiada" not in findings[0].reason

    def test_high_volume_raises_severity(self) -> None:
        findings = detect(failures(20, every=5, user="admin"))  # 4x o limite
        assert findings[0].severity is Severity.HIGH

    def test_nineteen_failures_stay_medium(self) -> None:
        findings = detect(failures(19, every=5, user="admin"))
        assert findings[0].severity is Severity.MEDIUM

    def test_counts_total_and_peak_separately(self) -> None:
        # Duas rajadas de 5, separadas por 1 h: total 10, pico 5.
        events = failures(5, every=10, user="admin") + failures(
            5, every=10, start=3600, user="admin"
        )
        finding = detect(events)[0]
        assert finding.failure_count == 10
        assert finding.peak_window_failures == 5
        assert finding.last_seen - finding.first_seen == timedelta(seconds=3640)

    def test_ips_are_independent(self) -> None:
        events = failures(3, every=10, ip="203.0.113.1") + failures(3, every=10, ip="203.0.113.2")
        assert detect(events) == []

    def test_long_running_attack_keeps_window_bounded(self) -> None:
        # 20.000 falhas, uma por minuto: a janela inclusiva de 10 min tem 11.
        detector = BruteForceDetector()
        for event in failures(20_000, every=60, user="admin"):
            detector.feed(event)
        finding = detector.findings()[0]
        assert finding.failure_count == 20_000
        assert finding.peak_window_failures == 11
        assert len(finding.evidence_lines) <= 10

    def test_time_going_backwards_resets_window(self) -> None:
        # Arquivos concatenados fora de ordem: 4 falhas às 03:00 e outras 4
        # "voltando" para 01:00. Nunca houve 5 numa mesma janela real.
        events = failures(4, every=10, start=7200, user="admin") + failures(
            4, every=10, start=0, user="admin"
        )
        detector = BruteForceDetector()
        for event in events:
            detector.feed(event)
        assert detector.findings() == []
        assert len(detector._ips["203.0.113.5"].window) == 4  # não acumulou 8


class TestPasswordSpraying:
    def test_many_users_from_one_ip_is_spraying_not_brute_force(self) -> None:
        users = ["test", "oracle", "postgres", "ubuntu", "backup", "git"]
        events = [make_event(i * 20, user=u, line_no=i + 1) for i, u in enumerate(users)]
        findings = detect(events)
        assert kinds(findings) == [FindingKind.PASSWORD_SPRAYING]
        finding = findings[0]
        assert finding.severity is Severity.HIGH
        assert finding.techniques == [mitre.PASSWORD_SPRAYING]
        assert finding.users == sorted(users)

    def test_four_users_is_not_spraying(self) -> None:
        events = [make_event(i * 20, user=u) for i, u in enumerate(["a1", "a2", "a3", "a4"])]
        assert detect(events) == []

    def test_repeated_user_counts_once(self) -> None:
        # 10 falhas, mas só 2 usuários: força bruta, não spraying.
        events = [make_event(i * 10, user=("u1" if i % 2 else "u2")) for i in range(10)]
        assert kinds(detect(events)) == [FindingKind.BRUTE_FORCE]

    def test_slow_spraying_outside_window_is_not_detected(self) -> None:
        # Limitação documentada: 1 usuário a cada 22 min escapa da janela de 10.
        events = [make_event(i * 22 * 60, user=f"u{i}") for i in range(5)]
        assert detect(events) == []

    def test_spray_users_is_configurable(self) -> None:
        events = [make_event(i * 20, user=f"u{i}") for i in range(3)]
        config = DetectionConfig(spray_users=3, threshold=3)
        assert kinds(detect(events, config)) == [FindingKind.PASSWORD_SPRAYING]


class TestSuccessAfterFailures:
    def test_success_after_failures_same_ip_is_critical(self) -> None:
        events = [*failures(3, every=20, user="deploy"), success(90, user="deploy")]
        findings = detect(events)
        assert kinds(findings) == [FindingKind.SUCCESS_AFTER_FAILURES]
        finding = findings[0]
        assert finding.severity is Severity.CRITICAL
        assert finding.techniques == [mitre.BRUTE_FORCE, mitre.VALID_ACCOUNTS]
        assert finding.compromised_user == "deploy"
        assert finding.user_was_targeted is True
        assert finding.failure_count == 3
        assert finding.evidence_lines == [1, 2, 3, 999]

    def test_success_for_different_user_is_flagged_but_not_targeted(self) -> None:
        events = [*failures(3, every=20, user="admin"), success(90, user="backup")]
        finding = detect(events)[0]
        assert finding.compromised_user == "backup"
        assert finding.user_was_targeted is False

    def test_success_from_other_ip_is_not_flagged(self) -> None:
        events = [*failures(3, every=20, ip="203.0.113.5"), success(90, ip="198.51.100.20")]
        assert detect(events) == []

    def test_success_outside_window_is_not_flagged(self) -> None:
        events = [*failures(3, every=20), success(20 * 60)]
        assert detect(events) == []

    def test_success_without_failures_is_normal(self) -> None:
        assert detect([success(0), success(60)]) == []

    def test_two_failures_then_success_is_a_typo_not_an_attack(self) -> None:
        events = [*failures(2, every=10), success(30)]
        assert detect(events) == []

    def test_success_after_is_configurable(self) -> None:
        events = [*failures(2, every=10), success(30)]
        config = DetectionConfig(success_after=2)
        assert kinds(detect(events, config)) == [FindingKind.SUCCESS_AFTER_FAILURES]

    def test_repeated_logins_are_aggregated(self) -> None:
        events = [*failures(3, every=10), success(40), success(50), success(60)]
        findings = detect(events)
        assert len(findings) == 1
        assert findings[0].success_count == 3

    def test_brute_force_and_success_are_both_reported(self) -> None:
        events = [*failures(6, every=10, user="root"), success(70, user="root")]
        findings = detect(events)
        # Ordem por severidade: o crítico vem primeiro.
        assert kinds(findings) == [FindingKind.SUCCESS_AFTER_FAILURES, FindingKind.BRUTE_FORCE]


class TestConfigValidation:
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"window": timedelta(0)},
            {"threshold": 0},
            {"spray_users": 0},
            {"success_after": -1},
        ],
    )
    def test_invalid_values_are_rejected(self, kwargs: dict) -> None:
        with pytest.raises(ValueError):
            DetectionConfig(**kwargs)
