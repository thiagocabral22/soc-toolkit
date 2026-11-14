from __future__ import annotations

import gzip
import io
import json
from pathlib import Path

import pytest

from soc_toolkit.bruteforce.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS
from soc_toolkit.cli import main

from helpers import BRUTEFORCE_SAMPLES

FAILED = (
    "Nov 14 03:10:{s:02d} srv01 sshd[1]: Failed password for root from 203.0.113.50 port 1 ssh2"
)


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = main(["bruteforce", *args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def run_json(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict]:
    code, out, _ = run(capsys, *args, "--json")
    return code, json.loads(out)


def sample(name: str) -> str:
    return str(BRUTEFORCE_SAMPLES / name)


class TestSamplesEndToEnd:
    """Cada arquivo de samples/ produz exatamente os achados esperados."""

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("bruteforce.log", [("brute_force", "203.0.113.10", "medium")]),
            ("spraying.log", [("password_spraying", "198.51.100.66", "high")]),
            (
                "success_after_failures.log",
                [
                    ("success_after_failures", "203.0.113.50", "critical"),
                    ("brute_force", "203.0.113.50", "high"),
                ],
            ),
            (
                "edge_cases.log",
                [
                    ("success_after_failures", "198.51.100.9", "critical"),
                    ("brute_force", "192.0.2.10", "high"),
                    ("brute_force", "2001:db8::5", "medium"),
                    ("brute_force", "203.0.113.99", "medium"),
                ],
            ),
            (
                "mixed_realistic.log",
                [
                    ("success_after_failures", "203.0.113.50", "critical"),
                    ("password_spraying", "198.51.100.66", "high"),
                    ("brute_force", "203.0.113.50", "high"),
                ],
            ),
        ],
    )
    def test_sample(
        self, capsys: pytest.CaptureFixture[str], name: str, expected: list[tuple[str, str, str]]
    ) -> None:
        code, report = run_json(capsys, sample(name), "--year", "2026")
        got = [(f["kind"], f["ip"], f["severity"]) for f in report["findings"]]
        assert got == expected
        assert code == EXIT_FINDINGS

    def test_bruteforce_sample_ignores_duplicate_lines(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # "Invalid user" e pam_unix não contam; "message repeated 2 times" conta 2.
        _, report = run_json(capsys, sample("bruteforce.log"), "--year", "2026")
        assert report["findings"][0]["failure_count"] == 8

    def test_edge_cases_counts_malformed_lines(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, report = run_json(capsys, sample("edge_cases.log"), "--year", "2026")
        assert report["stats"]["malformed"] == 4
        brute = next(f for f in report["findings"] if f["ip"] == "192.0.2.10")
        assert brute["first_seen"].startswith("2026-12-31")
        assert brute["last_seen"].startswith("2027-01-01")


class TestJsonOutput:
    def test_schema(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, report = run_json(capsys, sample("success_after_failures.log"), "--year", "2026")
        assert report["tool"] == "soc-toolkit bruteforce"
        assert report["timezone"] == "UTC"
        assert report["config"] == {
            "window_minutes": 10,
            "threshold": 5,
            "spray_users": 5,
            "success_after": 3,
        }
        finding = report["findings"][0]
        assert set(finding) >= {
            "kind", "severity", "ip", "failure_count", "peak_window_failures",
            "first_seen", "last_seen", "users", "compromised_user", "mitre_attack",
            "reason", "evidence_lines",
        }  # fmt: skip
        assert finding["first_seen"] == "2026-11-14T03:10:01+00:00"
        assert [t["id"] for t in finding["mitre_attack"]] == ["T1110", "T1078"]
        assert finding["mitre_attack"][1]["url"] == "https://attack.mitre.org/techniques/T1078/"

    def test_timestamps_follow_tz(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, report = run_json(
            capsys,
            sample("success_after_failures.log"),
            "--year", "2026", "--tz", "America/Sao_Paulo",
        )  # fmt: skip
        assert report["timezone"] == "America/Sao_Paulo"
        assert report["findings"][0]["first_seen"] == "2026-11-14T03:10:01-03:00"


class TestTextOutput:
    def test_critical_banner_comes_first(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, out, _ = run(capsys, sample("mixed_realistic.log"), "--year", "2026")
        assert out.startswith("=" * 72)
        assert "CRÍTICO: LOGIN BEM-SUCEDIDO APÓS FALHAS" in out
        assert out.index("CRÍTICO") < out.index("Achados (")
        assert "Indício para investigação, não veredito" in out

    def test_no_findings_message(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        log = tmp_path / "auth.log"
        log.write_text(FAILED.format(s=1) + "\n", encoding="utf-8")
        code, out, _ = run(capsys, str(log))
        assert code == EXIT_CLEAN
        assert "Nenhum achado" in out

    def test_verbose_lists_malformed_lines_on_stderr(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _, _, err = run(capsys, sample("edge_cases.log"), "--year", "2026", "-v")
        assert "linhas malformadas: 20, 21, 22, 23" in err


class TestInputs:
    def test_gzip_file(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        log = tmp_path / "auth.log.2.gz"
        with gzip.open(log, "wt", encoding="utf-8") as handle:
            handle.writelines(FAILED.format(s=i) + "\n" for i in range(5))
        code, report = run_json(capsys, str(log))
        assert code == EXIT_FINDINGS
        assert report["findings"][0]["failure_count"] == 5

    def test_stdin(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        text = "".join(FAILED.format(s=i) + "\n" for i in range(5))
        monkeypatch.setattr("sys.stdin", io.StringIO(text))
        code, report = run_json(capsys, "-")
        assert code == EXIT_FINDINGS
        assert report["source"] == "-"

    def test_invalid_utf8_bytes_do_not_crash(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        log = tmp_path / "auth.log"
        lines = [FAILED.format(s=i).encode() for i in range(5)]
        lines.insert(2, b"Nov 14 03:10:02 srv01 sshd[1]: \xff\xfe\x80 lixo binario")
        log.write_bytes(b"\n".join(lines) + b"\n")
        code, report = run_json(capsys, str(log))
        assert code == EXIT_FINDINGS
        assert report["findings"][0]["failure_count"] == 5


class TestErrors:
    def test_missing_file(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        code, out, err = run(capsys, str(tmp_path / "nao_existe.log"))
        assert code == EXIT_ERROR
        assert out == ""
        assert "não foi possível ler" in err

    def test_invalid_timezone(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, _, err = run(capsys, sample("spraying.log"), "--tz", "Marte/Olympus")
        assert code == EXIT_ERROR
        assert "fuso horário desconhecido" in err

    @pytest.mark.parametrize(
        "flag", ["--threshold", "--window", "--spray-users", "--success-after"]
    )
    @pytest.mark.parametrize("value", ["0", "-3", "abc"])
    def test_invalid_numbers_are_rejected(
        self, capsys: pytest.CaptureFixture[str], flag: str, value: str
    ) -> None:
        with pytest.raises(SystemExit) as exc_info:
            main(["bruteforce", sample("spraying.log"), flag, value])
        assert exc_info.value.code == EXIT_ERROR
