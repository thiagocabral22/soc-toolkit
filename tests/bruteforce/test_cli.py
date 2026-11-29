from __future__ import annotations

import gzip
import io
import json
from pathlib import Path

import pytest

from soc_toolkit.bruteforce import cli as bruteforce_cli
from soc_toolkit.bruteforce.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS
from soc_toolkit.cli import DEBUG_ENV, main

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


WIN_FAILED = {
    "EventID": 4625,
    "TimeCreated": "2026-11-14T03:10:01Z",
    "TargetUserName": "Administrator",
    "IpAddress": "203.0.113.77",
    "LogonType": 10,
}
WIN_CSV_HEADER = '"EventID","TimeCreated","TargetUserName","IpAddress","LogonType"'


class TestWindowsFormats:
    @pytest.mark.parametrize(
        ("name", "fmt", "expected"),
        [
            (
                "windows_rdp_and_success.json",
                "windows-json",
                [
                    ("success_after_failures", "198.51.100.23", "critical"),
                    ("brute_force", "203.0.113.77", "high"),
                ],
            ),
            (
                "windows_spraying.csv",
                "windows-csv",
                [("password_spraying", "192.0.2.150", "high")],
            ),
            (
                "windows_wazuh_alerts.json",
                "windows-json",
                [("brute_force", "2001:db8::77", "medium")],
            ),
        ],
    )
    def test_sample(
        self,
        capsys: pytest.CaptureFixture[str],
        name: str,
        fmt: str,
        expected: list[tuple[str, str, str]],
    ) -> None:
        code, report = run_json(capsys, sample(name), "--format", fmt)
        got = [(f["kind"], f["ip"], f["severity"]) for f in report["findings"]]
        assert got == expected
        assert code == EXIT_FINDINGS
        assert report["format"] == fmt
        assert report["assumed_year"] is None

    def test_newest_first_sample_still_finds_success_after_failures(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        path = sample("windows_rdp_and_success.json")
        _, report = run_json(capsys, path, "--format", "windows-json")
        critical = report["findings"][0]
        # "Maria.Silva" e "maria.silva" são a mesma conta: o usuário estava entre os alvos.
        assert critical["compromised_user"] == "maria.silva"
        assert critical["user_was_targeted"] is True
        # Evidência em ordem cronológica: no arquivo (mais novo primeiro), as linhas decrescem.
        assert critical["evidence_lines"] == sorted(critical["evidence_lines"], reverse=True)

    def test_spraying_sample_stats(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, report = run_json(capsys, sample("windows_spraying.csv"), "--format", "windows-csv")
        # 7 falhas pela rede, 2 logons locais (irrelevantes), 1 data em formato local (malformada)
        assert report["stats"] == {
            "lines": 10,
            "events": 7,
            "irrelevant": 2,
            "malformed": 1,
            "malformed_examples": [11],
        }

    def test_text_report_says_records(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, out, _ = run(capsys, sample("windows_spraying.csv"), "--format", "windows-csv")
        assert "(formato windows-csv)" in out
        assert "Registros: 10 |" in out
        assert "malformados: 1" in out
        assert "ano assumido" not in out

    def test_linux_report_unchanged(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, out, _ = run(capsys, sample("spraying.log"), "--year", "2026")
        assert "(formato linux)" in out
        assert "Linhas: " in out
        assert "ano assumido para linhas sem ano: 2026" in out

    @pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16"])
    def test_powershell_encodings(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path, encoding: str
    ) -> None:
        # PowerShell 5.1: Export-Csv -Encoding UTF8 grava BOM; Out-File grava UTF-16.
        rows = [WIN_CSV_HEADER]
        rows += [
            f'"4625","2026-11-14T03:10:0{i}Z","Administrator","203.0.113.77","10"' for i in range(5)
        ]
        csv_file = tmp_path / "eventos.csv"
        csv_file.write_bytes(("\r\n".join(rows) + "\r\n").encode(encoding))
        code, report = run_json(capsys, str(csv_file), "--format", "windows-csv")
        assert code == EXIT_FINDINGS
        assert report["stats"]["malformed"] == 0
        assert report["findings"][0]["users"] == ["administrator"]

    def test_gzip_json(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        path = tmp_path / "eventos.json.gz"
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            json.dump([WIN_FAILED] * 5, handle)
        code, _ = run_json(capsys, str(path), "--format", "windows-json")
        assert code == EXIT_FINDINGS

    def test_stdin_json_lines(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        text = "".join(json.dumps(WIN_FAILED) + "\n" for _ in range(5))
        monkeypatch.setattr("sys.stdin", io.StringIO(text))
        code, _ = run_json(capsys, "-", "--format", "windows-json")
        assert code == EXIT_FINDINGS

    def test_year_is_ignored_with_warning(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out, err = run(
            capsys, sample("windows_spraying.csv"), "--format", "windows-csv", "--year", "2020"
        )
        assert code == EXIT_FINDINGS
        assert "--year só vale para --format linux" in err
        assert "2026-11-14" in out

    def test_wrong_schema_warns(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        # Get-WinEvent | ConvertTo-Json "cru": tem Id e TimeCreated, mas não IpAddress.
        raw = tmp_path / "cru.json"
        raw.write_text(
            json.dumps([{"Id": 4625, "TimeCreated": "/Date(1794625801123)/", "Properties": []}]),
            encoding="utf-8",
        )
        code, _, err = run(capsys, str(raw), "--format", "windows-json")
        assert code == EXIT_CLEAN
        assert "nenhum evento 4625/4624 com IP de origem" in err

    def test_auth_log_read_as_windows_json_warns(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, _, err = run(capsys, sample("spraying.log"), "--format", "windows-json")
        assert code == EXIT_CLEAN
        assert "docs/bruteforce.md" in err

    def test_csv_without_required_columns_is_an_error(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        bad = tmp_path / "visualizador.csv"
        bad.write_text(
            "Keywords,Date and Time,Source,Event ID,Task Category\n"
            "Audit Failure,14/11/2026 03:10:01,Microsoft-Windows-Security-Auditing,4625,Logon\n",
            encoding="utf-8",
        )
        code, out, err = run(capsys, str(bad), "--format", "windows-csv")
        assert code == EXIT_ERROR
        assert out == ""
        assert "Visualizador de Eventos" in err

    def test_terminal_escapes_in_usernames_are_neutralized(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        # TargetUserName é escolhido pelo atacante: um ESC[2J limparia a tela do analista.
        esc = chr(27)
        events = [dict(WIN_FAILED, TargetUserName=f"adm{esc}[2J{i}") for i in range(5)]
        events.append(dict(WIN_FAILED, EventID=4624, TargetUserName=f"adm{esc}[2J0"))
        path = tmp_path / "eventos.json"
        path.write_text(json.dumps(events), encoding="utf-8")
        _, out, _ = run(capsys, str(path), "--format", "windows-json")
        assert esc not in out
        assert "adm<U+001B>[2j0" in out  # o parser do Windows já pôs em minúsculas

    def test_unknown_format_is_rejected(self) -> None:
        with pytest.raises(SystemExit) as exc_info:
            main(["bruteforce", sample("spraying.log"), "--format", "evtx"])
        assert exc_info.value.code == EXIT_ERROR


class TestBrokenInputNeverLooksLikeFindings:
    """Falha é sempre código 2. O código 1 significa "há achados" e dispara alerta."""

    def _gzip_log(self) -> bytes:
        lines = "\n".join(FAILED.format(s=s % 60) for s in range(400))
        return gzip.compress(lines.encode())

    def test_truncated_gzip(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        path = tmp_path / "auth.log.1.gz"
        data = self._gzip_log()
        path.write_bytes(data[: len(data) // 2])  # cópia interrompida
        code, out, err = run(capsys, str(path), "--year", "2026")
        assert code == EXIT_ERROR
        assert out == ""  # nada de relatório parcial
        assert "truncado ou corrompido" in err

    def test_corrupted_gzip(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        path = tmp_path / "auth.log.2.gz"
        data = bytearray(self._gzip_log())
        middle = len(data) // 2
        data[middle : middle + 8] = b"\xff" * 8
        path.write_bytes(bytes(data))
        code, _, err = run(capsys, str(path), "--year", "2026")
        assert code == EXIT_ERROR
        assert "truncado ou corrompido" in err

    def test_unexpected_exception_is_exit_code_2(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def boom(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError("falha simulada")

        # Uma exceção não tratada terminaria o Python com código 1 ("há achados").
        monkeypatch.setattr(bruteforce_cli, "BruteForceDetector", boom)
        monkeypatch.delenv(DEBUG_ENV, raising=False)
        code, out, err = run(capsys, sample("bruteforce.log"))
        assert code == EXIT_ERROR
        assert out == ""
        assert "erro inesperado (RuntimeError): falha simulada" in err

    def test_debug_variable_shows_the_traceback(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def boom(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError("falha simulada")

        monkeypatch.setattr(bruteforce_cli, "BruteForceDetector", boom)
        monkeypatch.setenv(DEBUG_ENV, "1")
        with pytest.raises(RuntimeError):
            run(capsys, sample("bruteforce.log"))
