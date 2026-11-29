from __future__ import annotations

import io
import json
import socket
from pathlib import Path

import pytest

from soc_toolkit.cli import main
from soc_toolkit.phishing import message as message_module
from soc_toolkit.phishing.cli import EXIT_ERROR, EXIT_LOW, EXIT_SUSPICIOUS
from soc_toolkit.phishing.online import http

from helpers import PHISHING_SAMPLES, build_email

ESC = chr(27)


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = main(["phishing", *args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def run_json(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict]:
    code, out, _ = run(capsys, *args, "--json")
    return code, json.loads(out)


def sample(name: str) -> str:
    return str(PHISHING_SAMPLES / name)


class TestSamples:
    @pytest.mark.parametrize(
        ("name", "level", "must_have"),
        [
            ("legitimo_newsletter.eml", "baixo", set()),
            (
                "paypal_link_falso.eml",
                "alto",
                {"sender_lookalike", "url_lookalike", "link_text_mismatch", "dmarc_fail",
                 "spf_fail", "reply_to_mismatch", "display_name_brand"},
            ),
            (
                "correios_anexo.eml",
                "alto",
                {"attachment_double_extension", "attachment_type_mismatch", "attachment_html",
                 "spf_softfail"},
            ),
            (
                "microsoft_punycode.eml",
                "alto",
                {"url_punycode", "url_numeric_ip", "url_userinfo", "sender_lookalike",
                 "received_out_of_order"},
            ),
            ("malformado.eml", "médio", {"from_missing", "url_ip", "url_nonstandard_port"}),
        ],
    )  # fmt: skip
    def test_sample(
        self, capsys: pytest.CaptureFixture[str], name: str, level: str, must_have: set[str]
    ) -> None:
        code, report = run_json(capsys, sample(name))
        assert report["level"] == level
        assert must_have <= {r["code"] for r in report["reasons"]}
        assert code == (EXIT_LOW if level == "baixo" else EXIT_SUSPICIOUS)

    def test_legitimate_email_has_no_reason_at_all(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _, report = run_json(capsys, sample("legitimo_newsletter.eml"))
        assert (report["score"], report["reasons"]) == (0, [])
        assert report["headers"]["authentication"]["dmarc"] == "pass"

    def test_forged_authentication_results_is_ignored(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # A amostra tem um Authentication-Results falso com spf=pass mais abaixo.
        _, report = run_json(capsys, sample("paypal_link_falso.eml"))
        assert report["headers"]["authentication"]["spf"] == "fail"

    def test_malformed_sample_lists_defects(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, report = run_json(capsys, sample("malformado.eml"))
        assert "CloseBoundaryNotFoundDefect" in report["defects"]
        assert report["headers"]["subject"] == "=?utf-8?b?!!!quebrado?="


class TestOutput:
    def test_json_schema(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, report = run_json(capsys, sample("correios_anexo.eml"))
        assert set(report) >= {
            "tool", "version", "source", "score", "level", "reasons", "mitre_attack",
            "headers", "attachments", "links", "online", "defects", "problems",
        }  # fmt: skip
        assert report["online"] is None
        exe = report["attachments"][0]
        assert exe["filename"] == "fatura_2026.pdf.exe"
        assert exe["detected_type"] == "executável Windows (PE)"
        assert len(exe["sha256"]) == 64
        reason = report["reasons"][0]
        assert set(reason) == {
            "code", "weight", "category", "message", "evidence", "occurrences", "mitre_attack",
        }  # fmt: skip

    def test_json_keeps_original_and_defanged_url(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, report = run_json(capsys, sample("paypal_link_falso.eml"))
        link = report["links"][0]
        assert link["url"] == "http://paypa1.test/login/verificar?c=AB12"
        assert link["defanged"] == "hxxp://paypa1[.]test/login/verificar?c=AB12"

    @pytest.mark.parametrize("name", [p.name for p in sorted(PHISHING_SAMPLES.glob("*.eml"))])
    def test_text_output_never_has_a_live_link(
        self, capsys: pytest.CaptureFixture[str], name: str
    ) -> None:
        _, out, _ = run(capsys, sample(name))
        assert "http://" not in out and "https://" not in out
        assert "Indício para investigação, não veredito" in out

    def test_terminal_escapes_are_neutralized(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        eml = tmp_path / "ansi.eml"
        raw = build_email(
            headers={"Subject": f"oi {ESC}[2J{ESC}[31mFALSO"},
            attachments=[(f"fatura{chr(0x202E)}fdp.exe", "application/octet-stream", b"MZ")],
        )
        eml.write_bytes(raw)
        _, out, _ = run(capsys, str(eml))
        assert ESC not in out and chr(0x202E) not in out
        assert "<U+001B>[2J" in out and "<U+202E>" in out


class TestInputs:
    def test_stdin(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        data = (PHISHING_SAMPLES / "paypal_link_falso.eml").read_bytes()
        stdin = io.TextIOWrapper(io.BytesIO(data))
        monkeypatch.setattr("sys.stdin", stdin)
        code, report = run_json(capsys, "-")
        assert code == EXIT_SUSPICIOUS
        assert report["source"] == "-"

    def test_missing_file(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        code, out, err = run(capsys, str(tmp_path / "nao_existe.eml"))
        assert (code, out) == (EXIT_ERROR, "")
        assert "não foi possível ler" in err

    def test_file_too_big(
        self,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(message_module, "MAX_BYTES", 100)
        big = tmp_path / "grande.eml"
        big.write_bytes(b"x" * 101)
        code, _, err = run(capsys, str(big))
        assert code == EXIT_ERROR
        assert "passa de" in err

    def test_deeply_nested_mime_is_an_error_not_a_crash(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        # Milhares de partes uma dentro da outra estouram a recursão do parser
        # da biblioteca padrão. Antes: RecursionError e código de saída 1.
        layers = b"".join(
            b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i)
            for i in range(3000)
        )
        path = tmp_path / "aninhado.eml"
        path.write_bytes(b"From: a@b.test\r\n" + layers + b"Content-Type: text/plain\r\n\r\nx")
        code, out, err = run(capsys, str(path))
        assert (code, out) == (EXIT_ERROR, "")
        assert "aninhamento excessivo" in err

    def test_too_many_parts_are_capped_and_reported(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(message_module, "MAX_PARTS", 5)
        parts = b"".join(
            b"--B\r\nContent-Type: text/plain\r\n\r\nhttp://site%d.test/\r\n" % i for i in range(10)
        )
        path = tmp_path / "partes.eml"
        path.write_bytes(
            b"From: a@b.test\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n"
            + parts
            + b"--B--\r\n"
        )
        _, report = run_json(capsys, str(path))
        assert any("mais de 5 partes MIME" in p for p in report["problems"])

    def test_huge_subject_is_clipped_in_text_output(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        path = tmp_path / "assunto.eml"
        path.write_bytes(b"From: a@b.test\r\nSubject: " + b"a" * 200_000 + b"\r\n\r\nx")
        _, out, _ = run(capsys, str(path))
        subject_line = next(line for line in out.splitlines() if line.startswith("Assunto:"))
        assert len(subject_line) < 250 and subject_line.endswith("...")

    def test_extra_brands(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        brands = tmp_path / "marcas.json"
        brands.write_text(
            json.dumps([{"name": "Loja Exemplo", "domains": ["lojaexemplo.example"],
                         "keywords": ["lojaexemplo"]}]),
            encoding="utf-8",
        )  # fmt: skip
        eml = tmp_path / "x.eml"
        eml.write_bytes(build_email(sender='"Loja Exemplo" <sac@lojaexempl0.test>'))
        _, report = run_json(capsys, str(eml), "--brands", str(brands))
        assert {"display_name_brand", "sender_lookalike"} <= {r["code"] for r in report["reasons"]}

    def test_invalid_brands_file(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        brands = tmp_path / "marcas.json"
        brands.write_text("{quebrado", encoding="utf-8")
        code, _, err = run(capsys, sample("legitimo_newsletter.eml"), "--brands", str(brands))
        assert code == EXIT_ERROR
        assert "lista de marcas" in err

    def test_negative_max_lookups_is_rejected(self) -> None:
        with pytest.raises(SystemExit) as exc_info:
            main(["phishing", sample("malformado.eml"), "--max-lookups", "-1"])
        assert exc_info.value.code == EXIT_ERROR


class TestNetwork:
    @pytest.fixture
    def no_network(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def blocked(*_: object, **__: object) -> None:
            raise AssertionError("tentativa de acesso à rede no modo offline")

        monkeypatch.setattr(socket.socket, "connect", blocked)
        monkeypatch.setattr(socket, "create_connection", blocked)
        monkeypatch.setattr(socket, "getaddrinfo", blocked)

    @pytest.mark.parametrize("name", [p.name for p in sorted(PHISHING_SAMPLES.glob("*.eml"))])
    def test_offline_never_touches_the_network(
        self, capsys: pytest.CaptureFixture[str], no_network: None, name: str
    ) -> None:
        code, _, _ = run(capsys, sample(name))
        assert code in {EXIT_LOW, EXIT_SUSPICIOUS}

    def test_online_uses_the_transport(
        self,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        no_network: None,
    ) -> None:
        calls: list[str] = []

        def fake(method: str, url: str, headers: object, body: object) -> http.HttpResponse:
            http.check_url(url)
            calls.append(url)
            return http.HttpResponse(404, b"{}")

        monkeypatch.setattr(http, "urllib_transport", fake)
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
        monkeypatch.chdir(tmp_path)  # sem .env aqui
        code, out, _ = run(capsys, sample("paypal_link_falso.eml"), "--online")
        assert code == EXIT_SUSPICIOUS
        assert calls and all(url.startswith("https://rdap.org/domain/") for url in calls)
        assert "VirusTotal pulado: defina VIRUSTOTAL_API_KEY" in out
