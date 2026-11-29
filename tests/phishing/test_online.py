"""Consultas online com transporte FALSO: nenhum teste aqui acessa a rede."""

from __future__ import annotations

import http.client as http_client
import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest

from soc_toolkit.phishing.analyzer import OnlineOptions, analyze_email
from soc_toolkit.phishing.online import http
from soc_toolkit.phishing.online.http import HttpResponse, OnlineError, check_url
from soc_toolkit.phishing.online.lookups import Target, run_lookups
from soc_toolkit.phishing.online.providers import LookupStatus, Rdap, URLhaus, VirusTotal
from soc_toolkit.phishing.report import render_json, render_text
from soc_toolkit.phishing.urls.heuristics import UrlContext

from helpers import PHISHING_SAMPLES

SECRET = "CHAVE-FICTICIA-NAO-PODE-VAZAR"
SHA = "a" * 64


class FakeTransport:
    """Responde por prefixo de URL e guarda cada chamada."""

    def __init__(self, routes: dict[str, tuple[int, object]] | None = None) -> None:
        self.routes = routes or {}
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

    def __call__(
        self, method: str, url: str, headers: Mapping[str, str], body: bytes | None
    ) -> HttpResponse:
        check_url(url)  # o transporte falso respeita a mesma trava do real
        self.calls.append((method, url, dict(headers), body))
        for prefix, (status, payload) in self.routes.items():
            if url.startswith(prefix):
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                return HttpResponse(status, data)
        return HttpResponse(404, b"{}")


def vt_stats(malicious: int) -> dict[str, object]:
    stats = {"malicious": malicious, "suspicious": 0, "harmless": 60, "undetected": 10}
    return {"data": {"attributes": {"last_analysis_stats": stats}}}


class TestVirusTotal:
    @pytest.mark.parametrize(
        ("malicious", "status"), [(5, LookupStatus.MALICIOUS), (1, LookupStatus.CLEAN)]
    )
    def test_domain(self, malicious: int, status: LookupStatus) -> None:
        fake = FakeTransport({http_url("/domains/golpe.test"): (200, vt_stats(malicious))})
        lookup = VirusTotal(SECRET, fake).lookup("golpe.test", "domain")
        assert lookup.status is status
        assert lookup.detail.startswith(f"{malicious} de ")
        method, _, headers, body = fake.calls[0]
        assert (method, headers["x-apikey"], body) == ("GET", SECRET, None)

    @pytest.mark.parametrize(
        ("kind", "path"), [("ip", "/ip_addresses/203.0.113.5"), ("file", f"/files/{SHA}")]
    )
    def test_endpoints(self, kind: str, path: str) -> None:
        fake = FakeTransport()
        target = SHA if kind == "file" else "203.0.113.5"
        lookup = VirusTotal(SECRET, fake).lookup(target, kind)
        assert fake.calls[0][1] == http_url(path)
        assert lookup.status is LookupStatus.UNKNOWN  # 404: nunca submete para análise

    @pytest.mark.parametrize(
        ("status", "detail"),
        [(401, "chave de API inválida"), (429, "limite de consultas atingido"), (500, "HTTP 500")],
    )
    def test_http_errors(self, status: int, detail: str) -> None:
        fake = FakeTransport({http_url("/domains/"): (status, {})})
        lookup = VirusTotal(SECRET, fake).lookup("golpe.test", "domain")
        assert (lookup.status, lookup.detail) == (LookupStatus.ERROR, detail)

    def test_non_json_and_network_errors(self) -> None:
        fake = FakeTransport({http_url("/domains/"): (200, b"<html>")})
        assert VirusTotal(SECRET, fake).lookup("a.test", "domain").status is LookupStatus.ERROR

        def broken(*_: object) -> HttpResponse:
            raise OnlineError("falha de rede: timeout")

        lookup = VirusTotal(SECRET, broken).lookup("a.test", "domain")
        assert (lookup.status, lookup.detail) == (LookupStatus.ERROR, "falha de rede: timeout")


def http_url(path: str) -> str:
    return "https://www.virustotal.com/api/v3" + path


class TestURLhaus:
    def test_listed_host(self) -> None:
        fake = FakeTransport(
            {"https://urlhaus-api.abuse.ch/v1/host/": (200, {"query_status": "ok", "url_count": 3})}
        )
        lookup = URLhaus(SECRET, fake).lookup("golpe.test", "domain")
        assert lookup.status is LookupStatus.LISTED
        method, _, headers, body = fake.calls[0]
        assert (method, headers["Auth-Key"]) == ("POST", SECRET)
        assert parse_qs((body or b"").decode()) == {"host": ["golpe.test"]}

    def test_not_listed_payload(self) -> None:
        fake = FakeTransport(
            {"https://urlhaus-api.abuse.ch/v1/payload/": (200, {"query_status": "no_results"})}
        )
        lookup = URLhaus(SECRET, fake).lookup(SHA, "file")
        assert lookup.status is LookupStatus.UNKNOWN
        assert parse_qs((fake.calls[0][3] or b"").decode()) == {"sha256_hash": [SHA]}


class TestRdap:
    def test_registration_date(self) -> None:
        body = {"events": [{"eventAction": "registration", "eventDate": "2026-11-10T12:00:00Z"}]}
        fake = FakeTransport({"https://rdap.org/domain/": (200, body)})
        lookup = Rdap(fake).lookup("golpe.test")
        assert lookup.data == {"registered": "2026-11-10T12:00:00+00:00"}

    def test_unknown_domain(self) -> None:
        assert Rdap(FakeTransport()).lookup("nada.test").status is LookupStatus.UNKNOWN


class TestRunLookups:
    def test_without_keys_only_rdap_runs(self) -> None:
        fake = FakeTransport()
        result = run_lookups(
            [Target("golpe.test", "domain", "link"), Target(SHA, "file", "anexo")],
            vt_key=None,
            urlhaus_key=None,
            transport=fake,
        )
        assert [urlsplit(url).hostname for _, url, _, _ in fake.calls] == ["rdap.org"]
        assert any("VIRUSTOTAL_API_KEY" in note for note in result.notes)
        assert any("URLHAUS_AUTH_KEY" in note for note in result.notes)

    def test_limit_and_dedupe(self) -> None:
        fake = FakeTransport()
        targets = [Target(f"d{i}.test", "domain", "link") for i in range(5)]
        targets.append(Target("d0.test", "domain", "remetente"))  # repetido
        result = run_lookups(
            targets, vt_key=SECRET, urlhaus_key=None, max_lookups=2, transport=fake
        )
        vt_calls = [url for _, url, _, _ in fake.calls if "virustotal" in url]
        assert vt_calls == [http_url("/domains/d0.test"), http_url("/domains/d1.test")]
        assert any("3 consulta(s) não feita(s)" in note for note in result.notes)

    def _new_domain(self, email_date: datetime | None, now: datetime) -> list[str]:
        """Evidências de "domínio novo" para um domínio registrado em 10/11/2026."""
        body = {"events": [{"eventAction": "registration", "eventDate": "2026-11-10T00:00:00Z"}]}
        fake = FakeTransport({"https://rdap.org/": (200, body)})
        result = run_lookups(
            [Target("golpe.test", "domain", "link")],
            vt_key=None, urlhaus_key=None, reference=email_date, transport=fake, now=now,
        )  # fmt: skip
        return [r.evidence for r in result.reasons if r.code == "online_new_domain"]

    def test_domain_new_today(self) -> None:
        found = self._new_domain(None, now=datetime(2026, 11, 14, tzinfo=UTC))
        assert len(found) == 1 and "4 dia(s) antes desta análise" in found[0]

    def test_old_email_from_a_domain_that_was_new_back_then(self) -> None:
        # Analisado meses depois: hoje o domínio já é velho, mas no dia do
        # e-mail tinha 4 dias.
        found = self._new_domain(
            datetime(2026, 11, 14, tzinfo=UTC), now=datetime(2027, 6, 1, tzinfo=UTC)
        )
        assert len(found) == 1 and "4 dia(s) antes do e-mail" in found[0]

    def test_old_domain_is_not_flagged(self) -> None:
        later = datetime(2027, 6, 1, tzinfo=UTC)
        assert self._new_domain(later, now=later) == []

    def test_forged_future_date_header_does_not_hide_a_new_domain(self) -> None:
        # O cabeçalho Date é escrito pelo remetente. Antes, "Date: 2030" fazia
        # o domínio parecer velho e o alerta sumia.
        now = datetime(2026, 11, 14, tzinfo=UTC)
        assert len(self._new_domain(datetime(2030, 1, 1, tzinfo=UTC), now=now)) == 1

    def test_forged_past_date_header_does_not_hide_a_new_domain(self) -> None:
        # Data anterior ao registro: a idade "no e-mail" fica negativa.
        now = datetime(2026, 11, 14, tzinfo=UTC)
        assert len(self._new_domain(datetime(2001, 1, 1, tzinfo=UTC), now=now)) == 1


class TestPrivacy:
    def analyze_sample(self, fake: FakeTransport, name: str) -> str:
        data = (PHISHING_SAMPLES / name).read_bytes()
        online = OnlineOptions(vt_key=SECRET, urlhaus_key=SECRET, max_lookups=10, transport=fake)
        report = analyze_email(data, name, UrlContext.load(), online)
        return render_text(report) + render_json(report)

    def test_only_domains_ips_and_hashes_leave_the_machine(self) -> None:
        fake = FakeTransport()
        self.analyze_sample(fake, "paypal_link_falso.eml")
        assert fake.calls
        for _, url, _, body in fake.calls:
            sent = url + (body or b"").decode()
            assert urlsplit(url).hostname in http.ALLOWED_HOSTS
            # caminho e token da URL de phishing nunca são enviados
            assert "verificar" not in sent and "AB12" not in sent and "/entrar" not in sent

    def test_attachments_are_looked_up_by_hash_never_uploaded(self) -> None:
        fake = FakeTransport()
        self.analyze_sample(fake, "correios_anexo.eml")
        file_calls = [c for c in fake.calls if "/files/" in c[1] or "/payload/" in c[1]]
        assert file_calls
        for method, _, _, body in fake.calls:
            assert method in {"GET", "POST"}
            assert b"MZ" not in (body or b"")  # o conteúdo do anexo não sai daqui

    def test_api_key_never_appears_in_the_report(self) -> None:
        fake = FakeTransport({http_url("/domains/"): (200, vt_stats(9))})
        output = self.analyze_sample(fake, "paypal_link_falso.eml")
        assert SECRET not in output
        assert "online_malicious" in output


class TestTransportSafety:
    @pytest.mark.parametrize(
        "url",
        ["http://www.virustotal.com/x", "https://golpe.test/x", "https://rdap.org.golpe.test/"],
    )
    def test_only_known_https_hosts(self, url: str) -> None:
        with pytest.raises(OnlineError):
            check_url(url)

    def test_redirect_with_api_key_is_refused(self) -> None:
        handler = http._SafeRedirects()
        req = urllib.request.Request(http_url("/domains/a.test"), headers={"x-apikey": SECRET})
        with pytest.raises(OnlineError, match="chave de API"):
            handler.redirect_request(req, None, 302, "Found", {}, "https://outro.test/")

    def test_redirect_must_stay_on_https(self) -> None:
        handler = http._SafeRedirects()
        req = urllib.request.Request("https://rdap.org/domain/a.test")
        with pytest.raises(OnlineError, match="HTTPS"):
            handler.redirect_request(req, None, 302, "Found", {}, "http://rdap.registro.test/")
        ok = handler.redirect_request(req, None, 302, "Found", {}, "https://rdap.registro.test/")
        assert ok is not None and ok.full_url == "https://rdap.registro.test/"

    def test_http_error_becomes_response(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_open(request: urllib.request.Request, timeout: float) -> object:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)  # type: ignore[arg-type]

        monkeypatch.setattr(http._OPENER, "open", fake_open)
        response = http.urllib_transport("GET", "https://rdap.org/domain/a.test", {}, None)
        assert response.status == 404

    def test_cut_response_becomes_online_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # IncompleteRead não é OSError: antes ele escapava e derrubava a análise.
        def fake_open(request: urllib.request.Request, timeout: float) -> object:
            raise http_client.IncompleteRead(b"{", 100)

        monkeypatch.setattr(http._OPENER, "open", fake_open)
        with pytest.raises(OnlineError, match="falha de rede"):
            http.urllib_transport("GET", "https://rdap.org/domain/a.test", {}, None)

    def test_network_error_becomes_online_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_open(request: urllib.request.Request, timeout: float) -> object:
            raise urllib.error.URLError("sem rede")

        monkeypatch.setattr(http._OPENER, "open", fake_open)
        with pytest.raises(OnlineError, match="falha de rede: sem rede"):
            http.urllib_transport("GET", "https://rdap.org/domain/a.test", {}, None)
