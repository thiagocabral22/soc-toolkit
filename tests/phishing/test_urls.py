from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from soc_toolkit.phishing.urls.brands import (
    Brand,
    MatchKind,
    default_brands,
    edit_distance,
    load_brands,
    match_display_name,
    match_host,
    match_label,
    parse_brands,
    skeletons,
)
from soc_toolkit.phishing.urls.defang import defang_email, defang_text, defang_url
from soc_toolkit.phishing.urls.heuristics import UrlContext, analyze_url
from soc_toolkit.phishing.urls.parse import (
    clean_url,
    parse_ipv4_like,
    parse_url,
    registrable_domain,
)

CYRILLIC_O = chr(0x043E)
LOJA = Brand("Loja Exemplo", ("lojaexemplo.example",), ("lojaexemplo",))


def codes(url: str, ctx: UrlContext | None = None) -> list[str]:
    parsed = parse_url(url)
    assert parsed is not None, url
    return [r.code for r in analyze_url(parsed, ctx or UrlContext.load())]


class TestParse:
    @pytest.mark.parametrize(
        ("host", "expected"),
        [
            ("login.exemplo.com.br", "exemplo.com.br"),
            ("a.b.example.co.uk", "example.co.uk"),
            ("www.example.com", "example.com"),
            ("paypa1.test", "paypa1.test"),
            ("com.br", "com.br"),
            ("localhost", "localhost"),
        ],
    )
    def test_registrable_domain(self, host: str, expected: str) -> None:
        assert registrable_domain(host) == expected

    def test_parts(self) -> None:
        url = parse_url("HTTPS://User:pw@Login.Paypal.com.Verificar.Example.NET.:8443/a/b?c=1")
        assert url is not None
        assert (url.scheme, url.host, url.port) == (
            "https",
            "login.paypal.com.verificar.example.net",
            8443,
        )
        assert url.has_userinfo
        assert url.registrable_domain == "example.net"
        assert url.subdomain_labels == ("login", "paypal", "com", "verificar")

    def test_www_without_scheme(self) -> None:
        url = parse_url("www.lojaexemplo.example/ofertas")
        assert url is not None and url.host == "www.lojaexemplo.example"

    @pytest.mark.parametrize(
        "raw", ["", "/relativo", "mailto:a@example.com", "texto", "http://", "http://[::1"]
    )
    def test_not_a_usable_url(self, raw: str) -> None:
        assert parse_url(raw) is None

    def test_script_scheme_keeps_scheme(self) -> None:
        url = parse_url("JavaScript:alert(1)")
        assert url is not None and (url.scheme, url.host) == ("javascript", "")

    def test_ipv6_literal_with_port(self) -> None:
        url = parse_url("http://[2001:db8::7]:8080/x")
        assert url is not None and (url.ip, url.port, url.ip_obfuscated) == (
            "2001:db8::7",
            8080,
            False,
        )

    @pytest.mark.parametrize(
        ("host", "expected"),
        [
            ("3405803777", "203.0.113.1"),
            ("0xCB007101", "203.0.113.1"),
            ("0313.0.0161.1", "203.0.113.1"),
            ("203.0.28929", "203.0.113.1"),  # 3 partes: a última ocupa 2 bytes (113*256+1)
            ("203.0.113.1", "203.0.113.1"),
            ("256.1.1.1", None),
            ("1.2.3.4.5", None),
            ("08.1.1.1", None),  # 08 não é octal válido
            ("example", None),
        ],
    )
    def test_ipv4_notations(self, host: str, expected: str | None) -> None:
        assert parse_ipv4_like(host) == expected

    def test_obfuscated_ip_is_flagged_as_such(self) -> None:
        url = parse_url("http://3405803777/office")
        assert url is not None and (url.ip, url.ip_obfuscated) == ("203.0.113.1", True)

    @pytest.mark.parametrize(
        ("raw", "host", "userinfo"),
        [
            ("http://golpe.test\\@banco.example/", "golpe.test", False),
            ("HTTP:\\\\golpe.test\\x", "golpe.test", False),
            ("http://%70aypa1.test/", "paypa1.test", False),
            ("http://pay\tpa1.test/", "paypa1.test", False),
            ("http://banco.example%2f@golpe.test/", "golpe.test", True),
        ],
    )
    def test_host_is_read_the_way_the_browser_reads_it(
        self, raw: str, host: str, userinfo: bool
    ) -> None:
        url = parse_url(raw)
        assert url is not None and (url.host, url.has_userinfo) == (host, userinfo)

    def test_backslash_in_query_is_kept(self) -> None:
        assert clean_url("http://a.test/x?q=c:\\temp") == "http://a.test/x?q=c:\\temp"

    def test_unicode_host_becomes_punycode(self) -> None:
        url = parse_url(f"http://micr{CYRILLIC_O}soft.test/login")
        assert url is not None
        assert url.host == "xn--micrsoft-qbh.test"
        assert url.unicode_host == f"micr{CYRILLIC_O}soft.test"


class TestDefang:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://login.site.test/a.php?x=1", "hxxps://login[.]site[.]test/a.php?x=1"),
            ("http://a.test@203.0.113.9/", "hxxp://a[.]test[@]203[.]0[.]113[.]9/"),
            ("ftp://arquivos.test/x", "fxp://arquivos[.]test/x"),
            ("www.site.test/x", "www[.]site[.]test/x"),
        ],
    )
    def test_defang_url(self, url: str, expected: str) -> None:
        assert defang_url(url) == expected

    def test_defang_email_and_text(self) -> None:
        assert defang_email("ana@destino.example") == "ana[@]destino[.]example"
        text = "veja http://golpe.test/x e fale com suporte@golpe.test"
        assert defang_text(text) == "veja hxxp://golpe[.]test/x e fale com suporte[@]golpe[.]test"

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            # O navegador ignora tab e quebra de linha; antes, o defang
            # levantava ValueError e derrubava o relatório inteiro.
            ("http://pay\tpa1.test/x", "hxxp://paypa1[.]test/x"),
            ("http://paypa1.te\nst/login", "hxxp://paypa1[.]test/login"),
            ("\x01 http://golpe.test", "hxxp://golpe[.]test"),
            # Barra invertida encerra o host no navegador.
            ("http://golpe.test\\@banco.example/x", "hxxp://golpe[.]test/@banco.example/x"),
            ("http:/golpe.test/x", "hxxp://golpe[.]test/x"),
            # Redirecionador aberto: a URL de destino também precisa ser desarmada.
            (
                "https://site.test/ir?para=https://golpe.test/a.b",
                "hxxps://site[.]test/ir?para=hxxps://golpe[.]test/a.b",
            ),
        ],
    )
    def test_defang_hostile_urls(self, url: str, expected: str) -> None:
        assert defang_url(url) == expected

    def test_defang_never_raises(self) -> None:
        for url in ["http://[::1", "http://[zz]/", "//golpe.test/x", "http://", "\x00" * 5]:
            assert "golpe.test" not in defang_url(url)

    def test_long_text_without_address_is_fast(self) -> None:
        # Antes: tempo quadrático. Um assunto de 300 mil caracteres levava minutos.
        start = time.perf_counter()
        defang_text("a" * 300_000 + "@" + "b." * 100_000)
        assert time.perf_counter() - start < 2


class TestBrandMatching:
    def test_skeletons_undo_common_tricks(self) -> None:
        assert "paypal" in skeletons("paypa1")
        assert "microsoft" in skeletons("rnicrosoft")
        assert "microsoft" in skeletons("micros0ft")
        assert "microsoft" in skeletons(f"micr{CYRILLIC_O}soft")

    @pytest.mark.parametrize(
        ("a", "b", "expected"),
        [("bradesco", "bradesco", 0), ("bradesko", "bradesco", 1), ("bardesco", "bradesco", 1),
         ("bradescoo", "bradesco", 1), ("brdsco", "bradesco", 2)],
    )  # fmt: skip
    def test_edit_distance(self, a: str, b: str, expected: int) -> None:
        assert edit_distance(a, b, limit=3) == expected

    def test_edit_distance_stops_at_limit(self) -> None:
        assert edit_distance("x" * 50, "bradesco", limit=1) == 2

    @pytest.mark.parametrize(
        ("label", "brand_name", "expected"),
        [
            ("paypal", "PayPal", MatchKind.EXACT),
            ("paypa1", "PayPal", MatchKind.LOOKALIKE),
            ("bradesko", "Bradesco", MatchKind.LOOKALIKE),
            ("santandre", "Santander", MatchKind.LOOKALIKE),  # inversão de duas letras
            ("c0rreios", "Correios", MatchKind.LOOKALIKE),  # esqueleto vale mesmo sem fuzzy
            ("correio", "Correios", None),  # palavra comum: distância desligada
            ("baixa", "Caixa", None),  # palavra-chave curta: sem distância
            ("pineapple", "Apple", None),
            ("amazonia", "Amazon", None),
        ],
    )
    def test_match_label(self, label: str, brand_name: str, expected: MatchKind | None) -> None:
        brand = next(b for b in default_brands() if b.name == brand_name)
        assert match_label(label, brand) is expected

    def test_official_subdomain_is_not_flagged(self) -> None:
        assert match_host("login.lojaexemplo.example", "lojaexemplo.example", (LOJA,)) == []

    def test_brand_in_subdomain_of_other_domain(self) -> None:
        [match] = match_host("lojaexemplo.example.golpe.test", "golpe.test", (LOJA,))
        assert (match.kind, match.label) == (MatchKind.EXACT, "lojaexemplo")

    def test_hyphen_inside_the_brand_is_a_lookalike(self) -> None:
        [match] = match_host("loja-exemplo.test", "loja-exemplo.test", (LOJA,))
        assert (match.kind, match.label) == (MatchKind.LOOKALIKE, "loja-exemplo")

    def test_brand_next_to_other_words(self) -> None:
        [match] = match_host("lojaexemplo-seguranca.test", "lojaexemplo-seguranca.test", (LOJA,))
        assert (match.kind, match.label) == (MatchKind.EXACT, "lojaexemplo")

    def test_lookalike_wins_over_exact(self) -> None:
        [match] = match_host("lojaexemplo.lojaexernplo.test", "lojaexernplo.test", (LOJA,))
        assert match.kind is MatchKind.LOOKALIKE

    @pytest.mark.parametrize(
        ("display", "expected"),
        [("Equipe PayPal", ["PayPal"]), ("Banco do Brasil S.A.", ["Banco do Brasil"]),
         ("Itaú Unibanco", ["Itaú"]), ("Pineapple Store", []), ("Ana Souza", [])],
    )  # fmt: skip
    def test_display_name(self, display: str, expected: list[str]) -> None:
        assert [b.name for b in match_display_name(display, default_brands())] == expected


class TestBrandFiles:
    def test_default_list_loads(self) -> None:
        brands = default_brands()
        assert len(brands) >= 20
        assert all(b.domains and b.keywords for b in brands)

    def test_shared_hosting_is_never_official(self) -> None:
        # Qualquer cliente hospeda conteúdo nesses domínios: não podem calar a heurística.
        shared = {"windows.net", "sharepoint.com", "amazonaws.com", "googleusercontent.com"}
        assert not shared & {d for b in default_brands() for d in b.domains}

    def test_extra_brands_file(self, tmp_path: Path) -> None:
        extra = tmp_path / "marcas.json"
        extra.write_text(
            json.dumps({"brands": [{"name": "Loja Exemplo", "domains": ["lojaexemplo.example"]}]}),
            encoding="utf-8",
        )
        brands = load_brands(extra)
        assert brands[-1] == Brand("Loja Exemplo", ("lojaexemplo.example",), ("loja", "exemplo"))

    @pytest.mark.parametrize("text", ["{", '{"brands": 3}', '[{"name": "x"}]'])
    def test_invalid_brands_raise_value_error(self, text: str) -> None:
        with pytest.raises(ValueError):
            parse_brands(text)


class TestHeuristics:
    def test_official_url_is_clean(self) -> None:
        ctx = UrlContext((LOJA,), frozenset(), frozenset())
        assert codes("https://www.lojaexemplo.example/ofertas", ctx) == []

    def test_lookalike(self) -> None:
        assert codes("http://paypa1.test/login") == ["url_lookalike"]

    def test_brand_in_domain_and_many_subdomains(self) -> None:
        got = codes("http://seguranca.paypal.com.conta-verificada.test/x")
        assert got == ["url_brand_in_domain", "url_many_subdomains"]

    def test_www_does_not_count_as_subdomain(self) -> None:
        assert codes("https://www.a.b.lojaexemplo.example/") == []

    def test_ip_and_port(self) -> None:
        assert codes("http://192.0.2.10:8081/painel") == ["url_ip", "url_nonstandard_port"]

    def test_numeric_ip(self) -> None:
        assert codes("http://3405803777/x") == ["url_numeric_ip"]

    def test_userinfo_trick(self) -> None:
        assert codes("http://lojaexemplo.example@203.0.113.9/") == ["url_ip", "url_userinfo"]

    def test_punycode_homograph(self) -> None:
        parsed = parse_url("http://xn--micrsoft-qbh.test/")
        assert parsed is not None
        reasons = analyze_url(parsed, UrlContext.load())
        assert [r.code for r in reasons] == ["url_punycode", "url_lookalike"]
        assert "CYRILLIC, LATIN" in reasons[0].evidence

    def test_shortener_and_suspicious_tld(self) -> None:
        assert codes("https://bit.ly/abc") == ["url_shortener"]
        assert codes("https://promo.example.top/x") == ["url_suspicious_tld"]

    def test_script_scheme(self) -> None:
        assert codes("javascript:alert(1)") == ["link_script_scheme"]

    def test_evidence_is_defanged(self) -> None:
        parsed = parse_url("http://paypa1.test/login")
        assert parsed is not None
        [reason] = analyze_url(parsed, UrlContext.load())
        assert "http://" not in reason.evidence
        assert "hxxp://paypa1[.]test/login" in reason.evidence
