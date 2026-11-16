from __future__ import annotations

import pytest

from soc_toolkit.phishing import links as links_module
from soc_toolkit.phishing.links import analyze_links, text_host, urls_in_text
from soc_toolkit.phishing.message import parse_message
from soc_toolkit.phishing.urls.brands import Brand
from soc_toolkit.phishing.urls.heuristics import UrlContext

from helpers import build_email

LOJA = Brand("Loja Exemplo", ("lojaexemplo.example",), ("lojaexemplo",))
CTX = UrlContext((LOJA,), frozenset(), frozenset())


def links_of(html: str | None = None, text: str | None = None) -> list[tuple[str, str, list[str]]]:
    raw = build_email(html=html, text=text)
    found, _ = analyze_links(parse_message(raw), CTX)
    return [(link.url, link.text, [r.code for r in link.reasons]) for link in found]


class TestTextOfLink:
    def test_text_showing_another_domain(self) -> None:
        html = '<a href="http://golpe.test/x">https://www.lojaexemplo.example/conta</a>'
        assert links_of(html) == [
            ("http://golpe.test/x", "https://www.lojaexemplo.example/conta", ["link_text_mismatch"])
        ]

    def test_text_matching_destination_is_fine(self) -> None:
        html = '<a href="https://www.lojaexemplo.example/">lojaexemplo.example</a>'
        assert links_of(html)[0][2] == []

    def test_other_subdomain_of_same_domain_is_fine(self) -> None:
        html = '<a href="https://rastreio.lojaexemplo.example/p/1">www.lojaexemplo.example</a>'
        assert links_of(html)[0][2] == []

    def test_text_that_is_not_an_address(self) -> None:
        assert links_of('<a href="http://golpe.test/x">Clique aqui</a>')[0][2] == []

    @pytest.mark.parametrize(
        ("text", "expected"),
        [("www.site.test/x", "www.site.test"), ("https://a.b.test:8443/x?y", "a.b.test"),
         ("Clique aqui", None), ("site.test e mais", None), ("Ver ofertas.", None)],
    )  # fmt: skip
    def test_text_host(self, text: str, expected: str | None) -> None:
        assert text_host(text) == expected


class TestExtraction:
    def test_form_and_script_links(self) -> None:
        html = (
            '<form action="http://203.0.113.7/coletar"><input name="cpf"></form>'
            '<a href="javascript:void(0)">abrir</a>'
        )
        got = links_of(html)
        assert got[0] == ("http://203.0.113.7/coletar", "", ["url_ip", "html_form"])
        assert got[1][2] == ["link_script_scheme"]

    def test_ignored_schemes(self) -> None:
        html = '<a href="mailto:a@b.test">a</a><a href="#topo">b</a><a href="cid:img1">c</a>'
        assert links_of(html) == []

    def test_entities_in_href_are_decoded(self) -> None:
        html = '<a href="https://www.lojaexemplo.example/?a=1&amp;b=2">ok</a>'
        assert links_of(html)[0][0] == "https://www.lojaexemplo.example/?a=1&b=2"

    def test_script_and_style_are_not_text(self) -> None:
        html = "<script>var u='http://oculto.test/x'</script><style>a{}</style><p>oi</p>"
        assert links_of(html) == []

    def test_unclosed_anchor_at_the_end(self) -> None:
        assert links_of('<a href="http://golpe.test/">texto sem fim')[0][1] == "texto sem fim"

    def test_plain_text_urls_and_trailing_punctuation(self) -> None:
        assert urls_in_text("Veja (https://a.test/x). Ou www.b.test, ok!") == [
            "https://a.test/x",
            "www.b.test",
        ]

    def test_same_url_in_text_and_html_is_listed_once(self) -> None:
        got = links_of(
            html='<a href="http://golpe.test/x">Entrar</a>', text="Acesse http://golpe.test/x"
        )
        assert [(url, text) for url, text, _ in got] == [("http://golpe.test/x", "Entrar")]

    def test_url_text_outside_anchor_is_extracted(self) -> None:
        got = links_of("<p>Copie: http://golpe.test/y</p>")
        assert got == [("http://golpe.test/y", "", [])]

    def test_html_attachment_is_not_part_of_the_body(self) -> None:
        raw = build_email(
            attachments=[("boleto.html", "text/html", b'<a href="http://golpe.test">x</a>')]
        )
        found, _ = analyze_links(parse_message(raw), CTX)
        assert found == []

    def test_link_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(links_module, "MAX_LINKS", 3)
        html = "".join(f'<a href="http://h{i}.test/">{i}</a>' for i in range(10))
        found, problems = analyze_links(parse_message(build_email(html=html)), CTX)
        assert len(found) == 3
        assert problems == ["mais de 3 links: os excedentes não foram analisados"]
