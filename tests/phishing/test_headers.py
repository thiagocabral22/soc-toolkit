from __future__ import annotations

from soc_toolkit.phishing.headers import (
    analyze_headers,
    parse_auth_results,
    parse_received,
)
from soc_toolkit.phishing.message import header_value, parse_message
from soc_toolkit.phishing.urls.brands import Brand
from soc_toolkit.phishing.urls.heuristics import UrlContext

from helpers import build_email

LOJA = Brand("Loja Exemplo", ("lojaexemplo.example",), ("lojaexemplo",))
CTX = UrlContext((LOJA,), frozenset(), frozenset())


def analyze(raw: bytes, ctx: UrlContext = CTX) -> list[str]:
    return [r.code for r in analyze_headers(parse_message(raw), ctx).reasons]


def raw_email(headers: str, body: str = "corpo\n") -> bytes:
    return (headers.strip("\n") + "\n\n" + body).encode()


class TestAddresses:
    def test_clean_sender(self) -> None:
        assert analyze(build_email()) == []

    def test_reply_to_other_domain(self) -> None:
        raw = build_email(headers={"Reply-To": "golpe@outro.test"})
        assert analyze(raw) == ["reply_to_mismatch"]

    def test_reply_to_same_registrable_domain_is_fine(self) -> None:
        raw = build_email(headers={"Reply-To": "sac@atendimento.lojaexemplo.example"})
        assert analyze(raw) == []

    def test_return_path_other_domain(self) -> None:
        raw = build_email(headers={"Return-Path": "<bounce@envios.test>"})
        assert analyze(raw) == ["return_path_mismatch"]

    def test_brand_in_display_name_from_other_domain(self) -> None:
        raw = build_email(sender='"Loja Exemplo" <promo@ofertas-relampago.test>')
        assert analyze(raw) == ["display_name_brand"]

    def test_brand_in_display_name_from_official_domain_is_fine(self) -> None:
        raw = build_email(sender='"Loja Exemplo" <promo@envios.lojaexemplo.example>')
        assert analyze(raw) == []

    def test_address_inside_display_name(self) -> None:
        raw = build_email(sender='"sac@lojaexemplo.example" <golpe@outro.test>')
        assert set(analyze(raw)) == {"display_name_address", "display_name_brand"}

    def test_sender_domain_imitating_brand(self) -> None:
        raw = build_email(sender="<contato@lojaexernplo.test>")  # "rn" no lugar de "m"
        assert analyze(raw) == ["sender_lookalike"]

    def test_lookalike_reply_to_is_checked_too(self) -> None:
        raw = build_email(headers={"Reply-To": "sac@lojaexempl0.test"})
        assert analyze(raw) == ["reply_to_mismatch", "sender_lookalike"]

    def test_default_brands_catch_paypal_lookalike(self) -> None:
        raw = build_email(sender='"PayPal" <servico@paypa1-seguranca.test>')
        assert set(analyze(raw, UrlContext.load())) == {"display_name_brand", "sender_lookalike"}

    def test_missing_from(self) -> None:
        assert analyze(build_email(sender=None)) == ["from_missing"]

    def test_from_without_domain(self) -> None:
        assert analyze(raw_email("From: ninguem\nSubject: x")) == ["from_missing"]

    def test_encoded_display_name_is_decoded(self) -> None:
        raw = raw_email("From: =?utf-8?q?Loja_Exemplo?= <promo@ofertas.test>\nSubject: x")
        analysis = analyze_headers(parse_message(raw), CTX)
        assert analysis.from_addrs[0].display_name == "Loja Exemplo"
        assert [r.code for r in analysis.reasons] == ["display_name_brand"]


class TestAuthenticationResults:
    def test_uses_only_the_topmost_header(self) -> None:
        # O de baixo veio com a mensagem: pode ter sido escrito pelo golpista.
        raw = raw_email(
            "Authentication-Results: mx.destino.example; spf=fail smtp.mailfrom=x.test;"
            " dkim=none; dmarc=fail header.from=x.test\n"
            "Authentication-Results: mx.destino.example; spf=pass; dkim=pass; dmarc=pass\n"
            "From: a@x.test"
        )
        auth = parse_auth_results(parse_message(raw))
        assert (auth.spf, auth.dkim, auth.dmarc) == ("fail", "none", "fail")
        assert auth.authserv_id == "mx.destino.example"

    def test_one_passing_dkim_signature_is_enough(self) -> None:
        raw = raw_email(
            "Authentication-Results: mx.destino.example; dkim=fail header.d=a.test;"
            " dkim=pass header.d=b.test\nFrom: a@b.test"
        )
        assert parse_auth_results(parse_message(raw)).dkim == "pass"

    def test_received_spf_fallback(self) -> None:
        raw = raw_email("Received-SPF: Softfail (mx: transitioning)\nFrom: a@b.test")
        auth = parse_auth_results(parse_message(raw))
        assert (auth.spf, auth.source) == ("softfail", "Received-SPF")

    def test_reasons(self) -> None:
        raw = raw_email(
            "Authentication-Results: mx.destino.example; spf=softfail; dkim=permerror;"
            " dmarc=fail\nFrom: a@lojaexemplo.example"
        )
        assert analyze(raw) == ["spf_softfail", "dkim_fail", "dmarc_fail"]

    def test_attacker_text_inside_a_property_is_not_a_result(self) -> None:
        # O endereço do envelope é escolhido pelo remetente. Antes, o
        # "dkim=pass" dentro de smtp.mailfrom era lido como resultado e
        # anulava o dkim=fail verdadeiro.
        raw = raw_email(
            "Authentication-Results: mx.destino.example;"
            " spf=fail smtp.mailfrom=dkim=pass@golpe.test;"
            " dkim=fail header.d=golpe.test; dmarc=fail\nFrom: a@golpe.test"
        )
        auth = parse_auth_results(parse_message(raw))
        assert (auth.spf, auth.dkim, auth.dmarc) == ("fail", "fail", "fail")

    def test_results_inside_comments_and_quotes_are_ignored(self) -> None:
        raw = raw_email(
            "Authentication-Results: mx.destino.example;"
            ' spf=fail smtp.mailfrom="x; dkim=pass; dmarc=pass"@golpe.test;'
            " dkim=fail (assinatura (dmarc=pass) inválida; dkim=pass)\nFrom: a@golpe.test"
        )
        auth = parse_auth_results(parse_message(raw))
        assert (auth.spf, auth.dkim, auth.dmarc) == ("fail", "fail", "")

    def test_folded_header_and_spacing(self) -> None:
        raw = raw_email(
            "Authentication-Results: mx.destino.example;\n\tSPF = Pass ;\n\tdkim= neutral\n"
            "From: a@b.test"
        )
        auth = parse_auth_results(parse_message(raw))
        assert (auth.spf, auth.dkim) == ("pass", "neutral")

    def test_no_authentication_header_gives_no_reason(self) -> None:
        analysis = analyze_headers(parse_message(build_email()), CTX)
        assert analysis.auth.source == ""
        assert analysis.reasons == []


class TestReceived:
    HOPS = (
        "Received: from mx.destino.example (mx.destino.example [192.0.2.25])\n"
        "\tby caixa.destino.example; Sat, 14 Nov 2026 09:12:07 -0300\n"
        "Received: from smtp.envio.test (unknown [203.0.113.45])\n"
        "\tby mx.destino.example; Sat, 14 Nov 2026 09:12:05 -0300\n"
        "From: a@lojaexemplo.example"
    )

    def test_path_order_from_sender_to_recipient(self) -> None:
        hops = parse_received(parse_message(raw_email(self.HOPS)))
        assert [(h.index, h.from_host, h.by_host, h.ips) for h in hops] == [
            (1, "smtp.envio.test", "mx.destino.example", ("203.0.113.45",)),
            (2, "mx.destino.example", "caixa.destino.example", ("192.0.2.25",)),
        ]
        assert hops[0].date is not None and hops[0].date.minute == 12

    def test_consistent_chain_has_no_reason(self) -> None:
        assert analyze(raw_email(self.HOPS)) == []

    def test_time_going_back_is_flagged(self) -> None:
        hops = self.HOPS.replace("09:12:07", "07:00:00")
        assert analyze(raw_email(hops)) == ["received_out_of_order"]

    def test_small_clock_skew_is_tolerated(self) -> None:
        hops = self.HOPS.replace("09:12:07", "09:05:00")  # 7 min "antes": relógio
        assert analyze(raw_email(hops)) == []

    def test_unparseable_date_is_ignored(self) -> None:
        hops = self.HOPS.replace("Sat, 14 Nov 2026 09:12:07 -0300", "ontem")
        assert analyze(raw_email(hops)) == []


class TestHostileHeaders:
    def test_broken_encoded_word_shows_raw_value(self) -> None:
        raw = raw_email("Subject: =?utf-8?b?!!!quebrado?=\nFrom: a@b.test")
        assert header_value(parse_message(raw), "Subject") == "=?utf-8?b?!!!quebrado?="

    def test_many_from_addresses_use_the_first(self) -> None:
        raw = raw_email("From: a@lojaexemplo.example, b@outro.test")
        analysis = analyze_headers(parse_message(raw), CTX)
        assert [a.address for a in analysis.from_addrs] == ["a@lojaexemplo.example", "b@outro.test"]
        assert analysis.reasons == []

    def test_garbage_headers_do_not_crash(self) -> None:
        raw = b"From: \xff\xfe<<<@@@>>>\nReply-To: ,,,\nReturn-Path: <>\nSubject: \x00\n\nx"
        analyze_headers(parse_message(raw), CTX)  # não pode levantar
