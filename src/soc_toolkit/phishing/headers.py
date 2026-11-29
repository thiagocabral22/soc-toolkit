"""Análise dos cabeçalhos: remetente, autenticação e caminho do e-mail.

Três perguntas:

1. **Quem diz que mandou?** ``From`` (o que o usuário vê), ``Reply-To`` (para
   onde vai a resposta) e ``Return-Path`` (para onde voltam os erros de
   entrega, o "envelope"). Num golpe comum, o ``From`` imita o banco e o
   ``Reply-To`` aponta para a caixa do golpista.
2. **O servidor de destino acreditou?** ``Authentication-Results`` traz SPF,
   DKIM e DMARC. Só vale o **primeiro** (o de cima), que é o gravado pelo
   servidor que recebeu o e-mail. Os de baixo vieram junto com a mensagem e
   podem ter sido escritos pelo próprio golpista, com ``spf=pass`` falso.
3. **Por onde passou?** A cadeia ``Received``. Cada servidor acrescenta um no
   topo, então lida de baixo para cima ela conta o caminho. Só os saltos
   gravados pelos servidores de destino são confiáveis; os de baixo podem
   ser inventados. Por isso a cadeia é mostrada como evidência e quase não
   pesa na nota.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.message import Message
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from itertools import pairwise

from soc_toolkit.common import mitre
from soc_toolkit.phishing.message import header_value, header_values
from soc_toolkit.phishing.scoring import Category, Reason
from soc_toolkit.phishing.urls.brands import match_display_name
from soc_toolkit.phishing.urls.defang import defang_email, defang_host
from soc_toolkit.phishing.urls.heuristics import UrlContext, brand_reasons
from soc_toolkit.phishing.urls.parse import registrable_domain, to_ascii_host, to_unicode_host

# "(?<!...)": o endereço começa no início de uma sequência válida. Sem isso,
# um nome de exibição enorme sem "@" custaria tempo quadrático (veja defang.py).
_EMAIL_IN_TEXT_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
# "método=resultado" só vale no COMEÇO de cada bloco separado por ";".
_AUTH_RE = re.compile(r"\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_RECEIVED_SPF_RE = re.compile(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
_RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
_RECEIVED_BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_RECEIVED_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]")
RECEIVED_TOLERANCE = timedelta(minutes=10)  # relógios de servidores diferem um pouco
_IMPERSONATION = (mitre.IMPERSONATION,)


@dataclass(frozen=True, slots=True)
class Address:
    display_name: str
    address: str  # "local@dominio", minúsculo no domínio
    domain: str  # ASCII (punycode, se for internacionalizado)

    @property
    def registrable(self) -> str:
        return registrable_domain(self.domain) if self.domain else ""

    def shown(self) -> str:
        addr = defang_email(self.address) if self.address else "(vazio)"
        return f'"{self.display_name}" <{addr}>' if self.display_name else f"<{addr}>"

    def to_dict(self) -> dict[str, str]:
        return {"display_name": self.display_name, "address": self.address, "domain": self.domain}


@dataclass(frozen=True, slots=True)
class AuthResults:
    spf: str = ""
    dkim: str = ""
    dmarc: str = ""
    authserv_id: str = ""  # quem gravou o resultado (o servidor de destino)
    source: str = ""  # "Authentication-Results", "Received-SPF" ou "" (nenhum)

    def to_dict(self) -> dict[str, str]:
        return {
            "spf": self.spf,
            "dkim": self.dkim,
            "dmarc": self.dmarc,
            "authserv_id": self.authserv_id,
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class Hop:
    """Um salto da cadeia Received, na ordem do caminho (1 = mais perto do remetente)."""

    index: int
    from_host: str
    by_host: str
    ips: tuple[str, ...]
    date: datetime | None

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "from": self.from_host,
            "by": self.by_host,
            "ips": list(self.ips),
            "date": self.date.isoformat() if self.date else None,
        }


@dataclass(slots=True)
class HeaderAnalysis:
    subject: str
    date: str
    message_id: str
    from_addrs: list[Address]
    reply_to: list[Address]
    return_path: Address | None
    auth: AuthResults
    hops: list[Hop]
    reasons: list[Reason] = field(default_factory=list)


def make_address(display_name: str, address: str) -> Address:
    address = address.strip().strip("<>")
    local, at, domain = address.rpartition("@")
    domain = to_ascii_host(domain.strip().lower().rstrip(".")) if at else ""
    normalized = f"{local}@{domain}" if at else address
    return Address(display_name.strip(), normalized, domain)


def parse_addresses(message: Message, name: str) -> list[Address]:
    """Endereços de um cabeçalho (From, Reply-To).

    Usa o objeto de cabeçalho do ``policy.default`` quando possível: ele
    já separa nome de exibição e endereço respeitando aspas e encoded-words.
    """
    try:
        headers = message.get_all(name, [])
        found = []
        for header in headers:
            for addr in getattr(header, "addresses", ()):
                found.append(make_address(addr.display_name, addr.addr_spec))
        if found or not headers:
            return found
    except Exception:  # cabeçalho hostil: tenta o jeito simples
        pass
    pairs = getaddresses(header_values(message, name))
    return [make_address(display, addr) for display, addr in pairs if display or addr]


def parse_return_path(message: Message) -> Address | None:
    value = header_value(message, "Return-Path")
    if not value:
        return None
    _, addr = parseaddr(value)
    return make_address("", addr or value)


def parse_auth_results(message: Message) -> AuthResults:
    """SPF/DKIM/DMARC do Authentication-Results mais alto.

    Se houver vários resultados de DKIM (uma assinatura por domínio), basta
    um ``pass``. Sem Authentication-Results, tenta o ``Received-SPF``, que
    só tem o SPF.
    """
    values = header_values(message, "Authentication-Results")
    if values:
        # Formato (RFC 8601): "servidor; método=resultado detalhes; método=...".
        # Os detalhes trazem texto escolhido pelo remetente: o endereço do
        # envelope em "smtp.mailfrom=", por exemplo, pode ser
        # "dkim=pass@golpe.test". Por isso os comentários e as aspas saem
        # antes, e só conta o "método=resultado" que ABRE cada bloco.
        server, _, rest = _strip_comments_and_quotes(values[0]).partition(";")
        authserv_id = (server.split() or [""])[0]
        results: dict[str, list[str]] = {}
        for block in rest.split(";"):
            match = _AUTH_RE.match(block)
            if match is not None:
                results.setdefault(match.group(1).lower(), []).append(match.group(2).lower())

        def pick(method: str) -> str:
            found = results.get(method, [])
            return "pass" if "pass" in found else (found[0] if found else "")

        return AuthResults(
            pick("spf"), pick("dkim"), pick("dmarc"), authserv_id, "Authentication-Results"
        )

    spf_values = header_values(message, "Received-SPF")
    if spf_values:
        match = _RECEIVED_SPF_RE.match(spf_values[0])
        if match:
            return AuthResults(spf=match.group(1).lower(), source="Received-SPF")
    return AuthResults()


def _strip_comments_and_quotes(text: str) -> str:
    """Remove ``(comentários)``, mesmo aninhados, e ``"textos entre aspas"``.

    Percorre o texto uma vez só, contando parênteses abertos. Uma regex que
    casasse parênteses aninhados seria lenta num cabeçalho hostil.
    """
    kept: list[str] = []
    depth = 0  # parênteses abertos
    quoted = False
    escaped = False
    for char in text:
        if escaped:  # veio depois de uma barra invertida: perde o significado especial
            escaped = False
            if not depth and not quoted:
                kept.append(char)
        elif char == "\\":
            escaped = True
        elif quoted:
            quoted = char != '"'
        elif depth:
            depth += (char == "(") - (char == ")")
        elif char == '"':
            quoted = True
        elif char == "(":
            depth = 1
        else:
            kept.append(char)
    return "".join(kept)


def parse_received(message: Message) -> list[Hop]:
    """Cadeia Received na ordem do caminho: do remetente até o destino."""
    values = header_values(message, "Received")
    hops = []
    for index, value in enumerate(reversed(values), start=1):
        text = " ".join(value.split())  # o cabeçalho costuma vir quebrado em linhas
        body, _, date_text = text.rpartition(";")
        if not body:
            body, date_text = text, ""
        date: datetime | None = None
        if date_text.strip():
            try:
                date = parsedate_to_datetime(date_text.strip())
            except (TypeError, ValueError, IndexError):
                date = None
        from_match = _RECEIVED_FROM_RE.search(body)
        by_match = _RECEIVED_BY_RE.search(body)
        hops.append(
            Hop(
                index=index,
                from_host=from_match.group(1).lower() if from_match else "",
                by_host=by_match.group(1).lower() if by_match else "",
                ips=tuple(dict.fromkeys(_RECEIVED_IP_RE.findall(body))),
                date=date,
            )
        )
    return hops


# --------------------------------------------------------------------- #
# Regras


def _address_reasons(
    from_addrs: list[Address],
    reply_to: list[Address],
    return_path: Address | None,
    ctx: UrlContext,
) -> list[Reason]:
    reasons: list[Reason] = []
    if not from_addrs or not from_addrs[0].domain:
        reasons.append(
            Reason(
                "from_missing",
                Category.HEADER,
                "sem remetente (From) válido",
                "cabeçalho From ausente ou sem endereço",
            )
        )
        return reasons
    sender = from_addrs[0]

    for reply in reply_to:
        if reply.domain and reply.registrable != sender.registrable:
            reasons.append(
                Reason(
                    "reply_to_mismatch",
                    Category.HEADER,
                    "Reply-To aponta para outro domínio: a resposta não vai para o remetente",
                    f"From {defang_host(sender.registrable)}, Reply-To "
                    f"{defang_email(reply.address)}",
                )
            )
    if return_path and return_path.domain and return_path.registrable != sender.registrable:
        reasons.append(
            Reason(
                "return_path_mismatch",
                Category.HEADER,
                "Return-Path (envelope) de outro domínio; comum em serviços de envio em massa",
                f"From {defang_host(sender.registrable)}, Return-Path "
                f"{defang_email(return_path.address)}",
            )
        )

    # Nome de exibição com marca, vindo de domínio que não é dela.
    if sender.display_name:
        for brand in match_display_name(sender.display_name, ctx.brands):
            if not brand.owns(sender.domain):
                reasons.append(
                    Reason(
                        "display_name_brand",
                        Category.HEADER,
                        "nome de exibição usa uma marca, mas o endereço não é dela",
                        f'"{sender.display_name}" enviado de {defang_host(sender.domain)} '
                        f"(oficial: {defang_host(brand.main_domain)})",
                        _IMPERSONATION,
                    )
                )
        # Nome "suporte@empresa.example" com endereço golpe@outro.test: o cliente mostra o nome.
        for match in _EMAIL_IN_TEXT_RE.finditer(sender.display_name):
            if registrable_domain(match.group(1).lower()) != sender.registrable:
                reasons.append(
                    Reason(
                        "display_name_address",
                        Category.HEADER,
                        "nome de exibição contém outro endereço de e-mail",
                        f"nome mostra {defang_email(match.group())}, endereço real "
                        f"{defang_email(sender.address)}",
                        _IMPERSONATION,
                    )
                )

    for role, addr in [("remetente", sender), *(("Reply-To", r) for r in reply_to)]:
        if addr.domain:
            reasons += brand_reasons(
                addr.domain,
                addr.registrable,
                ctx,
                sender=True,
                where=role,
                unicode_host=to_unicode_host(addr.domain),
            )
    return reasons


def _auth_reasons(auth: AuthResults) -> list[Reason]:
    reasons: list[Reason] = []
    who = defang_host(auth.authserv_id)
    where = f"{auth.source} de {who}" if auth.authserv_id else auth.source
    if auth.spf in {"fail", "permerror"}:
        reasons.append(
            Reason(
                "spf_fail",
                Category.AUTH,
                "SPF falhou: o servidor que entregou não está autorizado pelo domínio",
                f"spf={auth.spf} ({where})",
            )
        )
    elif auth.spf == "softfail":
        reasons.append(
            Reason(
                "spf_softfail",
                Category.AUTH,
                "SPF com softfail: servidor provavelmente não autorizado",
                f"spf=softfail ({where})",
            )
        )
    if auth.dkim in {"fail", "permerror"}:
        reasons.append(
            Reason(
                "dkim_fail",
                Category.AUTH,
                "assinatura DKIM inválida: o conteúdo ou o remetente foi alterado",
                f"dkim={auth.dkim} ({where})",
            )
        )
    if auth.dmarc in {"fail", "permerror"}:
        reasons.append(
            Reason(
                "dmarc_fail",
                Category.AUTH,
                "DMARC falhou: o From não está alinhado com um SPF ou DKIM válido",
                f"dmarc={auth.dmarc} ({where})",
            )
        )
    return reasons


def _received_reasons(hops: list[Hop]) -> list[Reason]:
    dated = [(hop.index, hop.date) for hop in hops if hop.date and hop.date.tzinfo is not None]
    for (index_a, date_a), (index_b, date_b) in pairwise(dated):
        if date_b + RECEIVED_TOLERANCE < date_a:
            return [
                Reason(
                    "received_out_of_order",
                    Category.AUTH,
                    "horários da cadeia Received voltam no tempo (salto forjado ou relógio errado)",
                    f"salto {index_b} ({date_b.isoformat()}) é anterior ao salto "
                    f"{index_a} ({date_a.isoformat()})",
                )
            ]
    return []


def analyze_headers(message: Message, ctx: UrlContext) -> HeaderAnalysis:
    from_addrs = parse_addresses(message, "From")
    reply_to = parse_addresses(message, "Reply-To")
    return_path = parse_return_path(message)
    auth = parse_auth_results(message)
    hops = parse_received(message)
    analysis = HeaderAnalysis(
        subject=header_value(message, "Subject"),
        date=header_value(message, "Date"),
        message_id=header_value(message, "Message-ID"),
        from_addrs=from_addrs,
        reply_to=reply_to,
        return_path=return_path,
        auth=auth,
        hops=hops,
    )
    analysis.reasons = [
        *_address_reasons(from_addrs, reply_to, return_path, ctx),
        *_auth_reasons(auth),
        *_received_reasons(hops),
    ]
    return analysis
