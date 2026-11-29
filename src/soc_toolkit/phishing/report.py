"""Relatório do analisador de phishing: texto para humanos e JSON para automação.

No texto, tudo o que veio do e-mail passa por dois filtros antes de ir para
o terminal: ``safe_text`` (caracteres de controle e RLO viram ``<U+XXXX>``)
e o desarme (``hxxps://site[.]com``). O JSON traz as URLs originais, mais a
versão desarmada, porque quem consome JSON é um programa.
"""

from __future__ import annotations

from soc_toolkit import __version__
from soc_toolkit.common.output import render_table, safe_text, to_json
from soc_toolkit.phishing.analyzer import EmailReport
from soc_toolkit.phishing.headers import Address
from soc_toolkit.phishing.scoring import RiskLevel
from soc_toolkit.phishing.urls.defang import defang_host, defang_text, defang_url

BANNER = "=" * 72
MAX_LINKS_SHOWN = 15
MAX_TEXT_SHOWN = 60
MAX_HEADER_SHOWN = 200  # assunto, remetente...: o JSON traz o valor inteiro


def _addr(addresses: list[Address]) -> str:
    shown = ", ".join(safe_text(a.shown()) for a in addresses) or "(ausente)"
    return _clip(shown, MAX_HEADER_SHOWN)


def _size(n: int) -> str:
    for unit in ("B", "KB", "MB"):
        if n < 1024 or unit == "MB":
            return f"{n} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024  # type: ignore[assignment]
    return f"{n} B"


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _header(text: str) -> str:
    """Valor de cabeçalho para o terminal: sem caracteres de controle e com tamanho limitado."""
    return _clip(safe_text(text), MAX_HEADER_SHOWN)


def render_text(report: EmailReport) -> str:
    h = report.headers
    a = report.assessment
    auth = h.auth
    # Corta antes de desarmar: o assunto é do atacante e pode ter megabytes.
    subject = _header(defang_text(_clip(h.subject, MAX_HEADER_SHOWN)))
    out = [
        BANNER,
        f"RISCO: {a.level.label} ({a.score}/100)",
        BANNER,
        f"Arquivo:     {report.source}",
        f"Assunto:     {subject or '(sem assunto)'}",
        f"De:          {_addr(h.from_addrs)}",
        f"Reply-To:    {_addr(h.reply_to) if h.reply_to else '(nenhum)'}",
        f"Return-Path: {_header(h.return_path.shown()) if h.return_path else '(ausente)'}",
        f"Data:        {_header(h.date) or '(ausente)'}",
    ]
    if auth.source:
        who = f" de {safe_text(defang_host(auth.authserv_id))}" if auth.authserv_id else ""
        out.append(
            f"Autenticação ({auth.source}{who}): SPF {auth.spf or '-'} | "
            f"DKIM {auth.dkim or '-'} | DMARC {auth.dmarc or '-'}"
        )
    else:
        out.append("Autenticação: sem Authentication-Results (não dá para avaliar SPF/DKIM/DMARC)")

    out += ["", "Motivos:" if a.findings else "Nenhum sinal de phishing encontrado."]
    for finding in a.findings:
        attack = ", ".join(t.id for t in finding.techniques)
        suffix = f"  [{attack}]" if attack else ""
        out.append(f"  +{finding.weight:<3} {finding.category.value:<12} {finding.message}{suffix}")
        for evidence in finding.evidence:
            out.append(f"         - {safe_text(evidence)}")
        hidden = finding.occurrences - len(finding.evidence)
        if hidden > 0:
            plural = "ocorrência igual" if hidden == 1 else "ocorrências iguais"
            out.append(f"         - (mais {hidden} {plural})")

    if report.attachments:
        out += ["", f"Anexos ({len(report.attachments)}), nunca abertos nem executados:", ""]
        rows = [
            [
                safe_text(_clip(item.filename, 40)),
                item.declared_type,
                item.detected_type or "?",
                _size(item.size),
                item.sha256,
            ]
            for item in report.attachments
        ]
        headers = ["NOME", "TIPO DECLARADO", "TIPO REAL", "TAMANHO", "SHA-256"]
        out.append(render_table(headers, rows))

    if report.links:
        out += ["", f"Links ({len(report.links)}), desarmados:"]
        for link in report.links[:MAX_LINKS_SHOWN]:
            flags = f"  <- {', '.join(r.code for r in link.reasons)}" if link.reasons else ""
            out.append(f"  {safe_text(defang_url(link.url))}{flags}")
            if link.text:
                text = safe_text(defang_text(_clip(link.text, MAX_TEXT_SHOWN)))
                out.append(f'      texto: "{text}"')
        if len(report.links) > MAX_LINKS_SHOWN:
            out.append(f"  ... e mais {len(report.links) - MAX_LINKS_SHOWN} (veja --json)")

    if h.hops:
        hops = f"{len(h.hops)} salto" + ("s" if len(h.hops) != 1 else "")
        out += ["", f"Cadeia Received ({hops}, do remetente ao destino):"]
        for hop in h.hops:
            ips = f" [{', '.join(defang_host(ip) for ip in hop.ips)}]" if hop.ips else ""
            when = f" em {hop.date.isoformat()}" if hop.date else ""
            src = safe_text(defang_host(hop.from_host)) or "?"
            dst = safe_text(defang_host(hop.by_host)) or "?"
            out.append(f"  {hop.index}. {src}{ips} -> {dst}{when}")
        out.append("  (só os saltos gravados pelos servidores de destino são confiáveis)")

    if report.online is not None:
        out += ["", "Consultas online (só domínios, IPs e hashes; nunca a URL completa):"]
        for lookup in report.online.lookups:
            target = lookup.target if lookup.kind == "file" else defang_host(lookup.target)
            out.append(
                f"  {lookup.provider:<10} {lookup.kind:<6} {target}: "
                f"{lookup.status.value} ({safe_text(lookup.detail)})"
            )
        out += [f"  {note}" for note in report.online.notes]
    else:
        out += ["", "Consultas online: desligadas (use --online)."]

    issues = report.defects + report.problems
    if issues:
        out += ["", "Problemas de formato no e-mail (a análise continuou):"]
        out += [f"  - {safe_text(issue)}" for issue in issues]

    attack = ", ".join(f"{t.id} {t.name}" for t in a.techniques)
    if attack:
        out += ["", f"ATT&CK: {attack}"]
    out += ["", _verdict_note(a.level)]
    return "\n".join(out)


def _verdict_note(level: RiskLevel) -> str:
    base = "Indício para investigação, não veredito"
    if level is RiskLevel.LOW:
        return f"{base}: nota baixa não garante que o e-mail é seguro."
    return f"{base}: confirme antes de agir (cabeçalhos completos, contato com o remetente)."


def render_json(report: EmailReport) -> str:
    h = report.headers
    a = report.assessment
    return to_json(
        {
            "tool": "soc-toolkit phishing",
            "version": __version__,
            "source": report.source,
            "score": a.score,
            "level": a.level.value,
            "reasons": [f.to_dict() for f in a.findings],
            "mitre_attack": [t.to_dict() for t in a.techniques],
            "headers": {
                "subject": h.subject,
                "date": h.date,
                "message_id": h.message_id,
                "from": [x.to_dict() for x in h.from_addrs],
                "reply_to": [x.to_dict() for x in h.reply_to],
                "return_path": h.return_path.to_dict() if h.return_path else None,
                "authentication": h.auth.to_dict(),
                "received": [hop.to_dict() for hop in h.hops],
            },
            "attachments": [item.to_dict() for item in report.attachments],
            "links": [link.to_dict() for link in report.links],
            "online": report.online.to_dict() if report.online else None,
            "defects": report.defects,
            "problems": report.problems,
        }
    )
