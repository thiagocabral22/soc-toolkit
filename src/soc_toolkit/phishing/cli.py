"""Subcomando ``soc-toolkit phishing``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from soc_toolkit.common.env import get_secret
from soc_toolkit.phishing.analyzer import OnlineOptions, analyze_email
from soc_toolkit.phishing.message import EmailReadError, read_bytes
from soc_toolkit.phishing.online import http as online_http
from soc_toolkit.phishing.online.lookups import DEFAULT_MAX_LOOKUPS, URLHAUS_KEY_ENV, VT_KEY_ENV
from soc_toolkit.phishing.report import render_json, render_text
from soc_toolkit.phishing.scoring import RiskLevel
from soc_toolkit.phishing.urls.heuristics import UrlContext

# Mesmo raciocínio da Ferramenta 1: scripts e o n8n decidem pelo código.
EXIT_LOW = 0  # risco baixo
EXIT_SUSPICIOUS = 1  # risco médio ou alto
EXIT_ERROR = 2


def _lookup_limit(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"esperado número inteiro, recebido {text!r}") from None
    if value < 0:
        raise argparse.ArgumentTypeError("não pode ser negativo")
    return value


def register(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "phishing",
        help="analisa um e-mail (.eml): cabeçalhos, autenticação, anexos e links",
        description=(
            "Analisa um arquivo .eml e dá uma nota de risco de phishing com a lista de motivos. "
            "Anexos nunca são abertos e links nunca são acessados. O resultado é um indício, "
            "não um veredito."
        ),
    )
    parser.add_argument("file", help="arquivo .eml, ou '-' para ler da entrada padrão")
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    parser.add_argument(
        "--online",
        action="store_true",
        help=(
            "consulta reputação (VirusTotal, URLhaus) e idade do domínio (RDAP). Envia só "
            f"domínios, IPs e hashes. Chaves em {VT_KEY_ENV} e {URLHAUS_KEY_ENV}"
        ),
    )
    parser.add_argument(
        "--max-lookups",
        type=_lookup_limit,
        default=DEFAULT_MAX_LOOKUPS,
        metavar="N",
        help="consultas por serviço no modo --online (padrão: %(default)s)",
    )
    parser.add_argument(
        "--brands",
        type=Path,
        metavar="ARQUIVO",
        help="JSON com marcas extras para a detecção de imitação (mesmo formato de brands.json)",
    )
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        ctx = UrlContext.load(args.brands)
    except (OSError, ValueError) as exc:
        print(f"erro: lista de marcas: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        data = read_bytes(args.file)
    except EmailReadError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return EXIT_ERROR

    online = None
    if args.online:
        online = OnlineOptions(
            vt_key=get_secret(VT_KEY_ENV),
            urlhaus_key=get_secret(URLHAUS_KEY_ENV),
            max_lookups=args.max_lookups,
            # Lido aqui (e não como valor padrão) para os testes poderem trocar
            # o transporte por um falso: nenhum teste acessa a rede.
            transport=online_http.urllib_transport,
        )
    try:
        report = analyze_email(data, args.file, ctx, online)
    except EmailReadError as exc:
        print(f"erro: {args.file!r}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(render_json(report) if args.json else render_text(report))
    return EXIT_LOW if report.assessment.level is RiskLevel.LOW else EXIT_SUSPICIOUS
