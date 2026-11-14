"""Subcomando ``soc-toolkit bruteforce``."""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta

from soc_toolkit.bruteforce.detectors import BruteForceDetector, DetectionConfig
from soc_toolkit.bruteforce.parsers.linux_auth import LinuxAuthParser
from soc_toolkit.bruteforce.report import render_json, render_text
from soc_toolkit.common.files import open_text
from soc_toolkit.common.timeutils import resolve_timezone

# Códigos de saída: permitem que scripts/n8n decidam sem ler a saída.
EXIT_CLEAN = 0  # rodou, nenhum achado
EXIT_FINDINGS = 1  # rodou, há achados
EXIT_ERROR = 2  # erro de uso ou de arquivo (mesmo código que o argparse usa)


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"esperado número inteiro, recebido {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError("precisa ser pelo menos 1")
    return value


def register(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "bruteforce",
        help="detecta força bruta, password spraying e sucesso após falhas em logs",
        description=(
            "Lê um auth.log (OpenSSH) e aponta IPs com força bruta, password spraying "
            "ou login aceito depois de várias falhas. O resultado é um indício, não um veredito."
        ),
    )
    parser.add_argument("file", help="arquivo de log (.log, .gz) ou '-' para ler da entrada padrão")
    parser.add_argument(
        "--format",
        choices=["linux"],
        default="linux",
        help="formato da entrada (padrão: linux = auth.log do OpenSSH)",
    )
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    parser.add_argument(
        "--tz",
        default="UTC",
        help="fuso das linhas sem fuso, nome IANA (padrão: UTC; ex.: America/Sao_Paulo)",
    )
    parser.add_argument(
        "--year",
        type=int,
        help="ano da primeira linha no formato syslog sem ano (padrão: ano atual)",
    )
    defaults = DetectionConfig()
    parser.add_argument(
        "--window",
        type=_positive_int,
        default=int(defaults.window.total_seconds() // 60),
        metavar="MIN",
        help="tamanho da janela em minutos (padrão: %(default)s)",
    )
    parser.add_argument(
        "--threshold",
        type=_positive_int,
        default=defaults.threshold,
        metavar="N",
        help="falhas na janela para força bruta (padrão: %(default)s)",
    )
    parser.add_argument(
        "--spray-users",
        type=_positive_int,
        default=defaults.spray_users,
        metavar="N",
        help="usuários distintos na janela para password spraying (padrão: %(default)s)",
    )
    parser.add_argument(
        "--success-after",
        type=_positive_int,
        default=defaults.success_after,
        metavar="N",
        help="falhas na janela antes de um login aceito para alerta crítico (padrão: %(default)s)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="lista no stderr os números das linhas malformadas",
    )
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        tz = resolve_timezone(args.tz)
    except ValueError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return EXIT_ERROR

    config = DetectionConfig(
        window=timedelta(minutes=args.window),
        threshold=args.threshold,
        spray_users=args.spray_users,
        success_after=args.success_after,
    )
    parser = LinuxAuthParser(tz=tz, year=args.year)
    detector = BruteForceDetector(config)

    try:
        with open_text(args.file) as handle:
            for event in parser.parse(handle):
                detector.feed(event)
    except OSError as exc:
        print(f"erro: não foi possível ler {args.file!r}: {exc.strerror or exc}", file=sys.stderr)
        return EXIT_ERROR

    findings = detector.findings()
    render = render_json if args.json else render_text
    print(render(findings, parser.stats, config, tz, args.file, parser.start_year))

    if args.verbose and parser.stats.malformed:
        lines = ", ".join(str(n) for n in parser.stats.malformed_examples)
        more = parser.stats.malformed - len(parser.stats.malformed_examples)
        suffix = f" (+{more})" if more > 0 else ""
        print(f"linhas malformadas: {lines}{suffix}", file=sys.stderr)

    return EXIT_FINDINGS if findings else EXIT_CLEAN
