"""Subcomando ``soc-toolkit bruteforce``."""

from __future__ import annotations

import argparse
import gzip
import sys
import zlib
from datetime import timedelta

from soc_toolkit.bruteforce.detectors import BruteForceDetector, DetectionConfig
from soc_toolkit.bruteforce.parsers.linux_auth import LinuxAuthParser
from soc_toolkit.bruteforce.parsers.windows_security import (
    InputFormatError,
    WindowsFormat,
    WindowsSecurityParser,
)
from soc_toolkit.bruteforce.report import render_json, render_text
from soc_toolkit.common.files import open_text
from soc_toolkit.common.timeutils import resolve_timezone

# Códigos de saída: permitem que scripts/n8n decidam sem ler a saída.
EXIT_CLEAN = 0  # rodou, nenhum achado
EXIT_FINDINGS = 1  # rodou, há achados
EXIT_ERROR = 2  # erro de uso ou de arquivo (mesmo código que o argparse usa)

# Valor de --format -> formato do parser do Windows ("linux" fica de fora).
WINDOWS_FORMATS = {"windows-json": WindowsFormat.JSON, "windows-csv": WindowsFormat.CSV}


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
            "Lê um auth.log (OpenSSH) ou uma exportação de eventos 4625/4624 do Windows e "
            "aponta IPs com força bruta, password spraying ou login aceito depois de várias "
            "falhas. O resultado é um indício, não um veredito."
        ),
    )
    parser.add_argument(
        "file",
        help="arquivo (.log, .json, .csv, também em .gz) ou '-' para a entrada padrão",
    )
    parser.add_argument(
        "--format",
        choices=["linux", *WINDOWS_FORMATS],
        default="linux",
        help=(
            "formato da entrada: linux = auth.log do OpenSSH (padrão); windows-json / "
            "windows-csv = eventos 4625/4624 do Windows (esquema em docs/bruteforce.md)"
        ),
    )
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    parser.add_argument(
        "--tz",
        default="UTC",
        help="fuso dos horários sem fuso, nome IANA (padrão: UTC; ex.: America/Sao_Paulo)",
    )
    parser.add_argument(
        "--year",
        type=int,
        help="só --format linux: ano da primeira linha syslog sem ano (padrão: ano atual)",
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
        help="lista no stderr as linhas malformadas (no Windows, a linha onde o registro começa)",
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
    parser: LinuxAuthParser | WindowsSecurityParser
    windows_format = WINDOWS_FORMATS.get(args.format)
    if windows_format is None:
        parser = LinuxAuthParser(tz=tz, year=args.year)
    else:
        if args.year is not None:
            print("aviso: --year só vale para --format linux; ignorado", file=sys.stderr)
        parser = WindowsSecurityParser(windows_format, tz=tz)
    detector = BruteForceDetector(config)

    # O módulo csv pede newline="" para tratar certo campos com quebra de linha.
    newline = "" if windows_format is WindowsFormat.CSV else None
    try:
        with open_text(args.file, newline=newline) as handle:
            for event in parser.parse(handle):
                detector.feed(event)
    except (EOFError, zlib.error, gzip.BadGzipFile):
        # Vem antes de OSError porque BadGzipFile é um tipo de OSError. O gzip
        # só percebe o problema no meio da leitura: arquivo copiado pela metade
        # (EOFError), bytes corrompidos (zlib.error, ou BadGzipFile quando o
        # CRC no fim não confere) ou um ".gz" que não é gzip. Um resultado
        # parcial pareceria uma análise completa, então é erro.
        print(f"erro: {args.file!r} está truncado ou corrompido (gzip)", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"erro: não foi possível ler {args.file!r}: {exc.strerror or exc}", file=sys.stderr)
        return EXIT_ERROR
    except InputFormatError as exc:
        print(f"erro: {args.file!r}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    findings = detector.findings()
    # Só depois da leitura: sem --year, o ano pode ser corrigido na 1ª linha.
    assumed_year = parser.start_year if isinstance(parser, LinuxAuthParser) else None
    render = render_json if args.json else render_text
    print(render(findings, parser.stats, config, tz, args.file, assumed_year, args.format))

    stats = parser.stats
    if windows_format is not None and stats.lines and not stats.events:
        # Registros lidos, nenhum aproveitado: quase sempre é esquema errado.
        print(
            "aviso: nenhum evento 4625/4624 com IP de origem foi aproveitado. Confira se a "
            "exportação segue o esquema de docs/bruteforce.md "
            "(EventID, TimeCreated, TargetUserName, IpAddress, LogonType)",
            file=sys.stderr,
        )

    if args.verbose and parser.stats.malformed:
        lines = ", ".join(str(n) for n in parser.stats.malformed_examples)
        more = parser.stats.malformed - len(parser.stats.malformed_examples)
        suffix = f" (+{more})" if more > 0 else ""
        print(f"linhas malformadas: {lines}{suffix}", file=sys.stderr)

    return EXIT_FINDINGS if findings else EXIT_CLEAN
