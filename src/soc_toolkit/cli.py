"""Ponto de entrada único: ``soc-toolkit <ferramenta> ...``."""

from __future__ import annotations

import argparse
import io
import sys
from collections.abc import Sequence

from soc_toolkit import __version__
from soc_toolkit.bruteforce import cli as bruteforce_cli
from soc_toolkit.phishing import cli as phishing_cli


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-toolkit",
        description="Ferramentas defensivas para análise em um SOC.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="<ferramenta>", required=True)
    bruteforce_cli.register(subparsers)
    phishing_cli.register(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # No Windows, com a saída redirecionada (pipe ou "> relatorio.txt"), o
    # Python usa cp1252: os acentos chegam corrompidos em quem lê UTF-8, e um
    # caractere fora da cp1252 (um emoji num nome de usuário vindo do log,
    # por exemplo) derrubaria o programa. Forçamos UTF-8 e, por garantia,
    # trocamos o que não puder ser escrito em vez de levantar exceção.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")

    args = build_parser().parse_args(argv)
    return int(args.func(args))
