"""Ponto de entrada único: ``soc-toolkit <ferramenta> ...``."""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import sys
from collections.abc import Sequence

from soc_toolkit import __version__
from soc_toolkit.bruteforce import cli as bruteforce_cli
from soc_toolkit.phishing import cli as phishing_cli

EXIT_ERROR = 2  # o mesmo código de erro das duas ferramentas e do argparse
DEBUG_ENV = "SOC_TOOLKIT_DEBUG"  # com valor, erros inesperados mostram o rastro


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
    try:
        return int(args.func(args))
    except BrokenPipeError:
        # Quem lia a saída fechou o pipe (ex.: "soc-toolkit ... | head").
        _silence_stdout()
        return EXIT_ERROR
    except Exception as exc:
        # Rede de segurança. Sem ela, uma falha não prevista terminaria o
        # Python com código 1, que nas duas ferramentas significa "há achados":
        # um script (ou o n8n) leria a falha como alerta. Erro é sempre 2.
        if os.environ.get(DEBUG_ENV):
            raise
        print(
            f"erro inesperado ({type(exc).__name__}): {exc}\n"
            f"A análise não terminou. Defina {DEBUG_ENV}=1 para ver o rastro completo.",
            file=sys.stderr,
        )
        return EXIT_ERROR


def _silence_stdout() -> None:
    """Aponta a saída para o "nada", para o Python não reclamar de novo ao encerrar."""
    # suppress: a saída pode não ter descritor de arquivo (ex.: capturada num teste).
    with contextlib.suppress(OSError, ValueError):
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
