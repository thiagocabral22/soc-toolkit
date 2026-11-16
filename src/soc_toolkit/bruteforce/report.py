"""Formatação dos achados: tabela para humanos e JSON para automação."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, tzinfo

from soc_toolkit import __version__
from soc_toolkit.bruteforce.detectors import DetectionConfig
from soc_toolkit.bruteforce.events import ParseStats
from soc_toolkit.bruteforce.findings import Finding, FindingKind
from soc_toolkit.common.output import render_table, safe_text, to_json
from soc_toolkit.common.timeutils import timezone_name

MAX_USERS_SHOWN = 4  # na tabela; o JSON sempre traz a lista completa
BANNER = "=" * 72


def _fmt_time(value: datetime, tz: tzinfo) -> str:
    return value.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S")


def _fmt_users(users: Sequence[str]) -> str:
    # Nome de usuário vem do log, escolhido pelo atacante: nada de ANSI no terminal.
    shown = [safe_text(u) if u else "(vazio)" for u in users[:MAX_USERS_SHOWN]]
    extra = len(users) - MAX_USERS_SHOWN
    return ", ".join(shown) + (f" +{extra}" if extra > 0 else "")


def _fmt_lines(lines: Sequence[int]) -> str:
    return ", ".join(str(n) for n in lines)


def render_text(
    findings: Sequence[Finding],
    stats: ParseStats,
    config: DetectionConfig,
    tz: tzinfo,
    source: str,
    assumed_year: int | None,
    input_format: str = "linux",
) -> str:
    """Relatório em texto. Sucesso após falhas vem em destaque no topo.

    ``assumed_year`` é ``None`` para formatos que trazem o ano (Windows).
    """
    out: list[str] = []
    critical = [f for f in findings if f.kind is FindingKind.SUCCESS_AFTER_FAILURES]

    for f in critical:
        out += [
            BANNER,
            "[!] CRÍTICO: LOGIN BEM-SUCEDIDO APÓS FALHAS. Possível conta comprometida.",
            BANNER,
            f"  IP:          {f.ip}",
            f"  Usuário:     {safe_text(f.compromised_user or '')}"
            + ("  (estava entre os alvos)" if f.user_was_targeted else ""),
            f"  Login em:    {_fmt_time(f.last_seen, tz)}"
            + (f"  ({f.success_count} logins aceitos)" if f.success_count > 1 else ""),
            f"  Falhas:      {f.failure_count} desde {_fmt_time(f.first_seen, tz)}",
            f"  Motivo:      {safe_text(f.reason)}",
            f"  ATT&CK:      {' + '.join(t.id for t in f.techniques)}",
            f"  Evidência:   linhas {_fmt_lines(f.evidence_lines)}",
            "  Ação:        verificar a sessão, trocar a senha e revisar o que foi feito",
            "",
        ]

    if findings:
        headers = [
            "SEVERIDADE", "TIPO", "IP", "FALHAS", "PICO",
            "PRIMEIRA", "ÚLTIMA", "USUÁRIOS", "ATT&CK",
        ]  # fmt: skip
        rows = [
            [
                f.severity.label,
                f.kind.label,
                f.ip,
                str(f.failure_count),
                str(f.peak_window_failures),
                _fmt_time(f.first_seen, tz),
                _fmt_time(f.last_seen, tz),
                _fmt_users(f.users),
                "+".join(t.id for t in f.techniques),
            ]
            for f in findings
        ]
        out += [f"Achados ({len(findings)}):", "", render_table(headers, rows), ""]
        out.append("Motivos:")
        out += [f"  - {f.ip} ({f.kind.label}): {safe_text(f.reason)}" for f in findings]
    else:
        out.append("Nenhum achado com os limites atuais.")

    minutes = config.to_dict()["window_minutes"]
    # No auth.log cada linha é um registro; numa exportação do Windows, não.
    unit, malformed = ("Linhas", "malformadas")
    if input_format != "linux":
        unit, malformed = ("Registros", "malformados")
    time_note = f"Horários em {timezone_name(tz)}"
    if assumed_year is not None:
        time_note += f"; ano assumido para linhas sem ano: {assumed_year}"
    out += [
        "",
        f"Fonte: {source} (formato {input_format})",
        f"{unit}: {stats.lines} | eventos de autenticação: {stats.events} | "
        f"irrelevantes: {stats.irrelevant} | {malformed}: {stats.malformed}",
        f"Limites: janela {minutes} min | força bruta >= {config.threshold} falhas | "
        f"spraying >= {config.spray_users} usuários | sucesso após >= {config.success_after} "
        f"falhas",
        time_note,
        "Indício para investigação, não veredito: confirme nos logs originais.",
    ]
    return "\n".join(out)


def render_json(
    findings: Sequence[Finding],
    stats: ParseStats,
    config: DetectionConfig,
    tz: tzinfo,
    source: str,
    assumed_year: int | None,
    input_format: str = "linux",
) -> str:
    return to_json(
        {
            "tool": "soc-toolkit bruteforce",
            "version": __version__,
            "source": source,
            "format": input_format,
            "timezone": timezone_name(tz),
            "assumed_year": assumed_year,
            "config": config.to_dict(),
            "stats": stats.to_dict(),
            "findings": [f.to_dict(tz) for f in findings],
        }
    )
