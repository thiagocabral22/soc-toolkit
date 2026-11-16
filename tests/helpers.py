"""Helpers compartilhados pelos testes (importados como ``from helpers import ...``)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from soc_toolkit.bruteforce.events import AuthEvent, Outcome

REPO_ROOT = Path(__file__).resolve().parents[1]
BRUTEFORCE_SAMPLES = REPO_ROOT / "samples" / "bruteforce"

BASE_TIME = datetime(2026, 11, 14, 3, 0, 0, tzinfo=UTC)


def make_event(
    seconds: float,
    ip: str = "203.0.113.5",
    user: str = "root",
    outcome: Outcome = Outcome.FAILURE,
    line_no: int = 0,
) -> AuthEvent:
    """Evento sintético ``seconds`` segundos depois de BASE_TIME."""
    return AuthEvent(
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        ip=ip,
        user=user,
        outcome=outcome,
        source="sshd",
        line_no=line_no,
        method="password",
    )


def failures(
    count: int,
    every: float = 30,
    start: float = 0,
    ip: str = "203.0.113.5",
    user: str = "root",
) -> list[AuthEvent]:
    """``count`` falhas espaçadas de ``every`` segundos, a partir de ``start``."""
    return [make_event(start + i * every, ip=ip, user=user, line_no=i + 1) for i in range(count)]


def success(seconds: float, ip: str = "203.0.113.5", user: str = "root") -> AuthEvent:
    return make_event(seconds, ip=ip, user=user, outcome=Outcome.SUCCESS, line_no=999)


# --------------------------------------------------------------------- #
# Ferramenta 2 (phishing)

PHISHING_SAMPLES = REPO_ROOT / "samples" / "phishing"


def build_email(
    *,
    sender: str | None = '"Loja Exemplo" <contato@lojaexemplo.example>',
    text: str | None = "Olá",
    html: str | None = None,
    headers: dict[str, str] | None = None,
    attachments: list[tuple[str, str, bytes]] | None = None,
) -> bytes:
    """E-mail de teste em bytes. ``attachments``: (nome, content-type, conteúdo)."""
    from email.message import EmailMessage

    msg = EmailMessage()
    if sender is not None:
        msg["From"] = sender
    msg["To"] = "ana@destino.example"
    msg["Subject"] = "Teste"
    for name, value in (headers or {}).items():
        del msg[name]  # substitui o padrão (ex.: Subject), sem duplicar
        msg[name] = value
    if text is not None:
        msg.set_content(text)
    if html is not None:
        if text is None:
            msg.set_content(html, subtype="html")
        else:
            msg.add_alternative(html, subtype="html")
    for filename, content_type, data in attachments or []:
        maintype, subtype = content_type.split("/", 1)
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return bytes(msg)
