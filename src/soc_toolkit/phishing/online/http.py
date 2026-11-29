"""Transporte HTTP mínimo (``urllib``) para as consultas de reputação.

O transporte é uma função que os clientes recebem pronta. Nos testes ela é
trocada por uma falsa, então **nenhum teste acessa a rede**, e um teste
separado bloqueia o socket para garantir isso no modo offline.

Restrições:

* só HTTPS, e só para os hosts das APIs conhecidas (``ALLOWED_HOSTS``). A
  ferramenta nunca acessa a URL suspeita do e-mail, só pergunta *sobre*
  ela a um serviço de reputação. A exceção é o redirecionamento do
  ``rdap.org`` para o servidor RDAP do registro de cada TLD, aceito só se
  continuar em HTTPS;
* tempo limite curto e tamanho máximo de resposta;
* User-Agent genérico, sem dados de quem está rodando.
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from soc_toolkit import __version__

TIMEOUT = 10  # segundos
MAX_RESPONSE = 2 * 1024 * 1024
USER_AGENT = f"soc-toolkit/{__version__}"
ALLOWED_HOSTS = frozenset({"www.virustotal.com", "urlhaus-api.abuse.ch", "rdap.org"})


class OnlineError(Exception):
    """Falha de rede ou resposta inesperada. A mensagem nunca contém chaves."""


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    body: bytes

    def json(self) -> dict[str, object]:
        try:
            data = json.loads(self.body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise OnlineError(f"resposta não é JSON (HTTP {self.status})") from exc
        if not isinstance(data, dict):
            raise OnlineError(f"resposta JSON inesperada (HTTP {self.status})")
        return data


# (método, url, cabeçalhos, corpo) -> resposta
Transport = Callable[[str, str, Mapping[str, str], bytes | None], HttpResponse]


def check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise OnlineError(f"destino não permitido para consulta: {parts.hostname}")


SECRET_HEADERS = frozenset({"x-apikey", "auth-key"})


class _SafeRedirects(urllib.request.HTTPRedirectHandler):
    """Segue redirecionamento só em HTTPS e só em requisição sem chave de API.

    O ``urllib`` copia os cabeçalhos para o novo destino: sem esta trava, um
    redirecionamento levaria a chave do VirusTotal para outro servidor.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if any(name.lower() in SECRET_HEADERS for name, _ in req.header_items()):
            raise OnlineError("redirecionamento recusado em requisição com chave de API")
        if urlsplit(newurl).scheme != "https":
            raise OnlineError("redirecionamento para fora de HTTPS recusado")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SafeRedirects)


def urllib_transport(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None
) -> HttpResponse:
    """Transporte real. Erros HTTP (404, 429...) voltam como resposta, não exceção."""
    check_url(url)
    request = urllib.request.Request(
        url, data=body, method=method, headers={"User-Agent": USER_AGENT, **headers}
    )
    try:
        with _OPENER.open(request, timeout=TIMEOUT) as response:
            return HttpResponse(response.status, response.read(MAX_RESPONSE))
    except urllib.error.HTTPError as exc:
        return HttpResponse(exc.code, exc.read(MAX_RESPONSE))
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        # HTTPException: resposta cortada no meio ou fora do protocolo
        # (IncompleteRead, BadStatusLine...), que não é subclasse de OSError.
        reason = getattr(exc, "reason", None) or exc or type(exc).__name__
        raise OnlineError(f"falha de rede: {reason}") from None
