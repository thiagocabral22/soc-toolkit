"""Clientes de VirusTotal, URLhaus e RDAP, só para **consulta**.

Decisão de privacidade: só saem da máquina **domínios, IPs e hashes**.

* A URL completa nunca é enviada. Link de phishing costuma ter um token que
  identifica a vítima (``.../reset?u=ana&t=8f3a...``); mandar isso a um
  serviço de terceiros vazaria quem recebeu o e-mail.
* Nenhum arquivo é enviado: anexos são consultados pelo SHA-256. Enviar um
  arquivo ao VirusTotal o deixa disponível para a comunidade dele, e um
  anexo de ataque direcionado pode conter dados da empresa.
* Nenhuma consulta *submete* algo para análise. Se o serviço não conhece o
  domínio ou o hash, o resultado é "desconhecido".

Cada consulta devolve um ``Lookup``. Falhas (rede, chave inválida, limite
de requisições) viram ``Lookup`` com status de erro e não interrompem a
análise offline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from urllib.parse import quote, urlencode

from soc_toolkit.phishing.online.http import OnlineError, Transport

VT_BASE = "https://www.virustotal.com/api/v3"
URLHAUS_BASE = "https://urlhaus-api.abuse.ch/v1"
RDAP_BASE = "https://rdap.org"


class LookupStatus(StrEnum):
    MALICIOUS = "malicious"  # o serviço aponta como malicioso
    LISTED = "listed"  # presente numa lista de ameaças (URLhaus)
    CLEAN = "clean"  # conhecido, sem marcação
    UNKNOWN = "unknown"  # o serviço não conhece
    INFO = "info"  # resultado informativo (RDAP: data de registro)
    ERROR = "error"
    SKIPPED = "skipped"  # sem chave, ou acima do limite de consultas


@dataclass(slots=True)
class Lookup:
    provider: str
    target: str  # domínio, IP ou SHA-256
    kind: str  # "domain", "ip" ou "file"
    status: LookupStatus
    detail: str = ""
    data: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "target": self.target,
            "kind": self.kind,
            "status": self.status.value,
            "detail": self.detail,
            "data": self.data,
        }


def _http_error(provider: str, target: str, kind: str, status: int) -> Lookup:
    messages = {
        401: "chave de API inválida",
        403: "acesso negado (chave sem permissão)",
        429: "limite de consultas atingido",
    }
    detail = messages.get(status, f"HTTP {status}")
    return Lookup(provider, target, kind, LookupStatus.ERROR, detail)


class VirusTotal:
    """API v3. Plano gratuito: 4 consultas por minuto."""

    name = "VirusTotal"
    MALICIOUS_FROM = 2  # 1 motor sozinho erra com frequência

    def __init__(self, api_key: str, transport: Transport) -> None:
        self._key = api_key
        self._transport = transport

    def lookup(self, target: str, kind: str) -> Lookup:
        path = {"domain": "domains", "ip": "ip_addresses", "file": "files"}[kind]
        url = f"{VT_BASE}/{path}/{quote(target, safe='')}"
        try:
            response = self._transport("GET", url, {"x-apikey": self._key}, None)
            if response.status == 404:
                return Lookup(self.name, target, kind, LookupStatus.UNKNOWN, "não conhecido")
            if response.status != 200:
                return _http_error(self.name, target, kind, response.status)
            body = response.json()
        except OnlineError as exc:
            return Lookup(self.name, target, kind, LookupStatus.ERROR, str(exc))

        data = body.get("data")
        attributes = data.get("attributes", {}) if isinstance(data, dict) else {}
        stats = attributes.get("last_analysis_stats", {}) if isinstance(attributes, dict) else {}
        if not isinstance(stats, dict):
            stats = {}
        counts = {k: int(v) for k, v in stats.items() if isinstance(v, int)}
        malicious = counts.get("malicious", 0)
        total = sum(counts.values())
        detail = f"{malicious} de {total} motores marcaram como malicioso"
        status = LookupStatus.MALICIOUS if malicious >= self.MALICIOUS_FROM else LookupStatus.CLEAN
        return Lookup(self.name, target, kind, status, detail, {"last_analysis_stats": counts})


class URLhaus:
    """API do abuse.ch. Exige ``Auth-Key`` (gratuita, em auth.abuse.ch)."""

    name = "URLhaus"

    def __init__(self, auth_key: str, transport: Transport) -> None:
        self._key = auth_key
        self._transport = transport

    def lookup(self, target: str, kind: str) -> Lookup:
        if kind == "file":
            url, form = f"{URLHAUS_BASE}/payload/", {"sha256_hash": target}
        else:
            url, form = f"{URLHAUS_BASE}/host/", {"host": target}
        headers = {"Auth-Key": self._key, "Content-Type": "application/x-www-form-urlencoded"}
        try:
            response = self._transport("POST", url, headers, urlencode(form).encode())
            if response.status != 200:
                return _http_error(self.name, target, kind, response.status)
            body = response.json()
        except OnlineError as exc:
            return Lookup(self.name, target, kind, LookupStatus.ERROR, str(exc))

        query_status = body.get("query_status")
        if query_status in {"no_results", "invalid_host", "invalid_sha256_hash"}:
            return Lookup(self.name, target, kind, LookupStatus.UNKNOWN, "não listado")
        if query_status != "ok":
            return Lookup(self.name, target, kind, LookupStatus.ERROR, f"resposta: {query_status}")
        if kind == "file":
            signature = body.get("signature") or "sem assinatura"
            detail = f"amostra conhecida ({signature})"
            data = {"signature": body.get("signature"), "file_type": body.get("file_type")}
        else:
            count = body.get("url_count", 0)
            detail = f"{count} URL(s) maliciosa(s) registrada(s) neste host"
            data = {"url_count": count}
        return Lookup(self.name, target, kind, LookupStatus.LISTED, detail, data)


class Rdap:
    """RDAP, o sucessor do WHOIS: JSON por HTTPS, sem chave.

    O ``rdap.org`` redireciona para o servidor RDAP do registro responsável
    pelo TLD. Interessa a data de registro: domínio criado há poucos dias é
    um sinal forte, porque golpistas registram domínios para cada campanha.
    """

    name = "RDAP"

    def __init__(self, transport: Transport) -> None:
        self._transport = transport

    def lookup(self, target: str, kind: str = "domain") -> Lookup:
        url = f"{RDAP_BASE}/domain/{quote(target, safe='')}"
        try:
            response = self._transport("GET", url, {"Accept": "application/rdap+json"}, None)
            if response.status == 404:
                return Lookup(self.name, target, kind, LookupStatus.UNKNOWN, "sem registro RDAP")
            if response.status != 200:
                return _http_error(self.name, target, kind, response.status)
            body = response.json()
        except OnlineError as exc:
            return Lookup(self.name, target, kind, LookupStatus.ERROR, str(exc))

        registered = registration_date(body)
        if registered is None:
            return Lookup(self.name, target, kind, LookupStatus.INFO, "data de registro ausente")
        return Lookup(
            self.name,
            target,
            kind,
            LookupStatus.INFO,
            f"registrado em {registered.date().isoformat()}",
            {"registered": registered.isoformat()},
        )


def registration_date(body: dict[str, object]) -> datetime | None:
    events = body.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            value = event.get("eventDate")
            if isinstance(value, str):
                try:
                    parsed = datetime.fromisoformat(value)
                except ValueError:
                    return None
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None
