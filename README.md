# soc-toolkit

> **English summary.** Small, defensive Python tools for a home SOC, written to practice
> *detecting, investigating and documenting*. Tool 1 (`bruteforce`) parses Linux `auth.log`
> files as a stream, or Windows logon events 4625/4624 exported as JSON/CSV (including Winlogbeat
> and Wazuh alert shapes), and flags brute force (T1110.001), password spraying (T1110.003) and,
> most importantly, a **successful login right after repeated failures** (T1110 + T1078). It
> outputs a readable table or JSON with the reasons and the evidence line numbers behind each
> finding. Tool 2 (`phishing`) analyzes an `.eml` file (sender/Reply-To/Return-Path, the
> topmost Authentication-Results for SPF/DKIM/DMARC, the Received chain, attachments by type
> signature and SHA-256, links and offline URL heuristics such as brand lookalikes, punycode
> homographs and obfuscated IPs) and returns a 0-100 risk score **with every reason listed**.
> Attachments are never opened and links are never visited; an optional `--online` mode
> queries VirusTotal, URLhaus and RDAP with domains, IPs and hashes only, never full URLs or
> files. Standard library only (plus `tzdata` on Windows), tested with `pytest`, linted with
> `ruff`. All sample data is fictional (RFC 5737 / RFC 3849 documentation IPs, `example.com`,
> `.test` / `.example`). Findings are leads for an analyst, not verdicts.

Ferramentas defensivas em Python, pequenas e testadas, que vão virar peças de um SOC caseiro
(Wazuh + automação com n8n). O foco é **detectar, investigar e documentar**: cada achado vem
com o motivo, a técnica do MITRE ATT&CK e as linhas do log que servem de evidência.

## Ferramentas

| Ferramenta | Status | O que faz |
|---|---|---|
| [`bruteforce`](docs/bruteforce.md) | ✅ `auth.log` do Linux · ✅ eventos 4625/4624 do Windows (JSON/CSV) | força bruta, password spraying e **login aceito após falhas** |
| [`phishing`](docs/phishing.md) | ✅ análise offline · ✅ `--online` (testado só com respostas simuladas) | nota de risco **com os motivos** para um `.eml`: remetente, SPF/DKIM/DMARC, anexos (nunca abertos), links e imitação de marca |

## Início rápido

Requer Python 3.11+.

```bash
git clone https://github.com/thiagocabral22/soc-toolkit.git
cd soc-toolkit
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # Linux/macOS
pip install -e ".[dev]"

soc-toolkit bruteforce samples/bruteforce/mixed_realistic.log --year 2026
soc-toolkit bruteforce samples/bruteforce/mixed_realistic.log --year 2026 --json
soc-toolkit bruteforce samples/bruteforce/windows_rdp_and_success.json --format windows-json
soc-toolkit phishing samples/phishing/paypal_link_falso.eml
soc-toolkit phishing samples/phishing/legitimo_newsletter.eml --json
```

Também funciona como `python -m soc_toolkit ...`. Exemplos completos de entrada e saída,
regras, limitações e o mapeamento ATT&CK estão em [`docs/bruteforce.md`](docs/bruteforce.md) e
[`docs/phishing.md`](docs/phishing.md).

## Estrutura

```
src/soc_toolkit/
  cli.py                 ponto de entrada: soc-toolkit <ferramenta>
  common/                tempo e fuso, arquivos (BOM/UTF-16), IPs, saída segura, .env, catálogo ATT&CK
  bruteforce/
    events.py            AuthEvent: formato comum que todo parser produz
    parsers/linux_auth.py        auth.log do OpenSSH
    parsers/windows_security.py  eventos 4625/4624 em JSON/CSV (inclui Winlogbeat e Wazuh)
    detectors.py         regras com janela deslizante por IP
    findings.py          achado, tipo e severidade
    report.py            tabela e JSON
  phishing/
    message.py           leitura do .eml (pacote email da stdlib), tolerante a MIME quebrado
    headers.py           remetente, Reply-To, Return-Path, SPF/DKIM/DMARC, cadeia Received
    attachments.py       tipo real pela assinatura e SHA-256, sem nunca abrir
    links.py             links do HTML e do texto; texto do link x destino
    urls/                heurísticas de URL, imitação de marca, desarme; listas em urls/data/
    online/              VirusTotal, URLhaus e RDAP (só com --online)
    scoring.py           pesos, nota 0-100 e nível
    report.py            texto desarmado e JSON
tests/                   pytest (inclui verificação de que só há dados fictícios)
samples/                 logs, exportações e e-mails FICTÍCIOS
docs/                    documentação de cada ferramenta
```

## Princípios do projeto

- **Só defesa.** Nada de ferramenta ofensiva.
- **Só dados fictícios.** Os IPs vêm dos blocos de documentação (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), os e-mails usam `example.com` e os
  e-mails de exemplo usam só hosts reservados (`.test`, `.example`). O teste
  [`tests/test_repo_safety.py`](tests/test_repo_safety.py) varre o repositório, inclusive o corpo
  decodificado dos `.eml`, e falha se encontrar qualquer outro endereço. A única exceção é a
  lista de marcas, que precisa dos domínios oficiais reais para saber o que é imitação.
- **Segredos só por variável de ambiente** (ou num `.env` local). Veja
  [`.env.example`](.env.example). O `.env` está no `.gitignore`. As chaves só são usadas com a
  opção explícita `--online` da Ferramenta 2, e nunca aparecem na saída.
- **Nenhum acesso ao que é suspeito.** Anexos nunca são abertos nem gravados em disco, links
  nunca são acessados, e o modo offline não usa a rede (há um teste que bloqueia o socket).
  Toda URL na saída em texto sai desarmada (`hxxps://site[.]com`).
- **Indício, não veredito.** As ferramentas apontam o que merece atenção e explicam o motivo.
  A conclusão é do analista.

## Desenvolvimento

```bash
pytest           # testes
ruff check .     # lint
ruff format .    # formatação
```

## Licença

[MIT](LICENSE)
