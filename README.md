# soc-toolkit

> **English summary.** Small, defensive Python tools for a home SOC, written to practice
> *detecting, investigating and documenting*. Tool 1 (`bruteforce`) parses Linux `auth.log`
> files as a stream, or Windows logon events 4625/4624 exported as JSON/CSV (including Winlogbeat
> and Wazuh alert shapes), and flags brute force (T1110.001), password spraying (T1110.003) and,
> most importantly, a **successful login right after repeated failures** (T1110 + T1078). It
> outputs a readable table or JSON with the reasons and the evidence line numbers behind each
> finding. Tool 2 (phishing `.eml` analyzer) is planned. Standard library only (plus `tzdata`
> on Windows), tested with `pytest`, linted with `ruff`. All sample data is fictional
> (RFC 5737 / RFC 3849 documentation IPs, `example.com`). Findings are leads for an analyst,
> not verdicts.

Ferramentas defensivas em Python, pequenas e testadas, que vão virar peças de um SOC caseiro
(Wazuh + automação com n8n). O foco é **detectar, investigar e documentar**: cada achado vem
com o motivo, a técnica do MITRE ATT&CK e as linhas do log que servem de evidência.

## Ferramentas

| Ferramenta | Status | O que faz |
|---|---|---|
| [`bruteforce`](docs/bruteforce.md) | ✅ `auth.log` do Linux · ✅ eventos 4625/4624 do Windows (JSON/CSV) | força bruta, password spraying e **login aceito após falhas** |
| `phishing` | ⏳ planejada | análise de `.eml`: cabeçalhos, SPF/DKIM/DMARC, anexos (só hash, nunca abre) e URLs |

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
```

Também funciona como `python -m soc_toolkit ...`. Exemplos completos de entrada e saída,
regras, limitações e o mapeamento ATT&CK estão em [`docs/bruteforce.md`](docs/bruteforce.md).

## Estrutura

```
src/soc_toolkit/
  cli.py                 ponto de entrada: soc-toolkit <ferramenta>
  common/                tempo e fuso, leitura de arquivos (BOM/UTF-16), IPs, saída, catálogo ATT&CK
  bruteforce/
    events.py            AuthEvent: formato comum que todo parser produz
    parsers/linux_auth.py        auth.log do OpenSSH
    parsers/windows_security.py  eventos 4625/4624 em JSON/CSV (inclui Winlogbeat e Wazuh)
    detectors.py         regras com janela deslizante por IP
    findings.py          achado, tipo e severidade
    report.py            tabela e JSON
tests/                   pytest (inclui verificação de que só há dados fictícios)
samples/                 logs e exportações FICTÍCIAS
docs/                    documentação de cada ferramenta
```

## Princípios do projeto

- **Só defesa.** Nada de ferramenta ofensiva. Os anexos de e-mail (Ferramenta 2) nunca serão
  abertos nem executados, só identificados por hash.
- **Só dados fictícios.** Os IPs vêm dos blocos de documentação (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) e os e-mails usam `example.com`. O
  teste [`tests/test_repo_safety.py`](tests/test_repo_safety.py) varre o repositório e falha se
  encontrar qualquer outro endereço.
- **Segredos só por variável de ambiente.** Veja [`.env.example`](.env.example). O `.env` está
  no `.gitignore`. Hoje nenhuma ferramenta usa chaves: as consultas online da Ferramenta 2
  ficarão atrás de uma opção explícita `--online`.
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
