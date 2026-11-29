# Ferramenta 2: analisador de e-mails de phishing

`soc-toolkit phishing` lê um arquivo `.eml` e devolve uma **nota de risco de 0 a 100 com a lista
de motivos**. Cada motivo diz o sinal encontrado, a evidência ("`paypa1[.]test` imita PayPal") e a
técnica do MITRE ATT&CK.

> O resultado é um **indício para investigação, não um veredito**. Nota alta não prova que o
> e-mail é golpe, e nota baixa não prova que é seguro. Um phishing bem feito, vindo de uma conta
> legítima invadida, pode passar sem nenhum sinal.

**Anexos nunca são abertos nem executados** e **links nunca são acessados**. A análise padrão é
100% offline: um teste bloqueia o socket e falha se qualquer amostra tentar usar a rede.

## Que problema resolve

O usuário reporta um e-mail suspeito e o analista precisa responder rápido: é golpe? O que um
cliente de e-mail esconde é justamente o que importa:

- o **domínio real** por trás do nome de exibição ("PayPal" `<servico@paypa1-seguranca.test>`);
- para onde vai a **resposta** (`Reply-To`) e o que o **servidor de destino** concluiu sobre SPF,
  DKIM e DMARC;
- o **destino real** de cada link, quando o texto mostra outro endereço;
- o **tipo real** de um anexo `fatura.pdf.exe` que diz ser PDF.

## Como funciona

```
.eml (bytes) ──> message.py ──┬──> headers.py      remetente, Reply-To, Return-Path, SPF/DKIM/DMARC, Received
                 (email da    ├──> attachments.py  nome, tipo real (assinatura), SHA-256: nunca abre
                  stdlib)     ├──> links.py ──> urls/  texto x destino; heurísticas de URL
                              └──> online/ (só com --online): VirusTotal, URLhaus, RDAP
                                        │
                       todos produzem Reason (código, motivo, evidência, ATT&CK)
                                        │
                              scoring.py ──> nota 0-100 + nível ──> texto / JSON
```

1. **Leitura.** O `.eml` é lido como bytes (até 50 MB) pelo pacote `email` da biblioteca padrão.
   Cabeçalho ou MIME malformado vira um *defeito*, listado no relatório, e a análise continua.
2. **Analisadores.** Cada um devolve uma lista de `Reason`. Nenhum sabe da nota.
3. **Pontuação.** `scoring.py` agrupa os motivos por código, soma os pesos e classifica.
4. **Saída.** Texto para o analista, com **tudo desarmado** (`hxxps://site[.]com`) e caracteres
   de controle neutralizados, ou `--json` para automação.

### Cabeçalhos e autenticação

| Sinal | Peso | Por quê |
|---|---|---|
| Domínio do remetente **imita uma marca** (`paypa1`, `micros0ft`, `bradesko`) | 35 | quase nunca é acidental |
| Domínio do remetente **usa o nome da marca** fora do domínio oficial (`correios-entregas.test`) | 30 | quem controla o endereço não é a marca |
| **Nome de exibição** com marca, de domínio que não é dela | 25 | é o que o usuário lê; nomes de marca são palavras comuns, por isso pesa menos que o domínio |
| Nome de exibição **contém outro e-mail** (`"sac@banco.example" <golpe@x.test>`) | 20 | o cliente mostra o nome, não o endereço |
| **Reply-To** de outro domínio | 15 | a resposta vai para o golpista |
| **Return-Path** de outro domínio | 5 | comum em serviços de envio em massa legítimos: pesa pouco |
| Sem **From** válido | 10 | e-mail legítimo sempre tem remetente |
| **DMARC** falhou | 25 | o From não está alinhado com nenhuma autenticação válida |
| **SPF** falhou / softfail | 15 / 8 | servidor não autorizado pelo domínio do envelope |
| **DKIM** falhou | 10 | assinatura inválida: conteúdo ou remetente alterado (também acontece com listas de e-mail) |
| Cadeia **Received** com horário voltando | 5 | salto forjado ou relógio errado: sinal fraco |

- **Só o `Authentication-Results` de cima conta.** É o que o servidor de destino gravou. Os de
  baixo vieram com a mensagem e podem ter sido escritos pelo golpista. A amostra
  [`paypal_link_falso.eml`](../samples/phishing/paypal_link_falso.eml) tem um falso, com
  `spf=pass`, que é ignorado (há um teste para isso).
- **Só vale o `método=resultado` que abre cada bloco** entre `;`. O resto do bloco traz texto
  escolhido pelo remetente: o endereço do envelope em `smtp.mailfrom=dkim=pass@golpe.test` não
  pode ser lido como "DKIM passou". Comentários `( )` e textos entre aspas também são descartados
  antes da leitura.
- Sem `Authentication-Results`, usa o `Received-SPF`. Sem nenhum dos dois, o relatório diz que
  não dá para avaliar. E-mail exportado de um cliente costuma vir assim.
- A **cadeia Received** é mostrada como evidência, do remetente ao destino. Só os saltos gravados
  pelos servidores de destino são confiáveis, por isso ela quase não pesa.

### Anexos

| Sinal | Peso | ATT&CK |
|---|---|---|
| Nome com **RLO** (U+202E), que inverte o texto na tela | 35 | T1036.002 |
| **Dupla extensão** (`fatura.pdf.exe`, inclusive com espaços antes da extensão real) | 30 | T1036.007 |
| **Executável, script ou atalho** (`.exe`, `.js`, `.vbs`, `.lnk`, `.hta`...), pela extensão ou pela assinatura | 30 | T1566.001 |
| **Imagem de disco** (`.iso`, `.img`, `.vhd`): o conteúdo escapa do aviso de arquivo baixado da internet | 30 | T1566.001 |
| **Conteúdo diferente do tipo declarado** (diz PDF, começa com `MZ`) | 30 | T1566.001 |
| **Office com macro** (`.docm`, `.xlsm`...) | 20 | T1566.001 |
| **HTML/SVG** (página de login falsa que abre direto no navegador) | 20 | T1566.001 |
| **Compactado** (`.zip`, `.rar`, `.7z`): o conteúdo não é inspecionado | 5 | T1566.001 |

O anexo é decodificado **em memória**. A ferramenta calcula o SHA-256 e olha só os primeiros
bytes (a assinatura, ou *magic bytes*) para saber o tipo real. Nada é gravado em disco, e um teste
confere que o diretório de trabalho e o temporário continuam vazios.

### Links e URLs

Os links vêm de `<a href>`, `<area href>` e `<form action>` no HTML (lido com `html.parser`, sem
baixar imagens nem rodar scripts) e de URLs soltas no texto. O texto *dentro* de um link não é
tratado como URL solta: ele é comparado com o destino.

| Sinal | Peso | Exemplo (fictício) |
|---|---|---|
| Domínio **imita uma marca** | 35 | `paypa1.test`, `bradesko-cliente.test`, `micr`+"о" cirílico+`soft.test` |
| **IP em notação ofuscada** | 35 | `http://3405803777/` é `203.0.113.1` |
| **Marca fora do domínio oficial** | 30 | `seguranca.paypal.com.conta-verificada.test` (quem manda é `conta-verificada.test`) |
| **Texto do link mostra outro endereço** | 25 | texto `https://www.paypal.example/conta`, destino `http://paypa1.test/login` |
| **IP no lugar do domínio** | 25 | `http://203.0.113.45/paypal/login` |
| **`algo@` antes do host** | 25 | `http://office365.example@203.0.113.9/`: o navegador vai para o IP |
| **Punycode** (`xn--`), mostrando os alfabetos misturados | 20 | `xn--micrsoft-qbh.test` (CYRILLIC, LATIN) |
| Link `javascript:` / `data:` | 20 | executa código em vez de levar a um site |
| **Formulário no corpo** do e-mail | 15 | `<form action="http://...">` pedindo CPF |
| **3 ou mais subdomínios** (sem contar `www`) | 10 | esconde o domínio real no fim |
| **Encurtador** | 10 | esconde o destino |
| **TLD com muito abuso** | 10 | `.zip`, `.top`, `.xyz`... (não prova nada sozinho) |
| **Porta fora do padrão** | 5 | `:8081` |

**A URL é lida como o navegador lê** (`urls/parse.py`, função `clean_url`). Antes de qualquer
sinal, a ferramenta faz a mesma limpeza que o navegador: tira tab e quebra de linha do meio da
URL (`http://pay⇥pa1.test` abre `paypa1.test`), trata a barra invertida como barra
(`http://golpe.test\@banco.example/` abre `golpe.test`, não `banco.example`) e decodifica `%xx`
no host (`%70aypa1.test` é `paypa1.test`). Sem isso, o atacante escreveria uma URL que a
ferramenta lê de um jeito e o navegador de outro. Na saída, uma URL embutida em outra
(`?para=https://golpe.test`, o redirecionador aberto) também aparece desarmada.

**Como a imitação de marca é detectada** (`urls/brands.py`). Para cada rótulo do domínio (sem o
sufixo público), a ferramenta procura três coisas:

1. o **nome exato** da marca fora do domínio oficial;
2. um **esqueleto** igual à marca: troca `0`→`o`, `1`→`l`/`i`, `rn`→`m`, `vv`→`w` e letras
   cirílicas ou gregas parecidas com latinas pelas latinas;
3. **distância de edição** pequena (Damerau-Levenshtein): 1 para palavras-chave de 6 letras ou
   mais, 2 a partir de 10.

Para evitar alarme falso, palavras-chave curtas não usam distância (`caixa` e `baixa` ficariam a
1 de distância). Marcas cujo nome é palavra comum (`correios`) só valem por nome exato ou
esqueleto. A marca precisa ser um rótulo inteiro, ou um pedaço separado por hífen: `pineapple` não
é Apple e `amazonia` não é Amazon (há testes para os dois).

A lista ([`brands.json`](../src/soc_toolkit/phishing/urls/data/brands.json)) tem 22 marcas muito
imitadas no Brasil e no mundo: bancos, Correios, gov.br, Receita Federal, PayPal, Microsoft,
Google... Domínios que hospedam conteúdo de **qualquer cliente** (`windows.net`, `sharepoint.com`,
`amazonaws.com`, `googleusercontent.com`) ficam de fora de propósito, porque são muito usados para
hospedar phishing. Marcas próprias (a da sua empresa, por exemplo) entram com
`--brands arquivo.json`.

### Pontuação

- Sinais com o **mesmo código contam uma vez**, com todas as evidências agrupadas. Trinta links
  para o mesmo IP não valem trinta vezes o mesmo indício.
- A nota é a soma dos pesos, **limitada a 100**.
- **Baixo** abaixo de 30, **médio** de 30 a 59, **alto** de 60 para cima.
- Os pesos são uma **escolha de projeto**, não uma estatística medida sobre e-mails reais. Eles
  ficam todos em `WEIGHTS` ([`scoring.py`](../src/soc_toolkit/phishing/scoring.py)), e um teste
  garante que cada código usado no código-fonte tem peso.

### `--online`: reputação e idade do domínio

| Serviço | O que consulta | Chave | Motivo gerado |
|---|---|---|---|
| [VirusTotal](https://www.virustotal.com/) (API v3) | domínio, IP, SHA-256 do anexo | `VIRUSTOTAL_API_KEY` | `online_malicious` (40) com 2+ motores marcando |
| [URLhaus](https://urlhaus.abuse.ch/) | host, SHA-256 do anexo | `URLHAUS_AUTH_KEY` | `online_listed_urlhaus` (40) |
| [RDAP](https://rdap.org/) (sucessor do WHOIS) | data de registro do domínio | não precisa | `online_new_domain` (25) se registrado há menos de 30 dias, hoje ou na data do e-mail |

Decisões de privacidade e segurança:

- **Só saem domínios, IPs e hashes. A URL completa nunca é enviada.** Link de phishing costuma
  levar um token que identifica a vítima (`.../reset?u=ana&t=8f3a`); mandar isso a terceiros
  vazaria quem recebeu o e-mail. Há um teste que confere todas as requisições.
- **Nenhum arquivo é enviado.** Anexos são consultados pelo SHA-256: enviar o arquivo ao
  VirusTotal o deixaria disponível para a comunidade dele.
- **Nada é submetido para análise.** Se o serviço não conhece o alvo, o resultado é "desconhecido".
- **A URL suspeita nunca é acessada.** O transporte HTTP só aceita HTTPS para os três hosts das
  APIs. Redirecionamento só é seguido em HTTPS e **nunca** em requisição com chave de API (o
  `urllib` copiaria a chave para o novo destino).
- **Chaves** só por variável de ambiente ou por um `.env` local (veja
  [`.env.example`](../.env.example)), e nunca aparecem na saída. Sem chave, o serviço é pulado e
  o relatório diz qual variável definir.
- **A data do e-mail só acrescenta suspeita.** O cabeçalho `Date` é escrito pelo remetente.
  Por isso a idade do domínio é calculada duas vezes, na data da análise e na data do e-mail, e
  basta uma dar menos de 30 dias. Uma data forjada (no futuro, ou antes do registro) não faz um
  domínio novo parecer velho.
- **Limite de consultas.** O plano gratuito do VirusTotal permite poucas consultas por minuto.
  Por isso cada serviço faz no máximo `--max-lookups` (padrão 4) consultas por e-mail, na ordem:
  anexos, hosts dos links, domínios do remetente.

> **Teste honesto:** o modo `--online` foi testado só com um transporte falso que imita as
> respostas documentadas das APIs. Ele **ainda não foi rodado contra as APIs reais**.

## Instalação e uso

Mesma instalação do projeto (veja o [README](../README.md)). Requer Python 3.11+ e só a
biblioteca padrão.

```bash
soc-toolkit phishing email.eml
soc-toolkit phishing email.eml --json > analise.json
soc-toolkit phishing email.eml --brands marcas_da_empresa.json
soc-toolkit phishing email.eml --online --max-lookups 2
cat email.eml | soc-toolkit phishing -
```

| Opção | Padrão | Significado |
|---|---|---|
| `--json` | (desligado) | saída em JSON |
| `--online` | (desligado) | consulta VirusTotal, URLhaus e RDAP (só domínios, IPs e hashes) |
| `--max-lookups` | `4` | consultas por serviço no modo `--online` |
| `--brands` | (nenhum) | JSON com marcas extras, no formato de `brands.json` |

**Códigos de saída:** `0` = risco baixo, `1` = risco médio ou alto, `2` = erro (arquivo
inexistente ou maior que 50 MB, lista de marcas inválida, estrutura MIME aninhada demais).
Qualquer falha não prevista também sai com `2`, nunca com `1`; `SOC_TOOLKIT_DEBUG=1` mostra o
rastro completo.

Para obter o `.eml`: no Gmail, "Mostrar original" e depois "Fazer download do original"; no
Thunderbird, "Salvar como"; no Outlook na web, a opção de baixar a mensagem. O Outlook para
Windows salva no formato `.msg`, que esta ferramenta **não** lê.

## Exemplo de entrada e saída

Trecho de [`samples/phishing/paypal_link_falso.eml`](../samples/phishing/paypal_link_falso.eml)
(fictício: hosts em `.test`/`.example`, IPs de documentação):

```
Authentication-Results: mx.destino.example;
	spf=fail (sender IP is 203.0.113.45) smtp.mailfrom=envio-massa.test;
	dkim=none (message not signed);
	dmarc=fail (p=reject dis=none) header.from=paypa1-seguranca.test
...
Authentication-Results: mx.destino.example; spf=pass smtp.mailfrom=paypa1-seguranca.test;
	dkim=pass header.d=paypa1-seguranca.test; dmarc=pass        <- forjado pelo remetente
From: "PayPal" <servico@paypa1-seguranca.test>
Reply-To: <atendimento.rapido@suporte-contas.test>
...
<a href="http://paypa1.test/login/verificar?c=AB12">https://www.paypal.example/minha-conta</a>
```

Comando e saída real:

```
$ soc-toolkit phishing samples/phishing/paypal_link_falso.eml
========================================================================
RISCO: ALTO (100/100)
========================================================================
Arquivo:     samples/phishing/paypal_link_falso.eml
Assunto:     Sua conta foi limitada – ação necessária
De:          "PayPal" <servico[@]paypa1-seguranca[.]test>
Reply-To:    <atendimento.rapido[@]suporte-contas[.]test>
Return-Path: <bounce-7731[@]envio-massa[.]test>
Data:        Sat, 14 Nov 2026 09:12:00 -0300
Autenticação (Authentication-Results de mx[.]destino[.]example): SPF fail | DKIM none | DMARC fail

Motivos:
  +35  cabeçalho    domínio imita uma marca conhecida  [T1656]
         - remetente: paypa1-seguranca[.]test imita PayPal (paypal[.]com)
  +35  link         domínio imita uma marca conhecida  [T1656, T1566.002]
         - hxxp://paypa1[.]test/login/verificar?c=AB12: paypa1[.]test imita PayPal (paypal[.]com)
  +30  link         nome de marca usado fora do domínio oficial  [T1656, T1566.002]
         - hxxp://seguranca[.]paypal[.]com[.]conta-verificada[.]test/entrar: seguranca[.]paypal[.]com[.]conta-verificada[.]test usa 'paypal' (PayPal), mas quem controla o endereço é conta-verificada[.]test
  +25  cabeçalho    nome de exibição usa uma marca, mas o endereço não é dela  [T1656]
         - "PayPal" enviado de paypa1-seguranca[.]test (oficial: paypal[.]com)
  +25  autenticação DMARC falhou: o From não está alinhado com um SPF ou DKIM válido
         - dmarc=fail (Authentication-Results de mx[.]destino[.]example)
  +25  link         texto do link mostra um endereço, mas o link leva para outro  [T1566.002]
         - texto "hxxps://www[.]paypal[.]example/minha-conta" leva a hxxp://paypa1[.]test/login/verificar?c=AB12
  +25  link         IP no lugar do domínio  [T1566.002]
         - hxxp://203[.]0[.]113[.]45/paypal/login
  +15  cabeçalho    Reply-To aponta para outro domínio: a resposta não vai para o remetente
         - From paypa1-seguranca[.]test, Reply-To atendimento.rapido[@]suporte-contas[.]test
  +15  autenticação SPF falhou: o servidor que entregou não está autorizado pelo domínio
         - spf=fail (Authentication-Results de mx[.]destino[.]example)
  +10  link         3 ou mais subdomínios, um jeito de esconder o domínio real  [T1566.002]
         - seguranca[.]paypal[.]com[.]conta-verificada[.]test (domínio real: conta-verificada[.]test)
  +5   cabeçalho    Return-Path (envelope) de outro domínio; comum em serviços de envio em massa
         - From paypa1-seguranca[.]test, Return-Path bounce-7731[@]envio-massa[.]test

Links (3), desarmados:
  hxxp://paypa1[.]test/login/verificar?c=AB12  <- url_lookalike, link_text_mismatch
      texto: "hxxps://www[.]paypal[.]example/minha-conta"
  hxxp://seguranca[.]paypal[.]com[.]conta-verificada[.]test/entrar  <- url_brand_in_domain, url_many_subdomains
      texto: "Central de segurança"
  hxxp://203[.]0[.]113[.]45/paypal/login  <- url_ip
      texto: "Clique aqui"

Cadeia Received (2 saltos, do remetente ao destino):
  1. smtp[.]envio-massa[.]test [203[.]0[.]113[.]45] -> mx[.]destino[.]example em 2026-11-14T09:12:05-03:00
  2. mx[.]destino[.]example [192[.]0[.]2[.]25] -> caixa[.]destino[.]example em 2026-11-14T09:12:07-03:00
  (só os saltos gravados pelos servidores de destino são confiáveis)

Consultas online: desligadas (use --online).

ATT&CK: T1566.002 Phishing: Spearphishing Link, T1656 Impersonation

Indício para investigação, não veredito: confirme antes de agir (cabeçalhos completos, contato com o remetente).
```

Trecho do `--json` para
[`correios_anexo.eml`](../samples/phishing/correios_anexo.eml), um anexo que se diz PDF e
começa com a assinatura de executável do Windows:

```json
{
  "score": 100,
  "level": "alto",
  "attachments": [
    {
      "filename": "fatura_2026.pdf.exe",
      "declared_type": "application/pdf",
      "detected_type": "executável Windows (PE)",
      "size": 170,
      "sha256": "ea118cc2468616338a8d81888ea078177dbd76487fc0c0d807fd3fe7c19b0414",
      "reasons": [
        "attachment_double_extension",
        "attachment_dangerous",
        "attachment_type_mismatch"
      ]
    }
  ],
  "reasons": [
    {
      "code": "attachment_type_mismatch",
      "weight": 30,
      "category": "anexo",
      "message": "o conteúdo do anexo não é do tipo que o nome ou o Content-Type dizem",
      "evidence": [
        "fatura_2026.pdf.exe: declarado application/pdf, extensão .exe, conteúdo executável Windows (PE)"
      ],
      "occurrences": 1,
      "mitre_attack": [
        {
          "id": "T1566.001",
          "name": "Phishing: Spearphishing Attachment",
          "url": "https://attack.mitre.org/techniques/T1566/001/"
        }
      ]
    }
  ]
}
```

O JSON completo também traz `reasons` (com `code`, `weight`, `evidence` e `mitre_attack`),
`headers` (remetente, autenticação, cadeia Received), `links` (URL original **e** desarmada),
`online` e `defects`.

As outras amostras são:

| Amostra | Nota | O que mostra |
|---|---|---|
| [`legitimo_newsletter.eml`](../samples/phishing/legitimo_newsletter.eml) | 0, baixo | SPF/DKIM/DMARC ok, Return-Path de subdomínio do próprio remetente, link de descadastro para um serviço de envio. **Nenhum motivo**: serve para medir falso positivo |
| [`microsoft_punycode.eml`](../samples/phishing/microsoft_punycode.eml) | 100, alto | `micros0ft`, punycode com "о" cirílico, IP decimal, truque do `@`, Received voltando no tempo, sem Authentication-Results |
| [`malformado.eml`](../samples/phishing/malformado.eml) | 45, médio | sem From, encoded-word quebrado (mostrado cru), charset inexistente, base64 inválido, multipart sem fim: nada disso derruba a análise |

## Mapeamento MITRE ATT&CK

| Achado | Técnica |
|---|---|
| Links maliciosos (texto enganoso, IP, punycode, encurtador...) | [T1566.002: Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) |
| Anexos perigosos | [T1566.001: Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) |
| Domínio ou nome de exibição imitando marca | [T1656: Impersonation](https://attack.mitre.org/techniques/T1656/) |
| Dupla extensão | [T1036.007: Masquerading: Double File Extension](https://attack.mitre.org/techniques/T1036/007/) |
| RLO no nome do anexo | [T1036.002: Masquerading: Right-to-Left Override](https://attack.mitre.org/techniques/T1036/002/) |

## Limitações conhecidas

- **Heurística, não veredito.** Um phishing enviado de uma conta legítima invadida passa no SPF,
  DKIM e DMARC e pode não ter nenhum dos sinais acima. Um e-mail legítimo de marketing pode somar
  pontos com links rastreados e encurtadores.
- **Só `.eml`.** O formato `.msg` do Outlook não é lido. E-mails anexados dentro do e-mail
  (`message/rfc822`) aparecem como anexo, mas não são analisados por dentro.
- **Compactados não são abertos.** Um `.zip` com executável dentro aparece só como compactado
  (peso 5). Abrir o arquivo contrariaria a regra de nunca abrir anexos, e o `.zip` pode ter senha.
- **Assinatura de executável simples.** Qualquer arquivo que comece com `MZ` é tratado como
  executável do Windows. É raro um arquivo legítimo começar assim, mas acontece.
- **Domínio registrável aproximado.** Sem a Public Suffix List, a ferramenta conhece só os
  sufixos compostos mais comuns (`com.br`, `gov.br`, `co.uk`...). Em sufixos que não estão na
  lista, como serviços de hospedagem com subdomínio por cliente (`*.blogspot.com`), dois clientes
  diferentes parecem o mesmo domínio.
- **Marca colada em outra palavra não é pega.** `paypalseguro.test`, sem hífen, escapa. Procurar
  a marca como pedaço de palavra geraria falso positivo (`amazonia`, `pineapple`).
- **Tamanho limitado.** São analisadas no máximo 2000 partes MIME por e-mail (o relatório avisa
  quando passa disso), e um e-mail com milhares de partes uma dentro da outra é recusado com
  erro: o leitor de e-mail do Python é recursivo e estouraria a pilha. No texto, assunto e
  remetente são cortados em 200 caracteres; o JSON traz o valor inteiro.
- **Lista de marcas fixa.** Marcas fora da lista não são detectadas; use `--brands`.
- **Pesos não calibrados.** Foram escolhidos com base no quanto cada sinal costuma separar
  phishing de e-mail legítimo, mas não foram medidos sobre uma base real de e-mails.
- **`--online` não testado contra as APIs reais** (veja acima), e sujeito aos limites e à
  disponibilidade dos serviços.

## Testes

```bash
pytest tests/phishing   # testes da Ferramenta 2
pytest                  # todos os testes do projeto
```

Os testes cobrem:

- cada heurística de URL, com os casos que **não** devem disparar: domínio oficial, `pineapple`,
  `amazonia`, `correio`, `baixa`;
- cabeçalhos: o Authentication-Results forjado é ignorado, resultados falsos escondidos em
  `smtp.mailfrom`, comentários e aspas, Received fora de ordem com tolerância de relógio,
  encoded-word quebrado e cabeçalhos com lixo;
- URLs hostis: tab no meio do host, barra invertida, `%xx` no host, URL embutida em outra, e o
  defang que nunca falha;
- entrada hostil: MIME aninhado em milhares de níveis, partes demais, assunto de 200 mil
  caracteres e resposta de rede cortada no meio;
- data do e-mail forjada (no futuro ou antes do registro) não esconde domínio novo;
- anexos: hash, assinatura de cada tipo, RLO e dupla extensão, e **nada gravado em disco**;
- links: texto x destino, formulários, `javascript:`, entidades HTML, `<script>` ignorado e
  limite de links;
- pontuação: agrupamento por código, teto de 100 e as fronteiras de nível;
- consultas online com transporte falso: o que é enviado (**nunca** a URL completa, **nunca** o
  arquivo), a chave nunca aparece no relatório, limite de consultas e travas de redirecionamento;
- a CLI de ponta a ponta com cada amostra, um teste que **bloqueia o socket** no modo offline e
  um que confere que a saída em texto nunca tem um link clicável (`http://` ou `https://`);
- uma varredura que falha se uma amostra de e-mail tiver host fora de `.test`/`.example`/
  `example.com`, inclusive dentro de corpos em base64.

## Como isso entra no SOC (plano, ainda não implementado)

> Nada desta seção existe ainda. É o plano para as próximas etapas do projeto.

1. **Caixa de reporte.** Os usuários encaminham e-mails suspeitos para uma caixa dedicada
   (por exemplo, `phishing@empresa`), como anexo `.eml`.
2. **Automação.** O n8n lê essa caixa, salva o `.eml` original e roda
   `soc-toolkit phishing --json` (com `--online` se houver chaves).
3. **Decisão pelo código de saída.** `0` fecha o caso com uma resposta automática ao usuário
   ("não encontramos sinais, mas obrigado por reportar"). `1` abre um chamado com o JSON anexado
   para um analista.
4. **SIEM.** O resultado vai para o Wazuh como evento, para correlacionar com outros sinais: o
   mesmo domínio em logs de proxy, o mesmo hash detectado num endpoint.
5. **Resposta humana.** Bloquear o domínio, apagar a mensagem das outras caixas ou redefinir a
   senha de quem clicou continua sendo decisão do analista.
