# Ferramenta 1: detector de força bruta em logs

`soc-toolkit bruteforce` lê o `auth.log` de um servidor Linux, ou uma exportação dos eventos de
logon **4625/4624** do Windows, e aponta três padrões de ataque: **força bruta**, **password
spraying** e, o mais importante, **login aceito logo depois de várias falhas**.

> O resultado é um **indício para investigação, não um veredito**. Cada achado traz o motivo e
> os números das linhas do log que o geraram, para que um analista confirme no arquivo original.

## Que problema resolve

Um servidor SSH exposto à internet recebe milhares de tentativas de login por dia. Ler o
`auth.log` na mão não escala, e o que realmente importa fica escondido no ruído:

- **qual IP está insistindo** (força bruta) ou **testando muitas contas** (spraying);
- **se alguma dessas tentativas funcionou**: um `Accepted password` vindo do mesmo IP que
  acabou de errar a senha várias vezes. Esse é o achado que exige ação imediata.

## Como funciona

```
auth.log ──────> parser (linux_auth.py) ───────┐
                 lê linha a linha              │
                                               ├──> AuthEvent ──> detector (detectors.py) ──> achados ──> tabela / JSON
JSON / CSV ────> parser (windows_security.py) ─┘    formato        janela deslizante
do Windows       lê tudo e ordena por horário       comum          por IP
```

1. **Parser.** Lê o arquivo **em fluxo** (uma linha por vez, sem carregar tudo na memória) e
   converte cada linha relevante do `sshd` em um `AuthEvent` (horário, IP, usuário, falha ou
   sucesso, número da linha).
2. **Detector.** Para cada IP, mantém só as falhas que ainda estão dentro da janela de tempo
   (um `deque`: entra pela direita, sai pela esquerda quando envelhece). A memória cresce com o
   número de IPs atacantes, não com o tamanho do log.
3. **Saída.** Tabela para leitura humana (o achado crítico vem em destaque no topo) ou `--json`
   para automação.

O parser e o detector são separados de propósito. O parser do Windows entrou sem mexer em
nenhuma regra de detecção: ele só precisa produzir `AuthEvent`.

### Regras de detecção

| Detecção | Regra (padrão, configurável) | Severidade |
|---|---|---|
| **Sucesso após falhas** | login aceito de um IP com **≥ 3 falhas** nos 10 min anteriores | **CRÍTICA** |
| Password spraying | **≥ 5 usuários distintos** falhando a partir do mesmo IP em 10 min | ALTA |
| Força bruta | **≥ 5 falhas** do mesmo IP em 10 min (sem atingir o critério de spraying) | MÉDIA; ALTA se o pico chegar a 4x o limite (20) ou se o alvo incluir `root` (Linux) ou `Administrator` (Windows) |

- Se um IP se encaixa em spraying e em força bruta, ele é classificado como **spraying**, a
  classificação mais específica.
- Sucesso após falhas é independente das outras duas: o mesmo IP pode gerar um achado de força
  bruta **e** um de sucesso após falhas.
- No sucesso após falhas, a saída diz se o usuário que entrou **estava entre os alvos**. Se
  sim, a senha pode ter sido adivinhada.
- A fronteira da janela é inclusiva: 5 falhas entre 10:00:00 e 10:10:00 disparam o alerta.

### Quais linhas contam (Linux)

| Linha do `sshd` | Tratamento |
|---|---|
| `Failed password for [invalid user] X from IP port N ssh2` | falha |
| `Failed keyboard-interactive/pam for ...` | falha |
| `Accepted password` / `Accepted publickey for X from IP ...` | sucesso |
| `message repeated N times: [ Failed password ... ]` | **N** falhas (o rsyslog agrupa repetições), até no máximo 1000 por linha |
| `Invalid user X from IP` | ignorada: o `sshd` também grava o `Failed password` da mesma tentativa |
| `pam_unix(sshd:auth): authentication failure ...` | ignorada: duplica a mesma falha |
| `Failed publickey` | ignorada: clientes testam várias chaves por padrão (falso positivo) |

### Cuidados técnicos (Linux)

- **Ano ausente.** O syslog clássico (`Nov  4 07:35:01`) não tem ano. O ano inicial vem de
  `--year` (padrão: ano atual). Ele só muda quando o mês salta mais de seis meses entre duas
  linhas: dezembro → janeiro avança um ano, e uma linha de dezembro que chega atrasada depois de
  janeiro volta para o ano anterior. Uma linha fora de ordem perto da virada do mês (31/10 depois
  de 01/11, comum com vários processos gravando ao mesmo tempo) não mexe no ano.
- **Log do ano passado.** Sem `--year`, se a primeira linha cair no futuro, o log é do ano
  anterior. É o caso de analisar em janeiro o log de dezembro. Com `--year`, o ano informado
  vale sempre.
- **`message repeated N times`.** O N é limitado a 1000 por linha. O rsyslog só agrupa linhas
  idênticas, e as do `sshd` trazem a porta de origem, então na prática N é pequeno. O limite
  existe para que uma linha forjada com N gigantesco não esgote a memória.
- **Arquivo `.gz` truncado ou corrompido** é erro (código `2`), não relatório parcial: uma
  análise de meio arquivo pareceria completa.
- **Fuso horário.** Linhas sem fuso são interpretadas em **UTC** por padrão, ou no fuso de
  `--tz America/Sao_Paulo`. Linhas ISO 8601 (padrão do rsyslog no Ubuntu 24.04+) usam o fuso
  que já trazem. O fuso usado aparece no fim do relatório.
- **IPv6.** É aceito e normalizado: `2001:0db8:0:0::5` e `2001:db8::5` são o mesmo IP, e
  `::ffff:203.0.113.5` vira `203.0.113.5`.
- **Linhas malformadas** (sem cabeçalho, truncadas, IP inválido, data impossível como
  `Feb 30`) nunca derrubam o programa. São contadas no resumo, e `-v` lista os números delas.
- **Log injection.** O nome de usuário é escolhido pelo atacante. Um usuário chamado
  `root from 192.0.2.1 port 22` tenta forjar o IP. A regex captura o IP que o `sshd` grava no
  **fim** da linha, e há um teste cobrindo esse caso.
- **Bytes inválidos** em UTF-8 são substituídos em vez de interromper a leitura.
- **Arquivos `.gz`** (logs rotacionados) e **entrada padrão** (`-`) são aceitos.
- **Log fora de ordem.** Se o tempo "voltar" mais que uma janela inteira, a janela daquele IP
  recomeça. Sem isso, nada expiraria e a memória cresceria sem limite.

## Eventos do Windows (4625 / 4624)

Com `--format windows-json` ou `--format windows-csv`, a mesma ferramenta lê logons do log
**Security** do Windows. As regras de detecção são as mesmas: o parser só converte cada evento em
`AuthEvent`.

| Evento | Tratamento |
|---|---|
| **4625**: *An account failed to log on* | falha |
| **4624**: *An account was successfully logged on* | sucesso |
| qualquer outro EventID (4634, 4648, 4672...) | irrelevante |
| 4625/4624 sem IP de origem (`-`, vazio, `null`, loopback) | irrelevante: logon local (console, serviço, tarefa agendada), não é ataque pela rede |

### Como exportar

O Windows não tem uma exportação pronta com usuário, IP e tipo de logon em colunas próprias. O
comando abaixo, num PowerShell **aberto como administrador** (o log Security é protegido), gera
o CSV no esquema que a ferramenta espera:

```powershell
$inicio = (Get-Date).AddDays(-1)   # últimas 24 h; ajuste conforme a investigação

Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625, 4624; StartTime = $inicio } |
    ForEach-Object {
        $xml = [xml]$_.ToXml()
        $dados = @{}
        foreach ($d in $xml.Event.EventData.Data) { $dados[$d.Name] = $d.'#text' }
        [pscustomobject]@{
            EventID        = $_.Id
            TimeCreated    = $_.TimeCreated.ToUniversalTime().ToString('o')
            TargetUserName = $dados['TargetUserName']
            IpAddress      = $dados['IpAddress']
            LogonType      = $dados['LogonType']
        }
    } |
    Export-Csv -Path eventos.csv -NoTypeInformation -Encoding UTF8
```

```bash
soc-toolkit bruteforce eventos.csv --format windows-csv
```

Para JSON, troque a última linha por `ConvertTo-Json | Out-File eventos.json` e use
`--format windows-json`.

### Formatos aceitos

- **Esquema plano:** `EventID`, `TimeCreated`, `TargetUserName`, `IpAddress`, `LogonType`.
  Os nomes não diferenciam maiúsculas e colunas extras são ignoradas. Só `EventID`, `TimeCreated`
  e `IpAddress` são obrigatórios.
- **CSV** com separador `,`, `;` (o `-UseCulture` em pt-BR) ou tab, detectado pelo cabeçalho.
- **JSON** como array (`ConvertTo-Json`), um objeto por linha (JSON Lines) ou um objeto único.
- **Winlogbeat** (`winlog.event_id`, `winlog.event_data.*`) e **alertas do Wazuh**
  (`data.win.system.eventID`, `data.win.eventdata.*`). Num `alerts.json` do Wazuh, os alertas que
  não são do Windows (SSH, por exemplo) contam como irrelevantes.
- **Horário** em ISO 8601 (o `ToString('o')` acima) ou `/Date(ms)/`, que é como o
  `ConvertTo-Json` do PowerShell 5.1 grava um DateTime. Horário sem fuso usa o `--tz`.
- **Codificação**: UTF-8, UTF-8 com BOM (`Export-Csv -Encoding UTF8` no PowerShell 5.1) e
  UTF-16 (`Out-File` no PowerShell 5.1), detectados pelo BOM.

Esses formatos foram conferidos com a serialização real do PowerShell 5.1 (`Export-Csv`,
`-UseCulture`, `ConvertTo-Json | Out-File`), usando objetos fictícios montados no próprio
PowerShell. Os formatos do Winlogbeat e do Wazuh foram montados a partir da documentação deles e
**ainda não foram testados contra uma instalação real**.

### Cuidados técnicos (Windows)

- **Ordem.** O `Get-WinEvent` devolve o evento **mais novo primeiro**. Lido nessa ordem, o login
  aceito apareceria antes das falhas e o alerta crítico nunca dispararia. Por isso o parser
  ordena os eventos por horário antes de entregá-los ao detector. Como a evidência segue a ordem
  cronológica, num arquivo invertido os números de linha aparecem decrescentes.
- **Usuário em minúsculas.** Conta do Windows não diferencia maiúsculas. Sem normalizar, um
  atacante que alterna `Admin`, `admin` e `ADMIN` pareceria estar fazendo spraying contra três
  contas.
- **Conta privilegiada por plataforma.** `Administrator`/`Administrador` aumenta a severidade nos
  eventos do Windows. Já no SSH, `administrator` é só mais um nome chutado pelo atacante, e quem
  aumenta a severidade lá continua sendo `root`.
- **Data no formato local é recusada.** `14/11/2026 03:10:01` (o que o `Export-Csv` grava se o
  horário não for convertido) é ambígua: `03/04` é março ou abril dependendo do computador que
  exportou. Esses registros contam como malformados.
- **Arquivo no formato errado.** Um CSV sem as colunas obrigatórias, como o do "Salvar como" do
  Visualizador de Eventos, que guarda usuário e IP só no texto da mensagem, é recusado com
  código de saída `2` e uma mensagem explicando o motivo. Um JSON em que nenhum registro é
  aproveitado gera um aviso no stderr.
- **Número da linha.** A evidência aponta a linha onde o registro começa (no CSV, no JSON Lines
  ou no elemento do array JSON).

### Exemplo

[`samples/bruteforce/windows_rdp_and_success.json`](../samples/bruteforce/windows_rdp_and_success.json)
(fictício, na ordem do `Get-WinEvent`) tem 6 falhas de RDP contra `Administrator` e 4 falhas de
rede contra `maria.silva` (uma delas escrita `Maria.Silva`), seguidas de um login aceito:

```
$ soc-toolkit bruteforce samples/bruteforce/windows_rdp_and_success.json --format windows-json
========================================================================
[!] CRÍTICO: LOGIN BEM-SUCEDIDO APÓS FALHAS. Possível conta comprometida.
========================================================================
  IP:          198.51.100.23
  Usuário:     maria.silva  (estava entre os alvos)
  Login em:    2026-11-14 03:32:45
  Falhas:      4 desde 2026-11-14 03:30:00
  Motivo:      login aceito como 'maria.silva' depois de 4 falhas em até 10 min do mesmo IP, e 'maria.silva' estava entre os alvos: a senha pode ter sido adivinhada
  ATT&CK:      T1110 + T1078
  Evidência:   linhas 41, 33, 25, 17, 9
  Ação:        verificar a sessão, trocar a senha e revisar o que foi feito

Achados (2):

SEVERIDADE  TIPO                 IP             FALHAS  PICO  PRIMEIRA             ÚLTIMA               USUÁRIOS       ATT&CK
----------  -------------------  -------------  ------  ----  -------------------  -------------------  -------------  -----------
CRÍTICA     sucesso após falhas  198.51.100.23  4       4     2026-11-14 03:30:00  2026-11-14 03:32:45  maria.silva    T1110+T1078
ALTA        força bruta          203.0.113.77   6       6     2026-11-14 03:20:01  2026-11-14 03:22:31  administrator  T1110.001

Motivos:
  - 198.51.100.23 (sucesso após falhas): login aceito como 'maria.silva' depois de 4 falhas em até 10 min do mesmo IP, e 'maria.silva' estava entre os alvos: a senha pode ter sido adivinhada
  - 203.0.113.77 (força bruta): 6 falhas em até 10 min (limite: 5); alvo inclui conta privilegiada (administrator)

Fonte: samples/bruteforce/windows_rdp_and_success.json (formato windows-json)
Registros: 15 | eventos de autenticação: 12 | irrelevantes: 3 | malformados: 0
Limites: janela 10 min | força bruta >= 5 falhas | spraying >= 5 usuários | sucesso após >= 3 falhas
Horários em UTC
Indício para investigação, não veredito: confirme nos logs originais.
```

Os 3 registros irrelevantes são um logon de serviço sem IP (`SYSTEM`), uma falha local vinda de
`127.0.0.1` e um logoff (4634). As outras amostras são
[`windows_spraying.csv`](../samples/bruteforce/windows_spraying.csv), com spraying contra 6
contas e uma data em formato local que conta como malformada, e
[`windows_wazuh_alerts.json`](../samples/bruteforce/windows_wazuh_alerts.json), com força bruta via
IPv6 em alertas do Wazuh misturados com um alerta de SSH.

## Instalação e uso

Requer Python 3.11+.

```bash
git clone https://github.com/thiagocabral22/soc-toolkit.git
cd soc-toolkit
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # Linux/macOS
pip install -e ".[dev]"
```

```bash
soc-toolkit bruteforce /var/log/auth.log
soc-toolkit bruteforce auth.log --tz America/Sao_Paulo --year 2026
soc-toolkit bruteforce auth.log.2.gz --json > achados.json
soc-toolkit bruteforce auth.log --window 30 --threshold 10 --spray-users 8 --success-after 5
cat auth.log | soc-toolkit bruteforce -
soc-toolkit bruteforce eventos.csv --format windows-csv --tz America/Sao_Paulo
soc-toolkit bruteforce alerts.json --format windows-json --json
```

| Opção | Padrão | Significado |
|---|---|---|
| `--format` | `linux` | `linux` (auth.log), `windows-json` ou `windows-csv` (eventos 4625/4624) |
| `--json` | (desligado) | saída em JSON |
| `--tz` | `UTC` | fuso dos horários sem fuso (nome IANA) |
| `--year` | ano atual | só `linux`: ano da primeira linha no formato syslog sem ano |
| `--window` | `10` | janela, em minutos |
| `--threshold` | `5` | falhas na janela para força bruta |
| `--spray-users` | `5` | usuários distintos na janela para spraying |
| `--success-after` | `3` | falhas na janela antes de um sucesso para alerta crítico |
| `-v` | (desligado) | lista no stderr as linhas malformadas (no Windows, onde o registro começa) |

**Códigos de saída**, úteis em scripts e automação: `0` = nenhum achado, `1` = há achados,
`2` = erro (arquivo inexistente, `.gz` truncado, opção inválida, fuso desconhecido, CSV do
Windows sem as colunas obrigatórias). Qualquer falha não prevista também sai com `2`, nunca com
`1`: sem isso, um script leria um travamento como "há achados" e dispararia um alerta falso.
Para ver o rastro completo de uma falha dessas, defina `SOC_TOOLKIT_DEBUG=1`.

## Exemplo de entrada e saída

Trecho de [`samples/bruteforce/mixed_realistic.log`](../samples/bruteforce/mixed_realistic.log)
(fictício, IPs de documentação da RFC 5737):

```
Nov 14 02:02:10 srv01 sshd[620]: Failed password for invalid user test from 198.51.100.66 port 33001 ssh2
Nov 14 02:02:31 srv01 sshd[621]: Failed password for invalid user oracle from 198.51.100.66 port 33002 ssh2
...
Nov 14 03:10:01 srv01 sshd[910]: Failed password for root from 203.0.113.50 port 50122 ssh2
Nov 14 03:10:05 srv01 sshd[910]: message repeated 2 times: [ Failed password for root from 203.0.113.50 port 50122 ssh2]
Nov 14 03:10:30 srv01 sshd[911]: Failed password for deploy from 203.0.113.50 port 50130 ssh2
Nov 14 03:11:02 srv01 sshd[911]: Failed password for deploy from 203.0.113.50 port 50130 ssh2
Nov 14 03:11:40 srv01 sshd[912]: Failed password for deploy from 203.0.113.50 port 50141 ssh2
Nov 14 03:12:44 srv01 sshd[913]: Accepted password for deploy from 203.0.113.50 port 50155 ssh2
```

Comando e saída real:

```
$ soc-toolkit bruteforce samples/bruteforce/mixed_realistic.log --year 2026
========================================================================
[!] CRÍTICO: LOGIN BEM-SUCEDIDO APÓS FALHAS. Possível conta comprometida.
========================================================================
  IP:          203.0.113.50
  Usuário:     deploy  (estava entre os alvos)
  Login em:    2026-11-14 03:12:44
  Falhas:      6 desde 2026-11-14 03:10:01
  Motivo:      login aceito como 'deploy' depois de 6 falhas em até 10 min do mesmo IP, e 'deploy' estava entre os alvos: a senha pode ter sido adivinhada
  ATT&CK:      T1110 + T1078
  Evidência:   linhas 15, 16, 17, 18, 19, 20
  Ação:        verificar a sessão, trocar a senha e revisar o que foi feito

Achados (3):

SEVERIDADE  TIPO                 IP             FALHAS  PICO  PRIMEIRA             ÚLTIMA               USUÁRIOS                           ATT&CK
----------  -------------------  -------------  ------  ----  -------------------  -------------------  ---------------------------------  -----------
CRÍTICA     sucesso após falhas  203.0.113.50   6       6     2026-11-14 03:10:01  2026-11-14 03:12:44  deploy, root                       T1110+T1078
ALTA        password spraying    198.51.100.66  6       6     2026-11-14 02:02:10  2026-11-14 02:04:02  ftpuser, git, oracle, postgres +2  T1110.003
ALTA        força bruta          203.0.113.50   6       6     2026-11-14 03:10:01  2026-11-14 03:11:40  deploy, root                       T1110.001

Motivos:
  - 203.0.113.50 (sucesso após falhas): login aceito como 'deploy' depois de 6 falhas em até 10 min do mesmo IP, e 'deploy' estava entre os alvos: a senha pode ter sido adivinhada
  - 198.51.100.66 (password spraying): 6 usuários distintos falharam em até 10 min a partir do mesmo IP (limite: 5)
  - 203.0.113.50 (força bruta): 6 falhas em até 10 min (limite: 5); alvo inclui conta privilegiada (root)

Fonte: samples/bruteforce/mixed_realistic.log (formato linux)
Linhas: 23 | eventos de autenticação: 16 | irrelevantes: 8 | malformadas: 0
Limites: janela 10 min | força bruta >= 5 falhas | spraying >= 5 usuários | sucesso após >= 3 falhas
Horários em UTC; ano assumido para linhas sem ano: 2026
Indício para investigação, não veredito: confirme nos logs originais.
```

O log tem 23 linhas, mas só 16 eventos de autenticação. As demais (CRON, `pam_unix`,
`systemd-logind`, `sudo`, desconexões) são ignoradas, e o `message repeated 2 times` conta
como 2 falhas.

Trecho da saída `--json` para outro exemplo,
[`success_after_failures.log`](../samples/bruteforce/success_after_failures.log):

```json
{
  "kind": "success_after_failures",
  "severity": "critical",
  "ip": "203.0.113.50",
  "failure_count": 6,
  "peak_window_failures": 6,
  "first_seen": "2026-11-14T03:10:01+00:00",
  "last_seen": "2026-11-14T03:12:44+00:00",
  "users": ["deploy", "root"],
  "compromised_user": "deploy",
  "user_was_targeted": true,
  "success_count": 1,
  "mitre_attack": [
    {"id": "T1110", "name": "Brute Force", "url": "https://attack.mitre.org/techniques/T1110/"},
    {"id": "T1078", "name": "Valid Accounts", "url": "https://attack.mitre.org/techniques/T1078/"}
  ],
  "reason": "login aceito como 'deploy' depois de 6 falhas em até 10 min do mesmo IP, e 'deploy' estava entre os alvos: a senha pode ter sido adivinhada",
  "evidence_lines": [4, 5, 6, 7, 8, 9, 10]
}
```

O JSON completo também traz `format`, `config` (limites usados), `stats` (linhas ou registros
lidos, ignorados e malformados), `timezone` e `assumed_year` (`null` nos formatos do Windows, que
já trazem o ano).

## Mapeamento MITRE ATT&CK

| Achado | Técnica | Por quê |
|---|---|---|
| Força bruta | [T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | muitas senhas contra poucas contas |
| Password spraying | [T1110.003: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | poucas senhas contra muitas contas |
| Sucesso após falhas | [T1110: Brute Force](https://attack.mitre.org/techniques/T1110/) + [T1078: Valid Accounts](https://attack.mitre.org/techniques/T1078/) | a força bruta pode ter resultado em uma credencial válida em uso |

**T1110.004 (Credential Stuffing)** não é detectado: pelo log, não dá para saber se a senha veio
de um vazamento ou foi chutada.

## Limitações conhecidas

- **Linux: só OpenSSH no `auth.log`.** Outros serviços (FTP, web, `su`, `sudo`) e o formato
  `journald` binário (sem rsyslog) não são lidos.
- **Windows: só 4625/4624 exportados.** O arquivo `.evtx` binário não é lido direto (é preciso
  exportar com o comando acima). Falhas de Kerberos (**4771**) e de validação NTLM no
  controlador de domínio (**4776**) não são cobertas, então um ataque contra o domínio visto só
  pelo DC pode passar. Quando o Windows não registra o IP de origem (em algumas falhas NTLM vem
  só o `WorkstationName`), a tentativa é tratada como local e ignorada. A saída "crua" do
  `Get-WinEvent | ConvertTo-Json`, sem o `ForEach-Object` acima, não traz os campos por nome e
  não é aceita.
- **Análise por IP.** Um ataque distribuído (muitos IPs, cada um com poucas tentativas contra o
  mesmo usuário) não é detectado.
- **Ataques lentos escapam da janela.** Um spraying de 1 usuário a cada 22 min não dispara com a
  janela padrão de 10 min (existe um teste documentando isso). Aumentar `--window` ajuda, mas
  gera mais falsos positivos.
- **Falsos positivos.** Vários usuários legítimos atrás do mesmo NAT (escritório, universidade)
  aparecem como um único IP. Alguém que erra a senha 3 vezes e acerta na quarta dispara o alerta
  crítico. Por isso o resultado é um indício.
- **O IP é o do último salto.** Atacantes usam VPN, proxy e Tor. O IP do log não identifica
  uma pessoa.
- **Ordem cronológica (Linux).** O `auth.log` precisa estar em ordem. Se o tempo voltar mais que
  uma janela, a janela do IP recomeça. A inferência de ano supõe que linhas vizinhas estão a
  menos de seis meses uma da outra; em arquivos antigos ou concatenados fora de ordem, use
  `--year`. As exportações do Windows são ordenadas pelo próprio parser.
- **Não é tempo real e não bloqueia nada.** A ferramenta analisa um arquivo já gravado. Ela não
  acompanha o log ao vivo (`tail -f`) e não é um IPS como o fail2ban.
- **Memória.** Cresce com o número de IPs distintos e com o tamanho da janela. Em um teste
  local com um arquivo sintético de 1 milhão de linhas (83 MB, 254 IPs), a análise levou cerca
  de 5 s, com pico de ~3 MB de memória do Python (medido com `tracemalloc`; Windows 11,
  Python 3.12). As exportações do Windows, ao contrário, são **lidas inteiras na memória** (por
  causa do JSON e da ordenação). Com 1 milhão de eventos sintéticos, a análise levou cerca de
  6,5 s, com pico de ~290 MB (CSV, 66 MB) e ~360 MB (JSON Lines, 138 MB) de memória do Python.
  Para exportações muito maiores, divida por período. São medições pontuais, não um benchmark.

## Testes

```bash
pytest            # 228 testes
ruff check .      # lint
```

Os testes cobrem:

- cada detecção e suas fronteiras: 4 falhas não disparam e 5 disparam, a janela é inclusiva e
  1 s além dela não dispara;
- o parser do Linux: cada tipo de linha, IPv6, `message repeated`, CRLF, bytes inválidos e
  log injection;
- o parser do Windows: cada formato de JSON e CSV, Winlogbeat e Wazuh, ordenação de exportação
  invertida, `/Date(ms)/`, BOM e UTF-16, datas ambíguas, registros truncados e EventIDs com
  caracteres Unicode que derrubariam um `int()` ingênuo;
- tempo: virada de ano, linha atrasada na virada do mês, log do ano anterior, 29 de fevereiro e
  fuso;
- entrada quebrada: `message repeated` com N absurdo, `.gz` truncado ou corrompido, e falha não
  prevista saindo com código `2`;
- a CLI de ponta a ponta com cada arquivo de `samples/`;
- uma varredura do repositório que **falha se encontrar IP ou e-mail que não seja fictício**.

## Como isso entra no SOC (plano, ainda não implementado)

> Nada desta seção existe ainda. É o plano para as próximas etapas do projeto.

O objetivo é um SOC caseiro com **Wazuh** (SIEM) e **n8n** (automação):

1. **Coleta.** O agente do Wazuh coleta o `auth.log` dos servidores. O Wazuh já tem regras
   próprias para SSH. Esta ferramenta não as substitui: ela é usada para **investigar** um
   alerta e gerar um relatório com motivos e evidências.
2. **Gatilho.** Um alerta de autenticação do Wazuh dispara um webhook para o n8n.
3. **Investigação automática.** O n8n roda `soc-toolkit bruteforce --json` no trecho de log do
   servidor e decide pelo **código de saída** (`0`/`1`) e pelo campo `severity`.
4. **Resposta.** Se houver achado `critical` (sucesso após falhas), o n8n abre um chamado e
   notifica o analista com o JSON anexado. A decisão de bloquear o IP ou desativar a conta
   continua humana.
5. **Formato comum.** O parser do Windows já entende os alertas do Wazuh (`data.win.*`) em
   JSON Lines, então as mesmas regras podem rodar sobre o `alerts.json` do SIEM. Isso foi testado
   só com amostras fictícias montadas a partir da documentação do Wazuh, não com uma
   instalação real.
