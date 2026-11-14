# Ferramenta 1: detector de força bruta em logs

`soc-toolkit bruteforce` lê o `auth.log` de um servidor Linux e aponta três padrões de ataque
contra o SSH: **força bruta**, **password spraying** e, o mais importante, **login aceito logo
depois de várias falhas**.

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
auth.log ──> parser (linux_auth.py) ──> AuthEvent ──> detector (detectors.py) ──> achados ──> tabela / JSON
              lê linha a linha             formato        janela deslizante
              (generator)                  comum          por IP
```

1. **Parser.** Lê o arquivo **em fluxo** (uma linha por vez, sem carregar tudo na memória) e
   converte cada linha relevante do `sshd` em um `AuthEvent` (horário, IP, usuário, falha ou
   sucesso, número da linha).
2. **Detector.** Para cada IP, mantém só as falhas que ainda estão dentro da janela de tempo
   (um `deque`: entra pela direita, sai pela esquerda quando envelhece). A memória cresce com o
   número de IPs atacantes, não com o tamanho do log.
3. **Saída.** Tabela para leitura humana (o achado crítico vem em destaque no topo) ou `--json`
   para automação.

O parser e o detector são separados de propósito. Um parser novo, por exemplo de eventos 4625
do Windows (próxima etapa), só precisa produzir `AuthEvent`, sem mexer em nenhuma regra.

### Regras de detecção

| Detecção | Regra (padrão, configurável) | Severidade |
|---|---|---|
| **Sucesso após falhas** | login aceito de um IP com **≥ 3 falhas** nos 10 min anteriores | **CRÍTICA** |
| Password spraying | **≥ 5 usuários distintos** falhando a partir do mesmo IP em 10 min | ALTA |
| Força bruta | **≥ 5 falhas** do mesmo IP em 10 min (sem atingir o critério de spraying) | MÉDIA; ALTA se o pico chegar a 4x o limite (20) ou se o alvo incluir `root` |

- Se um IP se encaixa em spraying e em força bruta, ele é classificado como **spraying**, a
  classificação mais específica.
- Sucesso após falhas é independente das outras duas: o mesmo IP pode gerar um achado de força
  bruta **e** um de sucesso após falhas.
- No sucesso após falhas, a saída diz se o usuário que entrou **estava entre os alvos**. Se
  sim, a senha pode ter sido adivinhada.
- A fronteira da janela é inclusiva: 5 falhas entre 10:00:00 e 10:10:00 disparam o alerta.

### Quais linhas contam

| Linha do `sshd` | Tratamento |
|---|---|
| `Failed password for [invalid user] X from IP port N ssh2` | falha |
| `Failed keyboard-interactive/pam for ...` | falha |
| `Accepted password` / `Accepted publickey for X from IP ...` | sucesso |
| `message repeated N times: [ Failed password ... ]` | **N** falhas (o rsyslog agrupa repetições) |
| `Invalid user X from IP` | ignorada: o `sshd` também grava o `Failed password` da mesma tentativa |
| `pam_unix(sshd:auth): authentication failure ...` | ignorada: duplica a mesma falha |
| `Failed publickey` | ignorada: clientes testam várias chaves por padrão (falso positivo) |

### Cuidados técnicos

- **Ano ausente.** O syslog clássico (`Nov  4 07:35:01`) não tem ano. O ano inicial vem de
  `--year` (padrão: ano atual) e avança quando o mês "volta" (dezembro → janeiro).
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
```

| Opção | Padrão | Significado |
|---|---|---|
| `--json` | (desligado) | saída em JSON |
| `--tz` | `UTC` | fuso das linhas sem fuso (nome IANA) |
| `--year` | ano atual | ano da primeira linha no formato syslog sem ano |
| `--window` | `10` | janela, em minutos |
| `--threshold` | `5` | falhas na janela para força bruta |
| `--spray-users` | `5` | usuários distintos na janela para spraying |
| `--success-after` | `3` | falhas na janela antes de um sucesso para alerta crítico |
| `-v` | (desligado) | lista no stderr as linhas malformadas |

**Códigos de saída**, úteis em scripts e automação: `0` = nenhum achado, `1` = há achados,
`2` = erro (arquivo inexistente, opção inválida, fuso desconhecido).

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

Fonte: samples/bruteforce/mixed_realistic.log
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

O JSON completo também traz `config` (limites usados), `stats` (linhas lidas, ignoradas e
malformadas), `timezone` e `assumed_year`.

## Mapeamento MITRE ATT&CK

| Achado | Técnica | Por quê |
|---|---|---|
| Força bruta | [T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | muitas senhas contra poucas contas |
| Password spraying | [T1110.003: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | poucas senhas contra muitas contas |
| Sucesso após falhas | [T1110: Brute Force](https://attack.mitre.org/techniques/T1110/) + [T1078: Valid Accounts](https://attack.mitre.org/techniques/T1078/) | a força bruta pode ter resultado em uma credencial válida em uso |

**T1110.004 (Credential Stuffing)** não é detectado: pelo log, não dá para saber se a senha veio
de um vazamento ou foi chutada.

## Limitações conhecidas

- **Só OpenSSH no `auth.log`.** Outros serviços (FTP, web, `su`, `sudo`) e o formato `journald`
  binário (sem rsyslog) não são lidos. Eventos do Windows (4625/4624) são a próxima etapa e
  **ainda não existem**.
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
- **Ordem cronológica.** O log precisa estar em ordem. Se o tempo voltar mais que uma janela, a
  janela do IP recomeça. A inferência de ano pode errar em arquivos antigos sem `--year`.
- **Não é tempo real e não bloqueia nada.** A ferramenta analisa um arquivo já gravado. Ela não
  acompanha o log ao vivo (`tail -f`) e não é um IPS como o fail2ban.
- **Memória.** Cresce com o número de IPs distintos e com o tamanho da janela. Em um teste
  local com um arquivo sintético de 1 milhão de linhas (83 MB, 254 IPs), a análise levou cerca
  de 5 s, com pico de ~3 MB de memória do Python (medido com `tracemalloc`; Windows 11,
  Python 3.12). É uma medição pontual, não um benchmark.

## Testes

```bash
pytest            # 119 testes
ruff check .      # lint
```

Os testes cobrem cada detecção e suas fronteiras (4 falhas não disparam, 5 disparam; janela
inclusiva; 1 s além da janela não dispara), o parser (cada tipo de linha, IPv6, `message
repeated`, CRLF, bytes inválidos, log injection), tempo (virada de ano, 29 de fevereiro, fuso),
a CLI de ponta a ponta com cada arquivo de `samples/` e um teste que varre o repositório e
**falha se encontrar IP ou e-mail que não seja fictício**.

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
5. **Formato comum.** Um parser de alertas do Wazuh produzindo `AuthEvent` permitiria reutilizar
   as mesmas regras sobre dados do SIEM.
