<div align="center">

# NFS ExportFence

### Gate de segurança de compartilhamentos NFS Linux — offline, auditável e com detecção de regressões

[![CI](https://github.com/felipewatter/nfs-exportfence/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/nfs-exportfence/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/felipewatter/nfs-exportfence)](https://github.com/felipewatter/nfs-exportfence/releases)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-blue)
![SARIF](https://img.shields.io/badge/SARIF-2.1.0-8A2BE2)

**Versão 1.0.0 · Autor: [Felipe Silva](https://github.com/felipewatter) · [English](README.en.md)**

</div>

> **Limite fundamental:** esta ferramenta analisa **cópias explicitamente fornecidas** de configurações declarativas de `exports(5)`. **Não acessa servidores, não monta diretórios, não consulta DNS/NIS, não chama `exportfs` nem comprova permissões efetivas no kernel**. Uma resposta `allowed-in-model` é exclusivamente resultado da simulação estática. Sintaxe ambígua que modifique a segurança de acesso é rejeitada em vez de interpretada silenciosamente.

## Sumário

1. [Motivação](#1-motivação)
2. [Funcionalidades](#2-funcionalidades)
3. [Arquitetura e fluxo](#3-arquitetura-e-fluxo)
4. [Instalação](#4-instalação)
5. [Comandos e exemplos](#5-comandos-e-exemplos)
6. [Contrato de segurança](#6-contrato-de-segurança)
7. [Catálogo de detecções](#7-catálogo-de-detecções)
8. [Semântica e limitações](#8-semântica-e-limitações)
9. [CI CD e releases](#9-ci-cd-e-releases)
10. [Testes e segurança](#10-testes-e-segurança)
11. [Estrutura do repositório](#11-estrutura-do-repositório)
12. [Referências e autoria](#12-referências-e-autoria)

## 1. Motivação

Exportações NFS costumam ser avaliadas somente por sintaxe. Mudanças pequenas nos arquivos `/etc/exports` ou `/etc/exports.d/*.exports` podem ampliar uma rede autorizada de `/28` para `/16`, remover `root_squash`, permitir escrita, aceitar RPC sem TLS ou exportar implicitamente mounts subordinados. A revisão manual não deixa uma evidência padronizada do que foi introduzido ou corrigido.

O **NFS ExportFence** gera evidências **explicáveis, reproduzíveis e fáceis de integrar a mudanças de infraestrutura**, sem tocar no ambiente real. O contrato de política fica separado da proposta, para evitar que uma mudança relaxe a própria régua de aprovação.

## 2. Funcionalidades

| Recurso | Resultado |
|---|---|
| Parser conservador `exports(5)` | Paths absolutos, múltiplos clientes, comentários, continuação, opções por cliente e defaults de linha |
| Políticas de segurança | Bloqueio de clientes anônimos, lista de CIDRs, prefixos mínimos, caminhos sensíveis, escrita aprovada |
| Exposição de privilégios | `no_root_squash`, `rw`, `insecure`, `async`, `insecure_locks`, `crossmnt` |
| Segurança criptográfica | Exigência opcional de `sec=krb5p` e `xprtsec=mtls` para caminhos sensíveis |
| Simulação explicável | Precedência por tipo de cliente e seletor vencedor, com estado **indeterminate** quando necessário |
| Comparação antes/depois | Achados `introduced`, `resolved`, `persistent` com fingerprints estáveis |
| Relatórios | Texto para terminal, JSON estruturado, SARIF 2.1.0 para análise em pipelines |
| Gate de CI | Exit codes determinísticos, sem dependências Python de runtime |
| Proteções de entrada | Limites de tamanho e entradas, rejeição de arquivos symlink, rejeição de opções desconhecidas |
| Multiplataforma | Python 3.11+, Linux/Windows/macOS para inspeção offline de snapshots |

**Não é:** ferramenta de exploração, scanner de rede, substituto de `exportfs -v`, auditoria de ACL POSIX/NFSv4, resolvedor DNS/NIS ou validador completo de cada versão/distribuição do NFS.

## 3. Arquitetura e fluxo

```text
Snapshot aprovado de exports          Snapshot proposto de exports
            |                                      |
            +----------------+---------------------+
                             v
                 Parser fail-closed (sem rede)
                             |
                     Modelo normalizado
                             |
              Contrato JSON de segurança versionado
                             |
                 Engine NFS001–NFS018 + precedência
                             |
            Relatório JSON / SARIF / diferença semântica
                             |
              Gate PR / revisão humana / mudança aprovada
```

A implementação usa dataclasses imutáveis para representar entradas, uma camada de normalização de opções efetivas, um motor de regras sem efeitos colaterais e adaptadores de relatório desacoplados. A classificação de riscos foi criada para revisão de infraestrutura; **não equivale a um CVSS**.

## 4. Instalação

**Requisitos:** Python 3.11 ou superior. Não são necessários serviços, APIs ou dependências Python em tempo de execução.

```bash
git clone https://github.com/felipewatter/nfs-exportfence.git
cd nfs-exportfence
python -m pip install -e .
nfs-exportfence --help
```

Em ambientes que não permitem instalação, também é possível executar o código-fonte diretamente:

```bash
PYTHONPATH=src python -m exportfence --help
```

**PowerShell:**

```powershell
$env:PYTHONPATH = 'src'
python -m exportfence --help
```

Nenhum acesso administrativo é necessário. Faça uma cópia sanitizada da configuração fora do servidor antes da revisão.

## 5. Comandos e exemplos

### 5.1 Detectar riscos e bloquear alterações

```bash
nfs-exportfence scan \
  --exports examples/proposed.exports \
  --policy examples/policy.json \
  --format text \
  --fail-on high
```

- `0`: execução válida, nenhum achado acima do limite selecionado;
- `1`: achados acima do limite;
- `2`: erro de parsing/política/E/S; **não aprovar mudança**;
- `3`: somente `explain`: resultado inconclusivo.

### 5.2 Relatório JSON e inventário

```bash
nfs-exportfence scan \
  --exports examples/baseline.exports \
  --policy examples/policy.json \
  --format json --inventory --fail-on none \
  --output inventory.json
```

`--inventory` inclui os seletores normalizados e as opções efetivas inferidas para cada entrada, além dos achados. Não mostra UID/GID ou ACLs do filesystem real.

### 5.3 Integrar SARIF ao DevSecOps

```bash
nfs-exportfence scan \
  --exports examples/proposed.exports \
  --policy examples/policy.json \
  --format sarif --fail-on none \
  --output report.sarif
```

O formato SARIF mantém local de origem, linha, ID de regra, nível, fingerprint e recomendação. O upload para GitHub Code Scanning requer a configuração/permissões adequadas na organização/repositório e não é realizado automaticamente pelo CLI.

### 5.4 Comparar configuração aprovada × proposta

```bash
nfs-exportfence compare \
  --baseline examples/baseline.exports \
  --proposed examples/proposed.exports \
  --policy examples/policy.json \
  --format json --fail-on-new high
```

Esse comando retorna somente **novos achados** para decidir o exit code. Achados persistentes e resolvidos continuam presentes no relatório de auditoria. O fingerprint é baseado em `(regra, caminho, seletor)`; mudanças de origem ou severidade podem exigir revisão humana adicional.

### 5.5 Explicar um cliente específico

```bash
nfs-exportfence explain \
  --exports examples/baseline.exports \
  --path /srv/public \
  --client 192.0.2.10
```

Resultados possíveis: `allowed-in-model`, `denied-in-model` e `indeterminate`. Se houver hostname, informe também `--hostname host.example.org` para reduzir a incerteza na resolução de seletores de host. Não implica autenticação ou montagem real.

### 5.6 Múltiplos arquivos de exportação

```bash
nfs-exportfence scan \
  --exports snapshot/exports \
  --exports snapshot/exports.d/financeiro.exports \
  --policy policy.json
```

Os nomes de arquivos são fornecidos explicitamente: a ferramenta **não percorre o host automaticamente** nem resolve symlinks.

## 6. Contrato de segurança

Exemplo de `examples/policy.json`:

```json
{
  "schema_version": 1,
  "sensitive_paths": ["/srv/critical"],
  "approved_rw_paths": [],
  "allowed_client_networks": ["192.0.2.0/24"],
  "block_anonymous": true,
  "minimum_ipv4_prefix": 24,
  "minimum_ipv6_prefix": 64,
  "require_krb5p_for_sensitive": true,
  "require_mtls_for_sensitive": true
}
```

**Interpretação:** `sensitive_paths` e `approved_rw_paths` são prefixos respeitando fronteiras de diretório; lista de redes vazia significa *sem verificação de allowlist CIDR* (não significa que qualquer cliente esteja aprovado); `block_anonymous` proíbe o seletor literal `*`; `require_mtls_for_sensitive` exige **exclusivamente** `xprtsec=mtls` para esses caminhos; `require_krb5p_for_sensitive` exige **exclusivamente** `sec=krb5p` nos caminhos sensíveis.

O contrato recusa chaves extras, tipos incorretos, caminhos não normalizados e redes inválidas. Arquivos de política devem ser protegidos com revisão independente de mudanças.

## 7. Catálogo de detecções

| Regra | Nível | Sinalizador |
|---|---|---|
| NFS001 | Crítico | `no_root_squash` |
| NFS002 | Alto | `rw` com cliente global `*` |
| NFS003 | Médio | `insecure` |
| NFS004 | Médio | `async` combinado com escrita |
| NFS005 | Alto | Exportação sensível sem `sec=krb5p` |
| NFS006 | Alto | Exportação sensível sem mTLS exclusivo quando exigido |
| NFS007 | Médio | Prefixo de rede maior que o máximo permitido |
| NFS008 | Alto | Cliente `*` não aprovado no contrato |
| NFS009 | Alto | Rede fora da allowlist ou seletor não verificável pela allowlist |
| NFS010 | Alto | Escrita fora dos caminhos aprovados |
| NFS011 | Médio | `crossmnt` implica mounts subordinados |
| NFS012 | Alto | `insecure_locks`/`no_auth_nlm` |
| NFS013 | Médio | Hostname com curingas |
| NFS014 | Alto | Exportação da raiz `/` a grupos amplos |
| NFS015 | Médio | Netgroup de associação desconhecida |
| NFS016 | Médio | Hostname não resolvido e não verificável contra CIDR |
| NFS017 | Médio | Mesma exportação definida em várias linhas |
| NFS018 | Alto | Caminho sensível com `sec=sys` e transporte sem TLS |

Veja [RULES.md](docs/RULES.md) para impactos, recomendações e exemplos; severidades são heurísticas de revisão de mudanças, não diagnóstico de exploração.

## 8. Semântica e limitações

A ordem de precedência de cliente definida em `exports(5)` é: **host único → rede IP → hostname curinga → netgroup → cliente anônimo `*`**. Dentro da mesma classe, vale o primeiro correspondente na linha. `explain` respeita essa ordem.

**Cobertura e limites importantes:**

- A análise não implementa arbitrariamente todos os detalhes de versões de `nfs-utils`. `sec=` repetido e opções de segurança contraditórias são recusados, pois uma interpretação simplista seria insegura.
- Opções conhecidas, mas fora do escopo de segurança desta versão, são aceitas e preservadas, não avaliadas como garantias de proteção. Opções desconhecidas geram erro. Consulte [SEMANTICS.md](docs/SEMANTICS.md).
- A presença de DNS, NIS/netgroups e múltiplas linhas para o mesmo caminho pode produzir decisões inconclusivas; o projeto não adivinha resolução de nomes nem precedência entre arquivos.
- Opções `sec=` e `xprtsec=` são avaliadas como declarações; a ferramenta não verifica capacidade, negociação, montagem real nem configuração `tlshd`.
- A existência de uma política com poucos achados não comprova isolamento do sistema operacional nem a segurança de dados exportados.

Para conferência operacional real, use ferramentas aprovadas no próprio servidor, como `exportfs -v`, conferência de `rpc.nfsd`, testes de clientes e logs (fora do escopo do projeto).

## 9. CI CD e releases

- `.github/workflows/ci.yml`: Linux/Windows/macOS × Python 3.11/3.12/3.13, testes, compilação e demonstração de gate.
- `.github/workflows/release.yml`: somente tags `v*`; repete testes em matriz, garante que a tag aponta exatamente para o HEAD de `main`, gera ZIP e SHA-256, publica release via GitHub CLI; a publicação depende dos testes passarem.
- Permissões mínimas: CI `contents: read`; somente o job de publicação usa `contents: write`.
- Actions fixadas em SHA completo; checkout sem credenciais persistentes.
- O release **não é publicado até o repositório existir, a CI remota estar verde e a tag apropriada ser criada pelo mantenedor**.

## 10. Testes e segurança

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
python -m compileall -q src tests tools
```

Windows PowerShell:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -v
```

Testes cobrem parsing, opções, CIDR IPv4/IPv6, cruzamento de políticas, classificação, ordenação de clientes, netgroups desconhecidos, casos adversariais, entradas inválidas, arquivos symlink, CLI, diff e SARIF. Leia [THREAT_MODEL.md](docs/THREAT_MODEL.md) e [VALIDATION.md](docs/VALIDATION.md).

**Dados sintéticos:** exemplos usam blocos reservados para documentação (`192.0.2.0/24`, RFC 5737), nunca inventários reais. **Não faça commit de configurações contendo nomes internos, caminhos de clientes ou identificadores sensíveis.**

## 11. Estrutura do repositório

```text
nfs-exportfence/
├── .github/workflows/ci.yml
├── .github/workflows/release.yml
├── src/exportfence/{model,parser,policy,engine,report,cli}.py
├── tests/
├── examples/{baseline.exports,proposed.exports,policy.json}
├── docs/{ARCHITECTURE,SEMANTICS,RULES,THREAT_MODEL,VALIDATION}.md
├── tools/build_dist.py
├── README.md / README.en.md
├── SECURITY.md / CONTRIBUTING.md / CHANGELOG.md
├── pyproject.toml / LICENSE
└── .gitignore
```

## 12. Referências e autoria

- [`exports(5)` — NFS server export table](https://man7.org/linux/man-pages/man5/exports.5.html)
- [`exportfs(8)` — NFS server export table management](https://man7.org/linux/man-pages/man8/exportfs.8.html)
- [GitHub Actions — segurança de workflows](https://docs.github.com/en/actions/reference/security/secure-use)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

**Autoria:** Felipe Silva — [GitHub @felipewatter](https://github.com/felipewatter). Projeto independente, sem afiliação com o projeto Linux NFS ou distribuições. Licença [MIT](LICENSE). Contribuições e disclosure: [CONTRIBUTING.md](CONTRIBUTING.md) e [SECURITY.md](SECURITY.md).
