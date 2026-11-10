# Catálogo e racional técnico de regras

| ID | Severidade | Critério | Mitigação sugerida |
|---|---|---|---|
| NFS001 | critical | `no_root_squash` | Evitar equivalência de root remoto; usar root_squash |
| NFS002 | high | `*` + `rw` | Restringir origem e escrita |
| NFS003 | medium | `insecure` | Reavaliar porta de origem não privilegiada |
| NFS004 | medium | `rw` + `async` | Considerar integridade em falha e preferir sync |
| NFS005 | high | Caminho sensível sem `sec=krb5p` | Usar Kerberos com privacidade, quando disponível |
| NFS006 | high | Caminho sensível não exclusivo de `xprtsec=mtls` conforme política | Exigir autenticação mTLS |
| NFS007 | medium | CIDR mais amplo que política | Limitar o bloco |
| NFS008 | high | `*` proibido pelo contrato | Trocar por clientes autorizados |
| NFS009 | high | CIDR excede allowlist ou seletor amplo não comprovável | Restringir redes/usar verificação independente |
| NFS010 | high | `rw` fora dos caminhos aprovados | Remover escrita ou aprovar por política externa |
| NFS011 | medium | `crossmnt` | Revisar mounts subordinados automaticamente exportados |
| NFS012 | high | `insecure_locks` / `no_auth_nlm` | Exigir autenticação de locks |
| NFS013 | medium | Wildcard hostname | Revisar alcance de múltiplos subdomínios |
| NFS014 | high | Diretório raiz a seletor amplo | Evitar exportar `/` amplamente |
| NFS015 | medium | Netgroup sem membros consultáveis | Auditoria NIS externa e evidência de membros |
| NFS016 | medium | Hostname sem DNS para comparar com CIDR | Mapear identidade por fonte confiável |
| NFS017 | medium | Mesmo path em várias linhas | Revalidar com `exportfs`, consolidar e revisar |
| NFS018 | high | Caminho sensível `sec=sys` com xprtsec `none` | Exigir privacidade RPC/TLS |

**Escopo:** cada achado representa a ocorrência textual da condição ou a violação do contrato. Não é prova de exploração, acesso efetivo, CVE nem classificação CVSS. O fato de um caminho ter `rw` por si só não torna o sistema vulnerável; o contrato informa onde escrita está aprovada.

## Exemplo de regressão

Baseline: `/srv/data 192.0.2.0/28(ro,root_squash)`.

Proposta: `/srv/data 192.0.2.0/16(rw,no_root_squash)`.

As regras NFS001, NFS007 e NFS010 surgem como **introduced**. A equipe deve revisar a justificativa da mudança, a superfície de acesso real e a matriz de risco antes do merge.
