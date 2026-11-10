# Semântica suportada e limites

## `exports(5)`

Suporta caminhos absolutos lexicalmente normalizados (inclusive entre aspas), comentários, linhas continuadas, vários clientes por linha, IPv4/IPv6, CIDRs, máscaras IPv4, nomes de hosts, hostname wildcard, NIS netgroups declarados e clientes anônimos. Suporta opções por cliente em `host(op1,op2)` e defaults de linha `-rw` para clientes seguintes **sem opções**. Opções explícitas do cliente substituem defaults de linha.

O modelo de seleção segue a prioridade documentada de tipos, **independentemente da posição na linha**:

1. Host único (IP ou hostname literal)
2. Rede IP
3. Hostname wildcard
4. NIS netgroup
5. Cliente anônimo `*`

Dentro de uma mesma classe, vence o primeiro seletor correspondente à ordem textual. **Não aplica a regra de maior prefixo do firewall:** duas redes que se sobrepõem não são selecionadas por longest-prefix; vence a primeira rede correspondente na linha.

## Resultados de `explain`

- `allowed-in-model`: primeiro seletor que pode ser comprovadamente correspondente na configuração fornecida. Mostra opções efetivas inferidas.
- `denied-in-model`: nenhum seletor correspondente no snapshot; isso não garante negação no host real.
- `indeterminate`: DNS reverso/hostnames desconhecidos, NIS netgroups não resolvidos ou mesma exportação em múltiplas linhas.

`--hostname` só usa texto fornecido pelo operador. **Nenhuma consulta externa** é realizada. Se um seletor desconhecido precede outro conhecido, retorna indeterminate mesmo que haja regra permissiva posterior. Múltiplas linhas para o mesmo path não são fundidas, para evitar afirmar uma interpretação de precedência de `exportfs` que não foi verificada.

## Opções e segurança

Normalização de segurança implementada: `ro/rw`, `root_squash/no_root_squash`, `all_squash/no_all_squash`, `secure/insecure`, `sync/async`, `crossmnt/nocrossmnt`, `insecure_locks/no_auth_nlm` e reversos, `sec=` e `xprtsec=`.

Outras opções conhecidas podem ser aceitas para preservar o registro (por exemplo `fsid`, `anonuid`, `subtree_check`) sem alegação de verificação completa. Opções de segurança conflitantes, opção desconhecida, sintaxe ambígua ou `sec=` repetido causam **erro (exit 2)**. O caso `sec=` repetido é importante: Linux permite parâmetros `ro/rw`, `root_squash/no_root_squash`, `all_squash` específicos por flavor; tratá-los como a última opção seria incorreto.

- A política `require_krb5p_for_sensitive` exige `sec=krb5p` **exclusivo**; incluir `sys` como alternativa não satisfaz o contrato.
- `sec=sys` é modalidade baseada em UID/GID declarados pelo cliente, não comprova identidade criptográfica. `sec=krb5p` é integridade + privacidade de RPCSEC_GSS.
- `xprtsec=mtls` indica transporte com TLS autenticado; exigir mTLS significa exigir **somente** `xprtsec=mtls`, não apenas incluí-lo entre protocolos também inseguros.
- A presença de `xprtsec=mtls` no snapshot não comprova que `tlshd` ou certificados estejam efetivamente configurados no servidor.
- `NFS018` sinaliza a combinação sensível `sec=sys` e transporte sem TLS, não o uso de `sec=krb5p` com transporte permitido sem TLS.

## Defaults considerados

A análise usa comportamento moderno documentado em `exports(5)`: `ro`, `root_squash`, `secure`, `sync`, `sec=sys`, e, para servidores com RPC-over-TLS, permissividade `xprtsec=none:tls:mtls` na ausência de opção de restrição. Se a distribuição ou o kernel adotar semântica diferente, a revisão local do administrador é obrigatória.

## Não suportado nesta versão

Sintaxe completa de escapes octais em paths (rejeitada explicitamente), special hosts `gss/krb5*`, dependência de DNS/NIS real, validação de opções distintas por `sec` repetido, regras de exportação entre arquivos duplicados, lógica de NFSv4 pseudoroot, interação com bind mounts, ACLs, SELinux/AppArmor, permissões locais de arquivos e negociações reais RPC/TLS. **Não use a ferramenta como fundamento exclusivo de autorização em produção.**

Referência normativa: https://man7.org/linux/man-pages/man5/exports.5.html
