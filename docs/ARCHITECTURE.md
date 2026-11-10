# Arquitetura — NFS ExportFence 1.0.0

## Fluxo e contratos

1. **Entrada explícita:** `read_exports` aceita exclusivamente arquivos regulares especificados com `--exports`; não enumera `/etc` automaticamente e não segue um arquivo final symlink. O tamanho é limitado a 2 MB por arquivo e 20 mil seletores no total.
2. **Parser conservador:** `parser.parse_text` lê linhas lógicas, remove comentários e preserva `source`/`line` de origem. Erros de sintaxe e opções desconhecidas interrompem a execução com status `2`.
3. **Modelo imutável:** `Export` guarda caminho, seletor, opções e proveniência. `flags` deriva propriedades relevantes para segurança com defaults explícitos (`ro`, `root_squash`, `secure`, `sync`, `sec=sys`).
4. **Contrato separado:** `policy.load_policy` valida JSON v1: caminhos e redes aprovados, paths sensíveis, requisito de krb5p e mTLS. Não executa expressões nem permite chaves adicionais.
5. **Análise:** `engine.scan` produz achados de regra previsíveis, severidades e sugestões. `engine.explain` consulta apenas o modelo estático e devolve resultado inconclusivo quando houver dependência de DNS/NIS ou de combinação de linhas não modelada.
6. **Comparação:** `engine.compare` diferencia novos, resolvidos e persistentes por fingerprint SHA-256 truncado de 24 caracteres hexadecimais baseado na regra, export path e seletor. Não usa timestamps.
7. **Relatórios:** `report.render` fornece texto, JSON ou SARIF; todas as serializações são determinísticas para um dado snapshot e caminho de entrada.
8. **CLI:** `cli.main` separa falha de política (1), erro de entrada (2) e simulação inconclusiva (3).

## Fronteiras de confiança

- **Não confiáveis:** arquivos `exports`, hostnames, caminhos exportados, políticas recebidas e parâmetros CLI.
- **Confiáveis para CI:** contratos versionados e revisados em branch protegida, fontes do próprio pacote e workflows.
- **Nunca inferidos:** estado DNS/NIS, UID/GID efetivos do servidor, ACLs filesystem, export table ativa, negociação Kerberos/TLS, montagens NFSv4 e estado da rede.

## Semântica do gate

`scan` pode gerar achados já presentes em um sistema herdado; use `compare` quando a exigência for bloquear apenas **novas regressões**. Avalie separadamente riscos persistentes e validação real do host.

## Releases

O workflow `ci.yml` utiliza permissões read-only e não recebe segredos de produção. `release.yml` verifica a tag e executa sua própria matriz; somente o job final recebe `contents: write`. Release assets são gerados a partir dos arquivos versionados com metadata ZIP determinístico e um SHA-256.
