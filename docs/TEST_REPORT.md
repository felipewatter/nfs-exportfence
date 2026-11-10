# Relatório de validação pré-publicação — v1.0.0

**Execução local:** 10 de novembro de 2026. Este arquivo registra testes realizados **antes da criação do repositório remoto**. Não é um comprovante de GitHub Actions ou release publicado.

## Evidências

- **135 testes automatizados** pelo `unittest` da biblioteca padrão: aprovados.
- **Cobertura de linha do pacote:** 95%, medida por `coverage` (inclui `__main__.py` não importado diretamente pela suíte).
- **Smoke test da CLI:** `scan` em `baseline.exports` com política restritiva retornou 0 achados.
- **Teste de regressão:** `compare` de baseline versus proposta sintética identificou 12 novos achados, sem registros resolvidos ou persistentes.
- **Geração SARIF/JSON:** testada por suíte de teste e comandos de demonstração.
- **Wheel:** pacote gerado com `pip wheel --no-deps --no-build-isolation`.
- **ZIP:** pacote gerado por `tools/build_dist.py`, lido por `zipfile.testzip()` e checksum SHA-256 consistente em duas gerações.
- **GitHub Actions:** sintaxe YAML analisada localmente, mas workflows **ainda não executados em runners GitHub**.
- **PowerShell:** script de publicação incluído para uso eventual; não executado nesta sessão por indisponibilidade do PowerShell no ambiente de validação.

## Validações pendentes por dependência externa

1. Criar o repositório público vazio `felipewatter/nfs-exportfence`.
2. Publicar os arquivos via integração GitHub ou GitHub CLI autenticado.
3. Verificar a matriz remota CI: Ubuntu/Windows/macOS × Python 3.11/3.12/3.13 (9 combinações).
4. Confirmar o mesmo commit do `main` e criar tag `v1.0.0`.
5. Confirmar que o workflow Release repete a matriz e publica ZIP, `SHA256SUMS.txt` e release.

**Não realizar tag/release se qualquer validação remota falhar.**
