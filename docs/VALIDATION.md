# Validação local e gate remoto

## Comandos locais

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
python -m compileall -q src tests tools
PYTHONPATH=src python -m exportfence scan --exports examples/baseline.exports --policy examples/policy.json --fail-on high
PYTHONPATH=src python -m exportfence scan --exports examples/proposed.exports --policy examples/policy.json --fail-on none --format sarif
PYTHONPATH=src python -m exportfence compare --baseline examples/baseline.exports --proposed examples/proposed.exports --policy examples/policy.json --format json --fail-on-new none
```

Baseline sem findings importantes deve concluir com status `0`. A proposta maliciosa fornece achados, mas `--fail-on none` retorna `0` para facilitar inspeção dos dados. A execução normal com `--fail-on high` deve retornar `1` na proposta.

## Testes adversariais

A suíte verifica sintaxe incorreta, linha sem cliente, pathname relativo, opções desconhecidas, `sec=` repetido, UID inválido, IP/CIDR inválido, caminho quoted, UTF-8, continuations, tamanho máximo, link simbólico, política com chaves extras, tipos incorretos e conflitos de precedência. Também cobre comparação e SARIF determinísticos.

## Evidência CI

GitHub Actions executa três plataformas × três versões Python (3.11, 3.12, 3.13). A execução remota só existe **após o projeto ser enviado ao repositório**. Não considerar os resultados locais como evidência de CI remota.

## Gate para release

O mantenedor confere os checks do commit de `main`, cria a tag `v1.0.0` nesse mesmo commit e faz push. O workflow de release testa novamente em matriz e verifica que tag e HEAD de main coincidem. Só então o workflow publica artefato e checksum e cria o release. Não mover tags já publicadas.
