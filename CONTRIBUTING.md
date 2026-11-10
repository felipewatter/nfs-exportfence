# Contribuindo

Agradecemos issues e PRs sobre semântica `exports(5)`, testes de compatibilidade, relatórios, mitigação de falsos positivos e documentação. Antes de incluir opções NFS, apresente a referência oficial e testes positivos, negativos e adversariais.

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
python -m compileall -q src tests tools
```

## Regras de contribuição

1. Crie branch própria; mantenha PRs pequenos, com descrição da ameaça e testes.
2. Documente mudanças de regras, severidades e limites sem enfraquecer o fail-closed.
3. Use somente dados artificiais. Não envie dumps reais de servidores ou credenciais.
4. Não introduza execução de comandos fornecidos por snapshots, acesso à rede ou dependências de runtime sem discussão formal.
5. Faça revisão em `README.md`, `docs/SEMANTICS.md`, `THREAT_MODEL.md` e `CHANGELOG.md` conforme o comportamento.
6. Relate vulnerabilidades de forma privada pelo GitHub Security Advisories.

Licença de contribuições: MIT, conforme [LICENSE](LICENSE). Mantenedor: [Felipe Silva](https://github.com/felipewatter).
