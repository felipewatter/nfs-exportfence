# Política de segurança

Versão com suporte: **1.0.x**. Este é um analisador estático sem interface web nem backend. Não há credenciais de demonstração, coleta de telemetria, chamadas HTTP ou acesso a máquinas remotas.

## Comunicar vulnerabilidade

Use **GitHub → Security → Advisories → Report a vulnerability** no repositório público. Inclua passos mínimos de reprodução com **dados artificiais**, versões e impacto esperado. Não publique detalhes exploráveis nem informações sensíveis em issues abertas.

Não há SLA contratual de resposta ou garantia de prevenção de incidentes. O mantenedor pode solicitar mais evidências e coordenar publicação após correção.

## Uso seguro

- Não execute o projeto com privilégios administrativos sem necessidade.
- Revise os contratos de política em PR independente da configuração proposta.
- Não faça commit de `/etc/exports` real nem de inventários que identifiquem clientes e diretórios internos.
- Execute `exportfs -v` e verificações de servidor apropriadamente autorizadas antes de colocar uma mudança em produção.
- Exit code `0` não significa que o servidor esteja seguro; a ferramenta não inspeciona estado efetivo de host.
- O release remoto deve ser considerado confiável somente após CI verde e verificação dos checksums.
