# Modelo de ameaças e controles

## Ativos e propriedades desejadas

- Não executar comandos declarados por arquivos não confiáveis.
- Não consultar hosts nem enviar arquivos de configuração a serviços externos.
- Não interpretar silenciosamente sintaxe desconhecida como permissiva ou restritiva.
- Não emitir decisões definitivas quando falta informação de DNS/NIS/montagens.
- Preservar autoria/linha para revisão e produzir auditoria reproduzível.
- Isolar permissão de release dos jobs de testes e nunca consumir segredos de produção.

## Adversários e entradas

Um atacante pode propor arquivo `exports` arbitrário em PR, com opções inválidas, milhões de linhas, path contendo caracteres especiais, hostnames maliciosos, classes NIS não verificáveis, symlinks ou conteúdo projetado para confundir a auditoria. O CLI não interpola entradas em shell, não chama ferramentas NFS, restringe os tamanhos e recusa links simbólicos diretamente informados.

## Medidas implementadas

- `shlex` para separar tokens com aspas/continuação; gramática e lista de opções conhecidas verificadas explicitamente.
- Texto limitado a 2 MB por arquivo, política a 200 KB, no máximo 20 mil entradas por execução.
- `ipaddress` da biblioteca padrão; nenhuma resolução DNS.
- Normalização determinística e opções de seleção por precedência.
- Rejeição de flags de segurança conflitantes e de `sec=` repetido, pois sua semântica por security flavor não é representada pelo modelo.
- `--output` recusa substituir link simbólico diretamente apontado.
- Sem dependências de runtime, chaves, credenciais embutidas ou chamadas HTTP.
- CI roda sem token de escrita; job de release recebe `contents:write` apenas após os testes e verificação da tag.

## Riscos residuais

- A saída do relatório pode conter nomes internos e paths potencialmente sensíveis; não publique relatórios de produção sem sanitizar.
- Um atacante com permissão de modificar workflow na branch principal pode comprometer o CI; exigir revisão e proteção de branch fora do pacote.
- Verificação de symlink é feita em arquivo final e não é uma proteção completa contra TOCTOU com adversário local concorrente ou links em diretórios ancestrais.
- Sintaxe conhecida mas não modelada pode alterar semântica operacional; uma configuração que passa no gate não atesta autorização real.
- A ferramenta não faz threat modeling da configuração do servidor, kernel ou clientes.

## Disclosure

Use GitHub Security Advisories no repositório público para relatos de segurança privados. Não abra issue pública com exploit operacional ou dados sensíveis. Consulte [SECURITY.md](../SECURITY.md).
