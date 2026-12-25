# Segurança

## Comunicar uma vulnerabilidade

Se **Private vulnerability reporting** estiver habilitado no repositório, abra **Security > Advisories > Report a vulnerability** e envie o relato de forma privada. Se a opção não aparecer ou o recurso não estiver habilitado, procure o canal de contato privado indicado no perfil da pessoa mantenedora no GitHub. Sem canal privado disponível, peça apenas uma forma de contato, sem expor o problema em público.

Inclua a versão indicada por `certinel --version`, o componente afetado, a condição observada, o resultado esperado e o possível impacto. Prefira um exemplo mínimo com material sintético. Para um problema no console, basta identificar a combinação de cenário, data e política. Para uma falha de leitura local, descreva o tipo de arquivo e o código de erro, sem anexar o arquivo original.

**Não publique segredos em issues, pull requests ou comentários.** Mesmo em um relato privado, não envie chaves, senhas, PFX reais, certificados identificáveis, tokens, perfis, ARNs ou logs brutos. Se uma credencial já foi exposta, trate-a com o responsável pela origem para substituição ou revogação. Apagar uma mensagem não torna a credencial confiável de novo.

## O que cada ambiente pode acessar

| Ambiente | Entradas e limites |
| --- | --- |
| CLI local | `check` lê somente o arquivo ou diretório escolhido. Um PFX pode conter uma chave privada: mantenha o arquivo no ambiente autorizado e forneça o nome da variável em `--password-env`, nunca o valor da senha como argumento. Confira o resultado por item antes de compartilhar qualquer saída. |
| CLI com fonte de rede | Use `tls` apenas para um destino próprio e `acm` apenas para um ARN seu com perfil explícito de leitura. Não use terceiros para demonstrar uma hipótese de segurança. |
| Aplicação web | Serve quatro arquivos estáticos com conteúdo sintético. A tela de entrada escolhe uma política e não autentica pessoas. O catálogo é público. Não há upload, login real nem telemetria da aplicação. Se a pessoa solicitar, `sessionStorage` guarda somente o identificador do perfil inicial; a saída remove a preferência. A leitura do JSON omite credenciais. A hospedagem ainda pode registrar requisições HTTP nos próprios logs de acesso. |

A abertura de um pacote confirma a leitura com o valor fornecido; não avalia a força da senha nem a recupera. Uma data válida não comprova ausência de revogação. O projeto também não emite, substitui ou renova certificados. Não contorne uma falha TLS desativando a verificação do par.

Para conferir o que realmente chega ao navegador, siga o [teste local de CSP e de requisições](docs/operacao.md#teste-local-da-interface-e-da-csp). Nunca coloque material real no diretório servido, no contexto de demonstração nem em anexos de release.
