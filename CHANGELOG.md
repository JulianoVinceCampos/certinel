# Histórico de mudanças

## 0.1.0 (no código-fonte)

Esta entrada descreve a versão declarada no código. Não atribui uma data de lançamento nem confirma uma publicação no Pages ou no GitHub Releases.

- A CLI separa falhas de leitura de decisões sobre vigência. `check` aceita arquivo ou diretório não recursivo com limites de tamanho e quantidade. A saída em texto, JSON ou formato Prometheus acompanha o código do processo.
- A leitura cobre certificados em PEM e DER, pacotes PKCS#7 e pares de chave e certificado em PKCS#12. Para uma fonte escolhida, `tls` avalia a folha após verificação da conexão e `acm` lê o certificado e a cadeia disponível após conferir a conta do perfil.
- `demo` compara os resultados de um catálogo sintético com um gabarito. A interface permite trocar a política e a data simuladas, filtrar por estado e consultar o diagnóstico sem fornecer material próprio.
- A entrada do console apresenta uma credencial X.509 em 3D com frente e verso. Permite escolher a política inicial e, opcionalmente, lembrar a entrada naquela aba. Oferece navegação por teclado e respeita a preferência por movimento reduzido. Não recebe dados pessoais.
- O build gera quatro arquivos estáticos. O fluxo de Pages usa os arquivos extraídos da imagem testada com Nginx; o fluxo de release verifica o wheel, a distribuição fonte e o manifesto `SHA256SUMS` antes da publicação prevista.

Consulte o [guia de operação](docs/operacao.md) para interpretar os códigos e validar uma entrega específica.
