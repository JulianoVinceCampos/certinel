# Arquitetura do Certinel

A CLI e o gerador do catálogo usam o mesmo avaliador em Python. O que muda é a origem dos dados e o instante da avaliação. Em `check`, `tls` e `acm`, a avaliação usa o instante da leitura, em UTC. No laboratório, o instante faz parte do cenário. O navegador não possui um segundo avaliador que possa divergir do primeiro.

## Como ler o modelo C4

| Nível | Pergunta que o desenho responde | Recorte neste projeto |
| --- | --- | --- |
| C1: contexto | Quem usa o sistema e com quais sistemas ele se relaciona? | [Pessoas, arquivos e fontes opcionais no README](../README.md#contexto-c1). |
| C2: contêineres lógicos | Quais processos executam o trabalho e o que atravessa cada fronteira? | CLI Python, gerador Python, servidor estático e JavaScript do navegador. Contêiner lógico não significa necessariamente contêiner Docker. |
| C3: componentes | Como as partes de um contêiner dividem uma responsabilidade? | Seleção da fonte, leitura, avaliação e saída dentro da CLI. |
| C4: código | Que classes e funções implementam um recorte? | Construção e conferência do catálogo sintético antes de gravá-lo. |

A visão dinâmica mostra a ordem das mensagens no navegador. O [diagrama de implantação](operacao.md#imagem-e-artefato-de-pages) mostra em quais ambientes a imagem é construída, testada e convertida no artefato de Pages.

## C2: contêineres lógicos e fronteiras

```mermaid
flowchart TB
    subgraph localPrivado["Ambiente de trabalho da pessoa operadora"]
        origem["Caminho local, destino TLS ou ARN informado"] --> cli["CLI Python"]
        cli --> saida["Saída padrão e código de saída do processo"]
    end
    subgraph construcao["Ambiente de construção da demonstração"]
        casos["Cenários sintéticos definidos no código"] --> gerador["Gerador Python"]
        gerador --> arquivos["HTML, CSS, JavaScript e catálogo JSON"]
    end
    subgraph leitura["Ambiente público de leitura"]
        servidor["Servidor HTTP estático"] -->|recursos da mesma origem| navegador["Interface JavaScript no navegador"]
    end
    arquivos -->|somente estes arquivos| servidor
```

A saída da CLI termina no processo que a chamou. Nenhum resultado de `check`, `tls` ou `acm` alimenta o build. O gerador produz material de laboratório em memória e grava apenas `index.html`, `style.css`, `app.js` e `catalogo.json`. Não existe banco de dados, API de avaliação nem montagem de um diretório de certificados no serviço web.

## C3: da entrada ao veredito da CLI

```mermaid
flowchart LR
    comando["Parser e despacho da CLI"] -->|check| local["Inventário e leitura limitada"]
    comando -->|tls| tls["Negociação TLS com verificação do par"]
    comando -->|acm| acm["Confirmação da conta e leitura no ACM"]
    local --> leitor["Decodificação do contêiner"]
    tls -->|folha em DER| leitor
    acm -->|folha e cadeia disponível em PEM| leitor
    leitor -->|certificados lidos| regra["Avaliação individual em UTC"]
    regra --> resposta["Projeção dos campos e saída agregada"]
    falha["Erro na entrada, conexão ou leitura"] -->|código sem conteúdo da fonte| resposta
```

- [`cli.py`](../src/certinel/cli.py) valida os argumentos e os limiares antes de consultar as fontes. Para um diretório, enumera as entradas imediatas, ordena os candidatos por nome e controla o orçamento de leitura. A saída identifica itens por posição, como `item-1.1`, sem publicar o nome do arquivo.
- [`sources.py`](../src/certinel/sources.py) devolve a folha somente após uma negociação TLS verificada. No ACM, confere a conta no STS antes de pedir a folha e a cadeia disponível. Falha nessas etapas não produz um certificado para avaliar.
- [`core.py`](../src/certinel/core.py) separa leitura de avaliação. `decode` devolve certificados X.509 ou lança `InputError`. `evaluate` recebe um certificado, um instante com fuso e dois limiares. A comparação usa o intervalo exato; o arredondamento para segundos inteiros só ocorre no campo de saída.
- A CLI seleciona os campos públicos de cada resultado e devolve o maior código de saída. Por isso uma entrada ilegível não desaparece entre certificados em dia. A [tabela de vereditos](operacao.md#vereditos-e-saída) indica como interpretar o agregado sem perder os resultados individuais.

## C4: código que produz o catálogo

Neste desenho, uma seta entre funções indica uma chamada. A seta para `Caso` indica o uso de instâncias da classe, não uma chamada ao avaliador.

```mermaid
flowchart TB
    site["tools/build_web.py: build"] --> catalogo["demo.build_catalog"]
    site --> conferir["demo.verificar"]
    ensaio["demo.run_demo"] --> catalogo
    ensaio --> conferir
    catalogo -->|percorre CASOS| caso["demo.Caso"]
    catalogo --> emitir["demo._emitir"]
    catalogo --> decode["core.decode"]
    catalogo -->|somente com certificado lido| evaluate["core.evaluate"]
```

[`Caso`](../src/certinel/demo.py) é uma classe de dados imutável: identifica o cenário, o formato e os deslocamentos de início e fim da validade. `_emitir` cria a chave e o certificado sintéticos. Para o caso ilegível, `build_catalog` reutiliza os bytes do PFX já criado e fornece outra senha. Somente a falha `invalid_container` esperada nesse caso vira uma amostra de erro; uma falha inesperada interrompe a geração.

A base é `2030-01-15T12:00Z`. Para cada cenário, o gerador avalia quatro instantes (base, +7, +30 e +60 dias), com **Operação** (alerta em 30 dias, crítico em 7) e **Planejamento** (60 e 14). Eis o que as sete linhas do catálogo distinguem já na data base:

| Cenário | Resultado na data base |
| --- | --- |
| PEM com 180 dias restantes | Em dia nas duas políticas. |
| PFX legível com 45 dias restantes | Em dia em Operação; alerta em Planejamento. |
| Os mesmos bytes do PFX, leitura recusada | Erro nas duas políticas; saldo e datas nulos. |
| DER com 7 dias restantes | Crítico inclusive no instante exato do limite de Operação. |
| Certificado em PKCS#7 com 30 dias restantes | Alerta inclusive no instante exato do limite de Operação. |
| PEM cuja vigência começa em 7 dias | Crítico por vigência ainda não iniciada. |
| DER que venceu um dia antes da base | Crítico por vencimento conhecido. |

`verificar` compara `(status, reason)` com um gabarito independente, por cenário, deslocamento e política. As 56 combinações pertencem somente a esse catálogo. As chaves são efêmeras, mas a projeção pública é determinística: inclui estado, motivo, datas e saldo, sem certificado, chave, senha ou impressão digital. [`build`](../tools/build_web.py) exige que o gabarito confira e que o diretório de saída não exista ou esteja vazio antes de gravar os quatro arquivos.

## Visão dinâmica: consultar e trocar a política

```mermaid
sequenceDiagram
    participant P as Pessoa visitante
    participant N as Navegador
    participant S as Servidor estático
    P->>N: Abrir o laboratório
    N->>S: Solicitar HTML, CSS e JavaScript
    S-->>N: Entregar a interface e a credencial em 3D
    alt Sem preferência salva nesta aba
        P->>N: Escolher o perfil inicial e entrar no console
    else Perfil lembrado ao recarregar
        N->>N: Restaurar a escolha de política desta aba
    end
    N->>S: GET de catalogo.json na mesma origem
    S-->>N: Resposta HTTP do catálogo
    alt Resposta válida e matriz completa
        N->>N: readCatalog valida e indexa as amostras
        N-->>P: Exibir a política escolhida na data base
        P->>N: Trocar a política ou a data e filtrar por estado
        N->>N: render seleciona a célula e atualiza os contadores
        N-->>P: Mostrar motivo, saldo, datas UTC e ação indicada
    else Catálogo ausente ou inválido
        N-->>P: Exibir Catálogo indisponível sem diagnóstico
        P->>N: Acionar Tentar novamente
        N->>S: Solicitar novamente catalogo.json
    end
```

Depois da entrada, [`app.js`](../web/app.js) busca `./catalogo.json` com `mode: 'same-origin'`, `credentials: 'omit'` e `redirect: 'error'`. Depois da carga, mudar de cenário, política, data ou filtro só consulta o índice em memória. Um filtro vazio limpa a seleção; datas nulas aparecem como **Não disponível**. A [política de segurança de conteúdo no HTML](../web/index.html) acompanha os mesmos arquivos tanto no Nginx quanto no Pages.
