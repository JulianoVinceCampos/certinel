# Como contribuir

Uma mudança no Certinel precisa indicar qual decisão da pessoa usuária ela afeta. Por exemplo: no instante exato do vencimento, qual deve ser o código de saída? Se o pacote não abrir, que campos podem aparecer? Descreva o resultado esperado antes de alterar o código ou o gabarito.

## Preparar e verificar a mudança

Use o ambiente virtual e a instalação `python -m pip install '.[dev]'` descritos no [README](README.md#alternativa-com-python). Na raiz do projeto:

```sh
ruff check .
python -m pytest
certinel demo --format json
```

O teste adequado depende do contrato alterado:

| Mudança | Onde verificar | Evidência útil |
| --- | --- | --- |
| Formato, limite ou regra de vigência | [`tests/test_core.py`](tests/test_core.py) | Um caso aceito e um recusado. Para um limiar, teste antes, na igualdade e depois, sempre com fuso explícito. |
| Argumentos, saída ou leitura de diretório | [`tests/test_cli.py`](tests/test_cli.py) | Código do processo, estado agregado e campos de cada item. Um erro não deve devolver nomes da fonte nem mensagens cruas de bibliotecas. |
| Origem TLS ou ACM | [`tests/test_sources.py`](tests/test_sources.py) | TLS em loopback com material efêmero ou SDK simulado. Não dependa de domínio, conta ou perfil real. |
| Cenário do laboratório | [`tests/test_demo.py`](tests/test_demo.py) | Estado e motivo esperados por célula, ausência de datas quando a leitura falha e catálogo público reproduzível. Não gere o gabarito a partir da função que ele deve conferir. |
| Interface, empacotamento web ou CSP | [Teste local da interface](docs/operacao.md#teste-local-da-interface-e-da-csp) | Exercite o catálogo gerado sob um subcaminho. Confira teclado, tela móvel, filtro vazio, erro de catálogo e recuperação. |

Nos testes, crie certificados e credenciais descartáveis em tempo de execução. Em exemplos, use caminhos relativos e valores fictícios. Não inclua pacotes pessoais, arquivos de configuração local, dumps, capturas de produção ou material copiado de terceiros. Para mudanças no navegador, preserve a separação entre seleção de uma amostra e cálculo de validade: a UI lê a decisão do catálogo.

## Preparar um pull request

- Mantenha o diff focado. Explique o comportamento anterior e o pretendido, os comandos de teste que executou e qualquer verificação que ficou pendente. Use exemplos sintéticos pequenos o bastante para outra pessoa repetir.
- Se o comando, a saída, a interface ou o procedimento de entrega mudar, atualize o guia correspondente e o [histórico de mudanças](CHANGELOG.md). Alterar só a aparência de uma mensagem não deve mudar os códigos de saída de automações.
- Recomendamos assinar os commits pessoais e manter histórico linear. A exigência dessas regras e dos checks na `main` depende das [proteções administrativas recomendadas](docs/operacao.md#cicd-e-promoção-do-site), pendentes de habilitação. Um PR permite revisar e testar a mudança antes de qualquer promoção.
- Envie apenas material que você possa contribuir sob a licença [MIT](LICENSE). Respeite o [código de conduta](CODE_OF_CONDUCT.md). Para uma possível vulnerabilidade, use o [canal privado de segurança](SECURITY.md) em vez de abrir um PR ou uma issue com os detalhes.
