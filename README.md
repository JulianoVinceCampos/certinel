# Certinel

A CLI do Certinel lê certificados na sua máquina e compara a validade em UTC com os prazos de alerta que você escolheu. Se a leitura falhar, ela informa o erro sem atribuir um vencimento. A aplicação web permite experimentar as mesmas regras em um catálogo sintético, sem receber arquivos, destinos ou credenciais.

Autor: **Juliano Vince de Campos**. O link **Sobre**, na entrada e no console, leva à apresentação do projeto.

**[Experimentar o Certinel no navegador](https://julianovincecampos.github.io/certinel/)** · [Baixar a CLI v0.1.0](https://github.com/JulianoVinceCampos/certinel/releases/tag/v0.1.0)

A demonstração é pública e não pede cadastro nem upload. Para usar a ferramenta com um certificado seu, baixe a CLI e faça a verificação na sua máquina.

## Abrir a demonstração com Docker

Use a raiz da distribuição fonte, com `pyproject.toml` e `LICENSE` presentes. Com Docker e Compose com suporte a `--wait`, execute:

```sh
docker compose up --build --wait
```

Abra [http://127.0.0.1:8080](http://127.0.0.1:8080). O comando aguarda o Nginx responder e deixa o serviço em segundo plano, acessível apenas em loopback. Para encerrá-lo, use `docker compose down`.

Na entrada do laboratório, escolha **Operação** ou **Planejamento** e use **Entrar no console**. Você pode virar a credencial 3D para comparar os prazos. O perfil define apenas a política inicial, sem cadastro ou senha. Se marcar **Lembrar ao recarregar esta aba**, o navegador guardará somente essa escolha. **Sair da demonstração** apaga a preferência.

**Experimento de leitura:**

1. Mantenha **Data base** e **Operação**. Selecione **Pacote de 45 dias: leitura confirmada**. O diagnóstico é **Em dia**: restam 45 dias e o alerta começa em 30.
2. Mude apenas a política para **Planejamento**. O mesmo PFX passa a **Alerta**, pois a antecedência agora é de 60 dias. O arquivo e o vencimento não mudaram.
3. Selecione **Mesmo pacote: leitura recusada**. O gerador tentou abrir os mesmos bytes com outra senha. O console mostra **Erro**, com início, fim e tempo restante **Não disponível**. No catálogo, os três campos são `null`. Não há evidência de vencimento nesse resultado.

O relógio do catálogo parte de `2030-01-15T12:00Z`. São **7 cenários × 4 datas × 2 políticas = 56 diagnósticos**, exclusivamente do catálogo sintético. Os avanços são de 0, 7, 30 e 60 dias. Use os filtros para ver os cenários de cada estado na combinação escolhida. O navegador lê resultados já calculados; não consulta o relógio da sua máquina para classificar certificados.

## Alternativa com Python

Na raiz da distribuição fonte, use Python 3.11, 3.12 ou 3.13. Em um shell POSIX:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[dev]'
certinel demo --format json
python tools/build_web.py --out _site
python -m http.server 8080 --bind 127.0.0.1 --directory _site
```

No PowerShell, crie o ambiente com `py -3.12 -m venv .venv` e ative-o com `.\.venv\Scripts\Activate.ps1`; os comandos a partir de `python -m pip` são os mesmos. Use `_site` ausente ou vazio, sem link simbólico. Sirva somente esse diretório. Se a porta estiver ocupada pelo Compose, encerre-o antes. Abra o mesmo endereço de loopback e use `Ctrl+C` para parar o servidor Python.

`certinel demo` compara o estado **e** o motivo de cada amostra com um gabarito. O campo `"status": "ok"` na saída da CLI indica que os resultados coincidiram, inclusive nos cenários em que se esperava erro ou vencimento. O catálogo com os diagnósticos fica em `_site/catalogo.json` depois do build.

## Usar a CLI com material próprio

Com o ambiente ativo, trabalhe fora do projeto e do diretório servido. Substitua os caminhos relativos pelos de arquivos seus:

```sh
certinel check ./material/certificado.pem --format json
certinel check ./material --warning-days 30 --critical-days 7
certinel check ./material/pacote.pfx --password-env SENHA_DO_PACOTE
```

`--password-env` recebe o **nome** de uma variável já preenchida localmente, nunca a senha na linha de comando. `check` aceita arquivo ou diretório sem recursão. O código de saída é o pior resultado: `0` regular, `1` alerta, `2` crítico, `3` erro. Os [formatos, limites e critérios de decisão](docs/operacao.md) explicam quando bloquear uma etapa que depende dessa leitura.

As duas fontes de rede são opcionais e exclusivas da CLI. Use `tls` **somente para um destino seu**. Para consultar um único certificado seu no AWS Certificate Manager (ACM), instale `python -m pip install '.[aws]'` na raiz do projeto e escolha um perfil de leitura explícito, diferente de `default`. Os exemplos abaixo usam variáveis a preencher no seu ambiente:

```sh
certinel tls "$DESTINO_TLS_PROPRIO" --port 443 --format json
certinel acm "$ARN_DO_CERTIFICADO" --profile "$PERFIL_DE_LEITURA" --format json
```

### Gate em GitHub Actions

O arquivo [`action.yml`](action.yml) expõe o comando `check` para um caminho relativo ao checkout. A action não recebe senhas e propaga o código de saída da CLI. Use somente certificados públicos ou sintéticos no runner. Para material privado, use a CLI na máquina autorizada.

No próprio repositório, após o checkout, um passo `uses: ./` com `with: {caminho: certificados/}` verifica o diretório informado. Em outro repositório, substitua a referência local por `JulianoVinceCampos/certinel@<SHA completo revisado>` depois da primeira publicação. O job só precisa de `permissions: {contents: read}`. Os limiares padrão bloqueiam o passo a partir do primeiro alerta.

## Contexto (C1)

```mermaid
flowchart LR
    operador["Pessoa que opera certificados"] -->|executa a CLI| produto["Certinel"]
    visitante["Pessoa que estuda os cenários"] -->|usa a demonstração web| produto
    produto -->|somente a CLI lê| arquivos["Material local escolhido"]
    produto -->|consulta opcional da CLI| destino["Destino TLS próprio"]
    produto -->|consulta opcional da CLI| acm["STS e ACM da conta escolhida"]
```

Não existe caminho da página até as fontes da CLI. A tela de entrada escolhe a política inicial, sem controlar acesso. A aplicação web não coleta material pessoal nem envia telemetria. A publicação prevista usa quatro arquivos da imagem testada no CI: `index.html`, `style.css`, `app.js` e `catalogo.json`.

## Limites e referências

Esta versão não lê JKS, não consulta revogação (CRL ou OCSP), não envia alertas externos e não renova certificados. A saída Prometheus é texto emitido pela CLI. O Certinel não faz varredura de rede nem gerencia ou recupera senhas.

- [Arquitetura](docs/arquitetura.md): fronteiras de dados, componentes, funções e fluxo da interface.
- [Operação](docs/operacao.md): vereditos, testes locais, promoção, validação pós-deploy e rollback.
- [Contribuições](CONTRIBUTING.md), [segurança](SECURITY.md) e [convivência](CODE_OF_CONDUCT.md).
- [Histórico de mudanças](CHANGELOG.md). Licença: [MIT](LICENSE).
