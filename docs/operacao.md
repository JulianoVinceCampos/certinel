# Operação do Certinel

## Usar a leitura local como gate

Execute `certinel check` em uma máquina onde você já tem autorização para ler o material. Aponte para um arquivo se a decisão depender dele; use um diretório se precisar verificar o conjunto. A CLI usa a hora atual em UTC. Confira o relógio local antes de interpretar um início de validade futuro ou um vencimento.

| Entrada | Como a CLI lê |
| --- | --- |
| `.pem` | Um ou mais blocos `CERTIFICATE`; rejeita texto estranho e blocos de chave. |
| `.der` | Um certificado X.509 em DER. |
| `.cer`, `.crt` | Certificado em PEM ou DER, conforme o conteúdo. |
| `.p7b`, `.p7c`, `.pkcs7` | Extrai os certificados de um pacote PKCS#7 em PEM ou DER. Não verifica a assinatura de uma mensagem. |
| `.p12`, `.pfx`, `.pkcs12` | Abre o PKCS#12, confere se chave e certificado correspondem e avalia a folha e os certificados adicionais distintos. |

Em um diretório, a leitura **não é recursiva**. A CLI ignora subdiretórios e arquivos regulares de outras extensões. Um arquivo de extensão não aceita indicado diretamente gera erro. Links simbólicos, pontos de redirecionamento e arquivos especiais não são seguidos. Diretório sem certificado não passa no gate.

| Limite inclusivo | Aplicação |
| --- | --- |
| 256 entradas imediatas | O inventário conta inclusive o que depois será ignorado. |
| 64 arquivos candidatos | Exceder o limite de candidatos impede iniciar a leitura do diretório. |
| 4 MiB por arquivo; 16 MiB no total | A cota é reservada antes de ler; uma falha de leitura ou decodificação não devolve os bytes reservados. |
| 32 certificados por contêiner | No PKCS#12 o limite considera também os adicionais, antes de remover duplicatas. |

Para um PFX protegido, forneça uma variável de ambiente de curta duração e passe **apenas seu nome** em `--password-env`. A CLI usa o valor indicado uma vez por arquivo. Sem a opção, tenta ler sem senha; se a variável indicada não existir, devolve `password_env_missing`. Não inclua o valor em comandos, histórico, logs ou arquivos de exemplo. Remova a variável da sessão quando terminar.

## Vereditos e saída

A regra exige dias inteiros com `0 <= critical_days < warning_days <= 3650`. Os padrões de `--warning-days` e `--critical-days` são 30 e 7. O início de vigência está incluído; ao atingir o instante final, o certificado já está vencido. Os limiares de antecedência também incluem o instante de igualdade.

| Código de saída | Estado no JSON | Leitura operacional |
| --- | --- | --- |
| `0` | `ok` | Certificado vigente com saldo acima do limiar de alerta. O gate de vigência pode prosseguir. |
| `1` | `warning` | Vigente, com saldo maior que o limiar crítico e menor ou igual ao de alerta. Planeje a substituição conforme a antecedência escolhida. |
| `2` | `critical` | O motivo distingue `expiring` no intervalo crítico, `expired` ao atingir ou ultrapassar o fim e `not_yet_valid` antes do início. Confira as datas antes de decidir. |
| `3` | `error` | Não foi possível avaliar a entrada. Confira a origem, o formato, o acesso ou a configuração. Não libere uma etapa que dependa dessa evidência. |

O processo devolve o **maior código** encontrado. Por exemplo, se um diretório contiver um certificado vencido e um PFX ilegível, o processo retorna `3`. No JSON, um item tem `status` igual a `critical` com motivo `expired`; o outro tem `status` igual a `error`. O resultado agregado não apaga a evidência individual.

- `--format text` é o padrão. `--format json` emite `schema: 1`, `status` agregado e a lista `findings`. Um resultado legível tem `reason`, `not_before`, `not_after` e `remaining_seconds`. Um erro de leitura tem `error` e **omite** esses campos. No catálogo da **web**, em contraste, as datas e o saldo de uma amostra ilegível são explicitamente `null`.
- `--format prometheus` imprime `certinel_exit_code`, `certinel_finding_code` e, onde há leitura, `certinel_remaining_seconds`. Os identificadores são posicionais e valem apenas para a execução. A CLI não inicia um servidor de métricas nem envia alertas.
- `certinel demo` aceita `text` ou `json`. Seu código indica se o ensaio bateu com o gabarito. Para verificar material próprio use `check`, `tls` ou `acm`, não `demo`.

## TLS e ACM: uma fonte explícita por chamada

Use `certinel tls` somente contra **um destino próprio**. Informe um nome DNS ou IP, sem esquema, lista ou faixa de rede. A porta padrão é 443. Para um serviço seu com autoridade certificadora própria, um exemplo de sintaxe é `certinel tls "$DESTINO_TLS_PROPRIO" --port 8443 --ca-file ./ca-publica.pem --format json`.

A CLI verifica a cadeia de confiança e o nome do destino antes de obter a folha. Usa apenas o primeiro endereço resolvido, com timeout de socket de 4 segundos; a resolução usa o timeout do sistema. Se a negociação falhar, inclusive por certificado vencido, `tls` pode retornar `error` sem datas. Não desative a verificação: com uma cópia autorizada do certificado, `check` pode avaliar a vigência localmente. A leitura de arquivos, por si só, não autentica um serviço.

O ACM é opcional. O extra `python -m pip install '.[aws]'` instala o SDK. Use `certinel acm "$ARN_DO_CERTIFICADO" --profile "$PERFIL_DE_LEITURA"` apenas com ARN próprio da partição comercial e um perfil nomeado, diferente de `default`. A região e a conta vêm do ARN. Primeiro a CLI chama `GetCallerIdentity` no STS; se a conta divergir, para antes do ACM. Com a conta confirmada, `GetCertificate` lê aquele certificado e a cadeia disponível. Restrinja a permissão `acm:GetCertificate` ao recurso necessário. Não há listagem de conta, exportação de chave ou consulta AWS pelo navegador.

## Teste local da interface e da CSP

1. Inicie a demonstração com o [comando do README](../README.md#abrir-a-demonstração-com-docker). Em `docker compose ps`, confira a saúde do serviço `site`. Se ele não ficar saudável, inspecione `docker compose logs site` localmente.
2. Em uma aba nova, abra as ferramentas de desenvolvimento e recarregue sem cache. A entrada deve buscar apenas o HTML, `style.css` e `app.js`. Vire a credencial e selecione um perfil pelo teclado: nenhuma dessas ações deve usar a rede. Ao escolher **Entrar no console**, confira o GET de `catalogo.json`, com HTTP 200, JSON e mesma origem. Trocar política ou filtro no console também não deve gerar requisição. **Sair da demonstração** volta à entrada. Uma rota inexistente deve responder 404.
3. No elemento `meta` com `http-equiv="Content-Security-Policy"` do [HTML](../web/index.html), confira `default-src 'none'`; scripts, estilos e conexões usam `'self'`, imagens usam `data:`, e base, formulários e objetos usam `'none'`. Com o console aberto, alterne datas, filtros e cenários. Não deve haver violações de CSP ou erro de JavaScript. A política viaja no HTML, não depende de um cabeçalho específico do Nginx.
4. Para o teste automatizado, gere `_site` pelo [fluxo Python](../README.md#alternativa-com-python). No ambiente virtual com esse catálogo, execute:

   ```sh
   python -m pip install '.[browser]'
   python -m playwright install chromium
   python tools/browser_smoke.py _site
   ```

   O teste serve os arquivos em loopback sob o subcaminho `certinel/`. O Chromium verifica as amostras, os contadores, a navegação por teclado e a tela móvel. O teste restringe os GET aos recursos previstos, detecta violações de CSP e simula um 404 do catálogo: o diagnóstico deve desaparecer, e **Tentar novamente** deve recuperá-lo quando o arquivo voltar. Uma tela vazia com HTTP 200 na página inicial não é evidência suficiente.

## Imagem e artefato de Pages

```mermaid
flowchart TB
    subgraph executor["Executor de CI"]
        construtor["Estágio Python do Dockerfile"] -->|quatro arquivos| runtime["Imagem final com Nginx"]
        runtime -->|Compose em loopback| servico["Serviço site saudável"]
        servico -->|cópia da raiz servida| pasta["Diretório extraído: _site"]
        servico -->|respostas HTTP| confere["Comparação de bytes, tipos e status"]
        pasta --> confere
        pasta --> browser["Teste em subcaminho com Chromium"]
        confere --> pronto["Artefato de Pages da tentativa aprovada"]
        browser --> pronto
    end
    pronto -->|deploy autorizado na main| hospedagem["Ambiente github-pages"]
    hospedagem -->|arquivos estáticos| pessoa["Navegador da pessoa visitante"]
```

O [Dockerfile](../Dockerfile) fixa as imagens base por digest. O estágio Python gera o catálogo; a imagem de serviço contém Nginx sem Python. O [Compose](../compose.yaml) publica somente `127.0.0.1:8080`, usa usuário `101:101` da imagem, raiz somente para leitura, armazenamento temporário em memória, remoção das capacidades Linux e `no-new-privileges`. A [configuração do Nginx](../deploy/nginx.conf) desativa a listagem de diretórios e responde 404 para caminhos ausentes. O Pages recebe os arquivos **da mesma imagem que passou pelos testes**, sem recompilar o site nem executar Nginx no serviço hospedado.

## CI/CD e promoção do site

1. **Preparar a hospedagem.** No repositório, em **Settings > Pages > Build and deployment > Source**, selecione **GitHub Actions**, conforme a [documentação oficial de configuração do Pages](https://docs.github.com/pt/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site). O workflow existente dispensa criar outro por modelo. Não selecione uma pasta ou branch como fonte do site.
2. **Revisar a mudança.** Em um pull request, [ci.yml](../.github/workflows/ci.yml) executa Ruff, pytest e a CLI instalada: Ubuntu com Python 3.11 e 3.13, Windows com 3.12. O job de pacote verifica os arquivos destinados à publicação, gera a distribuição fonte e o wheel, confere metadados e módulos e testa o wheel em um ambiente limpo. O job do site depende desse pacote, sobe a imagem, extrai os arquivos para `_site`, confere que são exatamente quatro arquivos regulares e testa o conteúdo servido. Um PR não publica o site.
3. **Promover uma revisão.** Depois da revisão e das verificações, integre a mudança na `main` do repositório de origem. O [workflow de Pages](../.github/workflows/pages.yml) responde a push nessa branch ou a disparo manual nela. Chama o CI reutilizável com o SHA exato do evento e solicita o artefato de Pages. Forks e outras branches não passam pela condição de publicação.
4. **Conferir a entrega.** Somente depois do build e dos testes, o job `deploy` usa o artefato identificado por execução e tentativa. Esse job recebe `pages: write` e `id-token: write` no ambiente `github-pages`; o build tem acesso de leitura ao conteúdo. Se faltar artefato, houver falha ou o job for ignorado, não considere a revisão publicada.

**Proteções recomendadas, pendentes de habilitação no repositório:** exigir PR e revisão da última alteração, tornar os checks do CI obrigatórios na `main`, bloquear push forçado e exclusão, exigir commits pessoais assinados e histórico linear. Para o histórico linear, permita integração por squash ou rebase. Restrinja o ambiente `github-pages` à `main`. Essas configurações são administrativas; os workflows não as ativam. Consulte a [referência oficial de proteção de branches](https://docs.github.com/pt/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches).

## Validação pós-deploy

Abra a execução correspondente à revisão pretendida. Confirme o SHA, a conclusão do job `deploy` e use **a URL que ele retornou** no ambiente `github-pages`. Não deduza o endereço a partir do nome do repositório. Na URL entregue:

- Recarregue sem cache, confirme a tela de entrada e abra o console com a política Operação. Verifique os quatro recursos sob o mesmo subcaminho, seus status e tipos; compare com os arquivos do artefato daquela tentativa se houver divergência. Confira também o `meta` de CSP e a ausência de violações no console.
- Na data base, o PFX de 45 dias deve passar de **Em dia** para **Alerta** ao trocar de Operação para Planejamento. Na leitura recusada, as datas e o saldo devem continuar **Não disponível**. Verifique um filtro e uma data avançada.
- Registre a revisão, a execução validada e o resultado funcional. Se o JSON der 404 ou o painel mostrar **Catálogo indisponível**, verifique o subcaminho e a composição do artefato. Só confirme disponibilidade depois do teste na URL entregue.

## Versão instalável da CLI

O [workflow de release](../.github/workflows/release.yml) é separado do Pages. Antes de promover a CLI, alinhe a versão em `pyproject.toml`, a versão declarada em `src/certinel/__init__.py` e a entrada no [histórico de mudanças](../CHANGELOG.md). Depois de revisar e integrar a alteração na `main`, a criação de uma **nova** tag estável `vX.Y.Z` para esse commit dispara a verificação. O workflow resolve a tag, confirma que a revisão pertence ao histórico da `main` e chama o CI para aquela revisão. O empacotamento exige que a tag coincida com a versão do pacote.

A publicação baixa por ID o artefato já testado, confere o hash do manifesto e os bytes do wheel e da distribuição fonte. O job com permissão de escrita reconfere a tag, anexa o wheel, o arquivo `.tar.gz` e `SHA256SUMS` a um novo rascunho, verifica os anexos e só então publica no GitHub Releases. Não há etapa de envio ao PyPI. Para validar uma release, baixe os três anexos da versão escolhida para um diretório separado e, onde houver a ferramenta, execute `sha256sum -c SHA256SUMS`. As somas verificam o conteúdo; não equivalem a uma assinatura pessoal.

## Rollback

**Site:** identifique a última revisão cuja URL e diagnósticos foram validados. Abra um PR que reverta a alteração problemática e restaure as fontes correspondentes, sem reescrever `main`. Revise o diff, espere o CI e integre a reversão. A nova revisão produz seu próprio artefato de Pages. Repita a validação pós-deploy, inclusive as duas leituras do mesmo PFX. Disparar novamente o workflow na `main` sem reverter a mudança só promove o conteúdo dessa branch outra vez.

**CLI:** se uma versão instalável precisar ser retirada de uso, selecione o wheel da última versão validada, confira-o com o manifesto correspondente e instale-o em um ambiente virtual novo. Confirme `certinel --version` e `certinel demo --format json` antes de trocar o ambiente em uso. Para distribuir a correção, prepare uma nova versão e uma nova tag. Preserve a tag, os anexos e o histórico anteriores.
