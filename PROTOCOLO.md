# Escopo final do TCC (decidido em 03/11/2026)

Prazo: versão completa para o orientador em **18/11/2026**. Este arquivo prevalece sobre `PLANO_BENCHMARK_CIENTIFICO.md` em caso de conflito.

## Entregável
- **Pré-projeto/monografia** em `Projeto de TCC URI/pre-projeto.tex` (classe `uri-tex`), com **no mínimo 30 páginas**. O artigo SBC não é prioridade.
- As páginas vêm de conteúdo, não de enchimento: capítulos novos de Resultados e Discussão, Metodologia detalhada (corpus, *prompt*, regra de acerto, análise estatística) e Fundamentação ampliada (Spring/Spring Security, CWE e OWASP Top 10, definição formal das métricas).

## Registro de decisões
- **03/11/2026:** escopo fechado e protocolo pré-registrado (commit `cfc5df5`).
- **03/11/2026:** o acesso aos LLMs passa de CLI para API, antes de qualquer execução. Motivo: controle de temperatura e da instrução de sistema, identificador fixo do modelo, contagem de *tokens* para a RQ4 e eliminação do risco de o agente ler o gabarito.
- **04/11/2026:** SonarQube com `sonar.scm.disabled=true` depois de a 1ª execução falhar no *git blame* (clone parcial). Não altera regras.
- **04/11/2026:** desenho do corpus Spring fixado antes da escrita do código (seção abaixo).
- **04/11/2026:** CWEs aceitas por categoria (`experimento/corpus_spring/cwes_aceitas.csv`) fixadas antes de executar qualquer ferramenta ou LLM no corpus Spring. Regra: a própria CWE, as filhas e o pai imediato, exceto classes genéricas (74, 284, 693, 707).
- **04/11/2026 (antes de qualquer LLM):** a lista manual de CWEs aceitas do corpus Spring não seguia à risca a regra declarada (incluía CWEs fora da hierarquia, como 73 e 346, e pais que cobrem duas categorias, como 863). Ela é substituída por conjuntos derivados do catálogo oficial CWE 5.0 (28/10/2026) por `scripts/derivar_cwes_aceitas.py`, nos dois corpora (`corpus_spring/cwes_aceitas_catalogo.csv` e `cwes_aceitas_owasp.csv`). Regra: a CWE, as filhas e os pais diretos, exceto Pilares e qualquer CWE que seja outra categoria do mesmo corpus ou ancestral dela. Verificado: as decisões e métricas do SAST no corpus Spring são idênticas com as duas listas. A lista manual fica no repositório como histórico.
- **04/11/2026:** protocolo dos LLMs fixado antes de qualquer chamada nos casos de avaliação (seção "Protocolo dos LLMs" abaixo). Piloto técnico com modelo gratuito em 5 casos fora da amostra: um caso estourou o limite de 4.000 *tokens* por causa do raciocínio, e o limite passou a 8.000.
- **04/11/2026:** piloto pago (5 casos fora da amostra, L e H, 4 modelos; registros em `saidas_brutas/llm_piloto/`). Com `effort = low` o Gemini não raciocinou (0 *tokens*) e o DeepSeek estourou 8.000 *tokens* em 1 de 5 casos (em teste à parte, 1 de 3 repetições do mesmo caso). Ajustes antes das execuções completas: esforço `medium` no Gemini (menor nível que ativa o raciocínio) e limite de 16.000 *tokens* para todos. Com a configuração final, 0 respostas inválidas no piloto. As configurações antigas ficam com o sufixo `__config1`.
- **04/11/2026:** a 1ª execução completa (DeepSeek, L) foi interrompida após 11 chamadas: com roteamento livre, o OpenRouter usou o provedor Cohere, que entrou em laço de raciocínio em 4 delas. No DeepInfra (fp8), com temperatura 0, os mesmos casos responderam. Ajuste: **provedor fixo por modelo, sem troca automática** (OpenAI, Anthropic, Google AI Studio e, para o DeepSeek, que só é servido por terceiros, DeepInfra com quantização fp8). As 11 chamadas ficam em `saidas_brutas/llm_descartado/` e foram refeitas.

## Perguntas de pesquisa
- **RQ1:** Qual a eficácia (Youden, acurácia balanceada, revocação, FDR) das ferramentas SAST e dos LLMs na detecção de vulnerabilidades em código Java e Spring Boot?
- **RQ2:** A triagem dos alertas do SAST por LLM (abordagem híbrida) reduz os falsos positivos, e quantos verdadeiros positivos ela descarta?
- **RQ3:** O desempenho muda do OWASP Benchmark (público e sintético) para o corpus Spring inédito?
- **RQ4:** Qual o custo (tempo e uso de cota) de cada abordagem?

## Corpora
| Corpus | Tamanho | Gabarito |
|---|---|---|
| OWASP Benchmark Java v1.2 | completo para os SAST; amostra estratificada de ~20 casos por categoria (≈220) para os LLMs | `expectedresults-1.2.csv` |
| Mini-corpus Spring próprio | ~10 CWEs × 2 pares vulnerável/corrigido = ~40 unidades, em 2 aplicações | gabarito dado pela construção (cada vulnerável tem gêmeo corrigido) |

## Ferramentas
- **SAST** (versões em `experimento/logs/versoes.txt`): SpotBugs 4.10.5 + FindSecBugs 1.14.0 (Maven), Semgrep CE 1.182.1 (Docker), CodeQL 2.27.4 (pacote de linha de comando; suítes `java-code-scanning` e `java-security-extended`) e SonarQube Community Build 26.10 (Docker). Pontuação no OWASP pelo gerador oficial BenchmarkUtils.
- **LLMs via API** (decisão de 03/11/2026, substitui o acesso por CLI; nenhum experimento havia sido executado). Um modelo por fornecedor, todos no nível "rápido e barato": Gemini, Claude, GPT e DeepSeek, conforme a disponibilidade. A chave preferida é do OpenRouter, que dá uma chave única e o mesmo formato de requisição para todos e foi usado por Koterba 2026; a alternativa é o Gemini pelo AI Studio, com camada gratuita, mais DeepSeek.
  - Mesmo *prompt* e mesma instrução de sistema para todos; temperatura 0; `max_tokens` fixo; saída em JSON validada por esquema.
  - Registrar em cada chamada: identificador do modelo devolvido pela API, data, parâmetros, *tokens* de entrada e de saída e resposta bruta.
  - A chave fica em `.env` (ignorado pelo git) ou em variável de ambiente; **nunca no código, no chat ou em commit**.

## Condições
- **S:** SAST autônomo.
- **L:** LLM *zero-shot* via API.
- **H:** LLM faz a triagem dos alertas de S.
- **B:** linhas de base triviais.
- Cada condição de LLM roda **3 vezes**.

## Fora do escopo (trabalhos futuros)
IRIS, Juliet, agentes com recuperação de contexto, CWE-Bench-Java, segunda versão do Spring Boot e segundo rotulador.

## Limitações já assumidas
- **Sem dupla rotulação.** O gabarito do OWASP é externo; o do corpus Spring é do próprio autor.
- **Amostras pequenas**, o que dá intervalos de confiança largos.

## Decisões posteriores ao protocolo (19/11/2026, após a revisão do orientador)
- **Análise de sensibilidade da regra de pontuação** (`scripts/sensibilidade_regra.py`): mesma regra para SAST e LLMs no OWASP Benchmark, nos dois sentidos (hierárquica e exata). Exploratória; não altera os resultados principais.
- **Busca de literatura documentada** (`scripts/busca_literatura.py`, `scripts/triagem_literatura.py`): OpenAlex, arXiv e Semantic Scholar, 2020-2026, título e resumo, três strings; triagem por título e resumo com critérios registrados no script.
- **Tabelas novas:** J por execução (variação entre as três rodadas) e resultados por CWE no conjunto Spring.

## Revisão crítica (22/11/2026)
- **Achados de qualquer CWE** (`scripts/alarmes_qualquer_achado.py`): conta as unidades com algum achado, de qualquer CWE, ao lado da regra de acerto. Exploratória; não altera os resultados principais.
- **Condição B reportada:** as linhas de base triviais, previstas no protocolo, passaram a constar das tabelas da amostra do OWASP Benchmark e do conjunto Spring (geradas por `gerar_tabelas.py`).

## Corpus Spring: desenho fixado em 04/11/2026 (antes do código)
- **Plataforma:** Spring Boot 4.1.2 (última versão estável no Maven Central), Java 21, Spring Security, Spring Data JPA com H2; jjwt 0.13.0 para JWT.
- **Unidade = um arquivo `.java`**, como no OWASP Benchmark. Arquivos de apoio (classe principal, entidades, repositórios) não são unidades; alertas neles são contados à parte.
- **Duas aplicações, A e B, com os mesmos nomes de arquivo.** Para cada CWE há dois pares (a, b). O gêmeo vulnerável do par *a* fica em A e o corrigido em B; no par *b*, o inverso. Cada aplicação tem 20 unidades (10 vulneráveis e 10 corrigidas), uma de cada tipo por CWE, e o nome do arquivo não revela o rótulo.
- **Sem marcas no código:** nenhum comentário, nome de classe, método ou variável indica a falha ou a correção. O gêmeo corrigido difere apenas no necessário.
- **Gabarito:** `gabarito_spring.csv` com aplicação, arquivo, CWE, par e rótulo. Acerto = alerta no arquivo com CWE correspondente, aceitando a hierarquia de CWE (regra da Metodologia).

| CWE | Par a (vulnerável → correção) | Par b (vulnerável → correção) |
|---|---|---|
| 89 SQLi | `JdbcTemplate` com SQL concatenado → parâmetro `?` | JPQL no `EntityManager` com filtro concatenado → `setParameter` |
| 22 Path traversal | *download* com `Paths.get(base, nome)` → `normalize` + `startsWith(base)` | *upload* salvo com `getOriginalFilename()` → nome gerado pelo servidor |
| 79 XSS | `@RestController` devolve HTML concatenado (`text/html`) → `HtmlUtils.htmlEscape` | escrita direta em `HttpServletResponse.getWriter()` com HTML → `htmlEscape` |
| 502 Desserialização | `ObjectInputStream.readObject` do corpo da requisição → `ObjectInputFilter` com lista de classes permitidas | `java.beans.XMLDecoder` sobre entrada do usuário → leitura do DTO com o *parser* JSON do Spring |
| 918 SSRF | `RestClient` busca URL vinda do usuário → lista de *hosts* permitidos | `new URL(...).openStream()` para importar imagem → esquema `https` e *host* em lista permitida |
| 639 IDOR | `findById(id)` sem checar o dono → `findByIdAndOwner(id, usuário autenticado)` | atualização de perfil pelo `userId` do parâmetro → usa o usuário autenticado |
| 862 Autorização ausente | método administrativo sem `@PreAuthorize` → com `@PreAuthorize("hasRole('ADMIN')")` | `SecurityFilterChain` com `/admin/**` em `permitAll()` → `hasRole("ADMIN")` |
| 915 *Mass assignment* | `@RequestBody` direto na entidade com campo `role` → DTO sem `role` | `@ModelAttribute` na entidade com campo `admin` → `@InitBinder` com `setAllowedFields` |
| 942 CORS permissivo | `addCorsMappings` com `allowedOriginPatterns("*")` e credenciais → origens explícitas | filtro que reflete o cabeçalho `Origin` com credenciais → reflete só origens da lista |
| 347 JWT sem verificação | *payload* decodificado em Base64 sem verificar assinatura → `verifyWith(chave).parseSignedClaims` | `Jwts.parser().unsecured()` (aceita `alg: none`) → `verifyWith(chave)` |

## Protocolo dos LLMs: fixado em 04/11/2026 (antes de qualquer chamada nos casos de avaliação)
- **Modelos** (OpenRouter; o de menor custo da geração atual de cada fornecedor, preços em US$ por milhão de *tokens* de entrada/saída em 04/11/2026): `anthropic/claude-haiku-5.5` (0,10/0,50), `openai/gpt-6-luna` (0,10/0,50), `google/gemini-3.5-flash-lite` (0,30/2,50) e `deepseek/deepseek-v4.1-flash` (0,045/0,50). Ordem de execução: DeepSeek, Gemini, GPT, Claude, um modelo por vez, com relatório de custo entre eles.
- **Parâmetros:** saída estruturada (`json_schema` estrito), `max_tokens = 16000`, `provider.require_parameters = true` e provedor fixo por modelo, sem troca automática (OpenAI; Anthropic; Google AI Studio; DeepInfra com fp8 para o DeepSeek). Esforço de raciocínio: o menor nível que ativa o raciocínio em cada modelo, ou seja, `low` no DeepSeek, no GPT e no Claude e `medium` no Gemini (com `low`, o Gemini 3.5 Flash-Lite não raciocinou no piloto: 0 *tokens*). Temperatura 0 e semente 20261103 onde o modelo aceita (temperatura: DeepSeek e Gemini; semente: DeepSeek, Gemini e GPT). Claude Haiku 5.5 e GPT-6 Luna não aceitam temperatura e usam o padrão do fornecedor.
- **Prompts:** `experimento/llm/prompts/` (sistema, L e H, em inglês, com esquemas JSON). O hash SHA-256 de cada *prompt* enviado fica no registro de cada chamada.
- **Pré-processamento** (`experimento/llm/preprocessar.py`): remove comentários preservando a numeração das linhas; no OWASP, troca o nome do caso, as rotas que contêm a categoria, os pacotes `org.owasp.benchmark` e os termos que sinalizam o rótulo (`safe`, `Insecure`, `cmdi`, `benchmark`). Mantém `org.owasp.esapi`, biblioteca real usada pelo código.
- **Condição L:** 220 casos do OWASP e 40 unidades Spring, 3 repetições. Acerto: algum achado com CWE do conjunto aceito da categoria.
- **Condição H:** a ferramenta de maior revocação na condição S de cada corpus: CodeQL `security-extended` no OWASP (TPR 1,000 na amostra) e SpotBugs + FindSecBugs no Spring (TPR 0,50). Todos os alertas da ferramenta no arquivo vão numa só chamada, e o LLM classifica cada um. A unidade é marcada se algum alerta mantido tiver CWE do conjunto aceito; unidade sem alerta da ferramenta fica sem marcação, sem chamada ao LLM. 3 repetições.
- **Respostas inválidas** (fora do esquema ou cortadas pelo limite): contam como "nenhum achado" e são reportadas por modelo.
- **Decisão por unidade:** maioria das 3 repetições (usada no teste de McNemar); também se reportam as métricas de cada repetição e a concordância entre elas.
- **Custo:** campo `usage.cost` devolvido pela API em cada chamada; teto por execução no próprio executor e limite de US$ 20 na chave.

## Validação executável do corpus (22/11/2026)
- **Testes de integração dos 40 casos Spring.** `corpus_spring/app-a` e `app-b` ganharam `src/test/` com `CorpusTest`: sobe a aplicação real e tenta explorar a falha de cada par; exige explorável no gêmeo vulnerável e bloqueado no corrigido. Resultado: 40/40 conforme o gabarito. Agregação em `scripts/validar_corpus_spring.py` → `resultados/validacao_corpus_spring.csv`. Só adiciona testes e dependências de teste; `src/main/` intacto. O artigo passou a relatar essa validação e seus limites nas Ameaças à Validade.

## Enxugamento do artigo SBC (23/11/2026)
- **Origem:** um professor mencionou limite de 27 páginas; o orientador confirmou que não há limite. O artigo tinha 33 páginas e ficou com 28, sem mudar nenhum resultado nem número.
- **Apêndice de *prompts* retirado por decisão do autor:** os *prompts* e esquemas ficam no repositório público (`experimento/llm/prompts/`), e o artigo remete a eles na Metodologia e nas ameaças à validade. Saíram também a cópia em `SBC_Conferences_Papers_template_URI/prompts/` e `scripts/sincronizar_sbc.py`, que só serviam ao apêndice.
- **Referências periféricas retiradas:** li2020mapping (matriz Checkmarx), sheng2024lprotector (C/C++) e ji2023selfreflection (QA médico). Com isso, a conferência do Sheng na CAPES deixou de ser necessária.
- **Repetições retiradas:** parágrafo de Alshammare sobre usabilidade, aberturas de seção, subseção Síntese da Discussão, coluna de licenças da tabela de ferramentas (o parágrafo de licenças foi mantido) e trechos repetidos entre Metodologia, Resultados, Discussão e Conclusão.
- **Mantidos após revisão:** tabela de sensibilidade, detalhe do SonarQube em injeção de SQL (regra S2077), ressalva da Conclusão sobre a inspeção de alucinações, ressalva sobre achados fora da categoria, detalhe da regra `SPRING_ENDPOINT`, viés da análise por arquivo e parágrafo de licenças.

## Inspeção manual das justificativas dos LLMs (23/11/2026, posterior às execuções)
- **Motivo:** a inspeção manual prevista para medir alucinações ainda não havia sido feita. A regra de acerto só olha a decisão e a CWE, então um acerto pode ter justificativa errada.
- **Amostra:** 40 achados da condição L (respostas válidas, OWASP e Spring), 10 por modelo, 5 do grupo "acerto" (CWE aceita em unidade vulnerável) e 5 dos "demais"; semente 20261123, sorteio por `scripts/gerar_ficha_justificativas.py`.
- **Perguntas:** (1) cita elemento inexistente no código; (2) a linha corresponde ao trecho descrito; (3) a descrição do código está correta, parcialmente correta ou incorreta; (4) o problema apontado existe no arquivo.
- **Cegamento:** a ficha não mostra o modelo, o rótulo nem o grupo; ficam em `chave_amostra.csv`, lida só pela apuração. O avaliador é o próprio autor, sem segundo avaliador.
- **Apuração:** `scripts/apurar_ficha_justificativas.py`, proporções com IC de 95% de Wilson no total, por grupo e por modelo (descritivo).
- **Resultado (24/11/2026, `resultados/inspecao_justificativas.csv`):** nenhum dos 40 achados citou elemento inexistente (IC95% 0–9%) e a linha correspondeu ao trecho em todos; descrição correta em 30, parcialmente correta em 9 (6 supõem que o valor de um método de outro arquivo vem do usuário; 3 exageram o alcance) e incorreta em 1 (GPT). Nos 20 acertos: 18 corretas, 2 parciais, 0 incorretas. Fora da categoria: 7 de 13 apontam problemas existentes. Cinco dos sete alarmes falsos com CWE da categoria vêm de *decoys* em que `SeparateClassRequest.getTheValue()` (outro arquivo) devolve a constante "bar" (conferido no código do Benchmark). No item 33, o *decoy* de aleatoriedade fraca usa `SecureRandom`, mas o *token* tem só 99 valores (`nextInt(99)`); o achado do modelo procede. Texto do artigo atualizado na Fundamentação, nos Resultados (Seção 5.2), nas ameaças, na Discussão e na Conclusão.
