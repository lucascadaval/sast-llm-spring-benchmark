# SAST, LLMs e triagem híbrida na detecção de vulnerabilidades em Java e Spring Boot

Dados, código e artigo do Trabalho de Conclusão de Curso de Lucas de Freitas Cadaval (Ciência da Computação,
URI Santiago, 2026), orientado por Gustavo Girardon dos Reis.

O trabalho compara, sob o mesmo protocolo, quatro ferramentas SAST gratuitas (CodeQL, SpotBugs com
FindSecurityBugs, Semgrep CE e SonarQube Community Build), quatro LLMs de baixo custo usados como auditores
(Claude Haiku 5.5, GPT-6 Luna, Gemini 3.5 Flash-Lite e DeepSeek V4.1 Flash) e uma abordagem híbrida em que o LLM
faz a triagem dos alertas do SAST, em uma amostra de 220 casos do OWASP Benchmark v1.2 e em um conjunto de
40 unidades Spring Boot construído no trabalho.

## Estrutura

| Pasta ou arquivo | Conteúdo |
|---|---|
| `artigo/` | Artigo no modelo da SBC (`sbc-template.tex`), com as tabelas geradas por *script* e o PDF |
| `PROTOCOLO.md` | Registro datado das decisões do protocolo, fixadas antes das execuções |
| `experimento/amostra_owasp.csv` | Amostra estratificada de 220 casos do OWASP Benchmark (semente 20261103) |
| `experimento/cwes_aceitas_owasp.csv` | CWEs aceitas por categoria, derivadas do catálogo CWE 5.0 |
| `experimento/corpus_spring/` | Conjunto Spring Boot: pares vulnerável/corrigido, código comum, gabarito e CWEs aceitas |
| `experimento/corpus_spring/app-*/src/test/` | Testes de integração que validam o gabarito: cada par é explorado na aplicação real (explorável no gêmeo vulnerável, bloqueado no corrigido) |
| `experimento/inspecao_justificativas/` | Inspeção manual de uma amostra de 40 justificativas dos LLMs (condição L): ficha, chave da amostra e, depois de preenchida, `resultados/inspecao_justificativas.csv` |
| `experimento/llm/` | Execução dos LLMs (OpenRouter), pré-processamento, *prompts* e pontuação |
| `experimento/scripts/` | Execução das ferramentas, pontuação, estatística, tabelas e análises complementares |
| `experimento/saidas_brutas/` | Relatórios brutos das ferramentas no conjunto Spring e todas as respostas dos LLMs (JSONL) |
| `experimento/pontuacao/` | Relatórios brutos das ferramentas no OWASP Benchmark e *scorecards* oficiais |
| `experimento/resultados/` | Métricas, decisões caso a caso, estatística, custos e análises de sensibilidade (CSV) |
| `experimento/revisao_literatura/` | Busca de literatura: consultas, respostas brutas das bases e triagem |
| `experimento/ferramentas/listas/` | Cópias das listas de referência (OWASP Top 10:2025, CWE Top 25 de 2025) e das licenças das ferramentas |
| `experimento/logs/` | Registros de execução e `versoes.txt`, com versões, *digests* e *hashes* |
| `experimento/patches/` | Única alteração feita no OWASP Benchmark (parâmetro da API do SonarQube 26.10) |

## O que não está incluído

- **OWASP Benchmark** (código dos casos): clonar `https://github.com/OWASP-Benchmark/BenchmarkJava` em
  `experimento/BenchmarkJava`, no commit `8b67a88d73b2594570fc21150705283de884620b`, e aplicar o patch de
  `experimento/patches/`.
- **Ferramentas SAST**: baixar as versões de `experimento/logs/versoes.txt`. O CodeQL é distribuído sob os
  termos próprios do GitHub (uso permitido em pesquisa acadêmica), e as regras do Semgrep, sob a Semgrep Rules
  License, que não permite redistribuí-las; por isso nenhuma das duas está aqui.
- **Catálogo CWE 5.0**: `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` (o *hash* da versão usada está em
  `versoes.txt`), salvo em `experimento/ferramentas/cwe/cwec_v5.0.xml`.
- **Chave da API do OpenRouter**: só é necessária para executar os LLMs de novo (ver abaixo).

## Requisitos

JDK 21, Maven 3, Docker, Python 3.9 ou superior (só biblioteca padrão) e, para o artigo, LaTeX com pdfLaTeX e
BibTeX. Todos os comandos abaixo partem da pasta `experimento/`.

## Como reproduzir

Os resultados podem ser recalculados a partir dos dados brutos incluídos, sem executar ferramentas nem LLMs
(passos 4 a 7). Os passos 1 a 3 refazem as execuções. A amostra e as CWEs aceitas foram geradas por
`scripts/sortear_amostra.py` e `scripts/derivar_cwes_aceitas.py`.

1. **Ferramentas SAST no OWASP Benchmark.** SpotBugs com FindSecurityBugs e Semgrep pelos *scripts* do próprio
   Benchmark (`BenchmarkJava/scripts/runFindSecBugs.sh` e `runSemgrep.sh`); CodeQL por
   `scripts/executar_codeql_owasp.sh`; SonarQube por `scripts/runSonarQube_tcc.sh`. Pontuação oficial com
   `BenchmarkJava/createScorecards.sh` e métricas com
   `python3 -I scripts/metricas.py pontuacao/scorecard amostra_owasp.csv resultados`.
2. **Ferramentas SAST no conjunto Spring.** `python3 -I scripts/montar_corpus_spring.py corpus_spring`, depois
   `bash scripts/executar_sast_spring.sh` e `bash scripts/runSonarQube_spring.sh`; pontuação com
   `python3 -I scripts/pontuar_spring.py corpus_spring saidas_brutas/spring resultados`.
3. **LLMs** (tem custo). Criar `.env` na raiz com `OPENROUTER_API_KEY=...` e executar, para cada modelo e
   condição, `python3 -I llm/executar_llm.py --modelo <modelo> --condicao <L|H> --teto-usd <valor>`. Os
   parâmetros, os provedores fixados e os *prompts* estão em `llm/executar_llm.py` e `llm/prompts/`. As
   respostas variam entre execuções, mesmo com os mesmos parâmetros.
4. **Pontuação dos LLMs:** `python3 -I llm/pontuar_llm.py resultados`.
5. **Estatística:** `python3 -I scripts/estatistica.py resultados` (McNemar exato com Holm e IC por *bootstrap*).
6. **Análises complementares:** `scripts/sensibilidade_regra.py`, `scripts/verificar_respostas.py`,
   `scripts/mapear_cobertura.py` e `scripts/alarmes_qualquer_achado.py`, todas com `resultados` como argumento.
7. **Validação do gabarito Spring:** `(cd corpus_spring/app-a && mvn -o test) && (cd corpus_spring/app-b && mvn -o test)`,
   depois `python3 -I scripts/validar_corpus_spring.py` (confere que todo gêmeo vulnerável é explorável e todo corrigido
   bloqueia a mesma sonda; grava `resultados/validacao_corpus_spring.csv`). Requer Java 21+ e Maven; as dependências de
   teste são baixadas do Maven Central na primeira execução.
8. **Inspeção das justificativas** (análise posterior ao protocolo): `python3 -I scripts/gerar_ficha_justificativas.py`
   gera a ficha (requer o OWASP Benchmark clonado); depois de preenchida, `python3 -I scripts/apurar_ficha_justificativas.py`.
9. **Tabelas e artigo:** `python3 -I scripts/gerar_tabelas.py resultados ../artigo/tabelas sbc`; depois, em
   `artigo/`, `pdflatex sbc-template && bibtex sbc-template && pdflatex sbc-template && pdflatex sbc-template`.

## Licença

- **Código** (`experimento/scripts/`, `experimento/llm/` e o código do conjunto Spring em
  `experimento/corpus_spring/`): licença MIT, no arquivo `LICENSE`.
- **Dados, resultados e textos** (gabaritos, amostra, respostas dos LLMs, relatórios das ferramentas no conjunto
  Spring, resultados, registros, busca de literatura, `PROTOCOLO.md` e o artigo em `artigo/`): Creative Commons
  Atribuição 4.0 Internacional (CC BY 4.0), no arquivo `LICENSE-DADOS.md`.

Ficam fora dessas licenças, com as licenças de origem: os arquivos derivados do OWASP Benchmark (gabarito
`expectedresults-1.2.csv`, relatórios das ferramentas no Benchmark e *scorecards*), que seguem a GPL-2.0 do
projeto; as cópias das páginas do OWASP Top 10:2025 (CC BY 3.0) e da lista CWE Top 25 de 2025 (termos de uso da
MITRE), em `experimento/ferramentas/listas/`; e os textos de licença das ferramentas, em
`experimento/ferramentas/listas/licencas/`, que pertencem aos respectivos autores.

## Como citar

Cadaval, L. F. (2026). *Detecção de vulnerabilidades em APIs Java Spring Boot: uma análise comparativa entre
ferramentas SAST e LLMs*. Trabalho de Conclusão de Curso (Ciência da Computação), Universidade Regional Integrada
do Alto Uruguai e Missões (URI), Santiago, RS. <https://github.com/lucascadaval/sast-llm-spring-benchmark>
