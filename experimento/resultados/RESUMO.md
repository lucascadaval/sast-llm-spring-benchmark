# Resultados das ferramentas SAST (condição S)

Gerado em 04/11/2026. Fontes: `metricas_agregadas.csv`, `metricas_por_categoria.csv` (OWASP) e
`spring_metricas.csv`, `spring_decisoes.csv`, `spring_alertas_nao_pontuados.csv` (corpus Spring).
Versões e desvios dos scripts oficiais: `../logs/versoes.txt`.

## OWASP Benchmark v1.2 (2.740 casos; pontuação pelo gerador oficial BenchmarkUtils)

| Ferramenta | TP | FP | FN | TN | TPR | FPR | J [IC 95%] | Escore oficial (J médio por categoria) | Precisão | F1 |
|---|---|---|---|---|---|---|---|---|---|---|
| CodeQL security-extended | 1415 | 531 | 0 | 794 | 1,000 | 0,401 | 0,599 [0,578; 0,620] | 0,620 | 0,727 | 0,842 |
| CodeQL code-scanning | 1160 | 319 | 255 | 1006 | 0,820 | 0,241 | 0,579 [0,558; 0,601] | 0,558 | 0,784 | 0,802 |
| SpotBugs + FindSecBugs | 1375 | 640 | 40 | 685 | 0,972 | 0,483 | 0,489 [0,472; 0,506] | 0,438 | 0,682 | 0,802 |
| Semgrep CE | 1224 | 512 | 191 | 813 | 0,865 | 0,386 | 0,479 [0,453; 0,505] | 0,450 | 0,705 | 0,777 |
| SonarQube Community | 614 | 182 | 801 | 1143 | 0,434 | 0,137 | 0,297 [0,278; 0,315] | 0,222 | 0,771 | 0,555 |

O escore oficial confere com a página `pontuacao/scorecard/Scorecard_Home.html` para as cinco configurações.
SonarQube: nenhum alerta em cmdi, ldapi, pathtraver, securecookie, trustbound, xpathi e xss; em sqli, J = −0,02.

## Corpus Spring (40 unidades: 20 vulneráveis, 20 corrigidas)

| Ferramenta | TP | FP | FN | TN | TPR | FPR | J | Pares distinguidos (de 20) | Alertas emitidos |
|---|---|---|---|---|---|---|---|---|---|
| CodeQL (as duas suítes; resultados idênticos) | 8 | 2 | 12 | 18 | 0,40 | 0,10 | 0,30 | 6 | 11 |
| SonarQube Community | 5 | 1 | 15 | 19 | 0,25 | 0,05 | 0,20 | 4 | 6 |
| SpotBugs + FindSecBugs | 10 | 7 | 10 | 13 | 0,50 | 0,35 | 0,15 | 3 | 67 |
| Semgrep CE | 2 | 1 | 18 | 19 | 0,10 | 0,05 | 0,05 | 1 | 4 |

"Par distinguido": alerta no gêmeo vulnerável e nenhum no corrigido.

### Observações para a Discussão (conferidas nas saídas brutas)
- Nenhuma ferramenta detectou as falhas de lógica de autorização (CWE-639 e CWE-862) nem a falta de verificação
  de JWT (CWE-347, jjwt 0.13).
- Correções não reconhecidas como saneamento (FP no gêmeo corrigido): `ObjectInputFilter` (502a; todas exceto o
  SonarQube), lista de *hosts* permitidos (918b; CodeQL e FindSecBugs), `@InitBinder` com `setAllowedFields`
  (915b; FindSecBugs e SonarQube), validação de caminho e nome gerado (22a e 22b; FindSecBugs), `HtmlUtils.htmlEscape`
  na escrita direta da resposta (79b; FindSecBugs) e lista de origens confiáveis (942b; FindSecBugs).
- O CodeQL não alertou no SSRF com `RestClient` (918a), mas alertou no `URL.openStream` (918b).
- Sensibilidade da regra de CWE: o Semgrep alertou no `XMLDecoder` vulnerável (502b) com a regra `xml-decoder`,
  etiquetada como CWE-611 (XXE). Pela regra pré-registrada não conta; se contasse, o Semgrep teria TP = 3.
- SonarQube: as CWEs das regras S5122 e S4684 não constam na tabela do BenchmarkUtils; foram lidas dos
  metadados do `sonar-java-plugin-8.44.0.48651` (`saidas_brutas/spring/sonarqube_regras_cwe.json`).

### Tempo de execução no corpus Spring (por aplicação, ~20 arquivos)
Semgrep 3 s; FindSecBugs 4–5 s (com compilação); CodeQL 12–15 s de base + 6–9 s por suíte; SonarQube 17–19 s
de análise no servidor (sem contar a subida do contêiner).
