#!/usr/bin/env bash
# Executa Semgrep, SpotBugs + FindSecBugs e CodeQL nas duas aplicações do conjunto Spring Boot.
# Reproduz os comandos executados em 04/11/2026 (saídas em logs/spring_*.log). O SonarQube é executado
# separadamente por scripts/runSonarQube_spring.sh.
# Requisitos: JDK 21 em JAVA_HOME; Maven; Docker; pacote do CodeQL 2.27.4 (variável CODEQL); o plugin
# FindSecBugs 1.14.0 no repositório Maven local; BenchmarkJava clonado (usa o filtro de inclusão dele);
# aplicações montadas antes com: python3 scripts/montar_corpus_spring.py corpus_spring
# Uso (a partir de experimento/): CODEQL=/caminho/codeql/codeql bash scripts/executar_sast_spring.sh
set -uo pipefail
E="$(pwd)"
O="$E/saidas_brutas/spring"
Q="${CODEQL:-$HOME/tcc-ferramentas/codeql/codeql}"
FSB="${FSB_JAR:-$HOME/.m2/repository/com/h3xstream/findsecbugs/findsecbugs-plugin/1.14.0/findsecbugs-plugin-1.14.0.jar}"
INC="$E/BenchmarkJava/src/main/resources/findbugs-security-include.xml"
SEMGREP_IMG="semgrep/semgrep@sha256:451b3d875c00dac7ed5db5293e584a07de11449a409c10b3c2d2652f429630b6"
mkdir -p "$O"
for app in app-a app-b; do
  cd "$E/corpus_spring/$app"
  docker run --rm -v "$PWD:/src" "$SEMGREP_IMG" semgrep --config p/security-audit -q --sarif -o /src/semgrep.sarif . \
    > "$E/logs/spring_semgrep_$app.log" 2>&1
  echo "semgrep $app: código $?"; mv semgrep.sarif "$O/semgrep_$app.sarif"
  mvn -B -q compile com.github.spotbugs:spotbugs-maven-plugin:4.10.5.0:spotbugs -Dspotbugs.effort=Max -Dspotbugs.threshold=Low \
    -Dspotbugs.includeFilterFile="$INC" -Dspotbugs.pluginList="$FSB" -Dspotbugs.xmlOutput=true \
    > "$E/logs/spring_findsecbugs_$app.log" 2>&1
  echo "findsecbugs $app: código $?"; cp target/spotbugsXml.xml "$O/findsecbugs_$app.xml"
  DB="${CODEQL_DB_BASE:-$HOME/tcc-ferramentas}/db-spring-$app"
  "$Q" database create "$DB" --overwrite --language=java --source-root="$E/corpus_spring/$app" \
    --command="mvn -B -q clean compile -DskipTests" > "$E/logs/spring_codeql_db_$app.log" 2>&1
  echo "codeql db $app: código $?"
  for suite in java-code-scanning java-security-extended; do
    "$Q" database analyze "$DB" codeql/java-queries:codeql-suites/$suite.qls --format=sarif-latest \
      --output="$O/codeql_${suite}_$app.sarif" --threads=0 > "$E/logs/spring_codeql_${suite}_$app.log" 2>&1
    echo "codeql $suite $app: código $?"
  done
done
