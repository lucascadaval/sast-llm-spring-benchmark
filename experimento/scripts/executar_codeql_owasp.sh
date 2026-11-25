#!/usr/bin/env bash
# Executa o CodeQL 2.27.4 no OWASP Benchmark v1.2 com os dois conjuntos de consultas avaliados.
# Reproduz os comandos executados em 04/11/2026 (saídas em logs/codeql_*.log).
# Requisitos: JDK 21 em JAVA_HOME; pacote do CodeQL 2.27.4 (variável CODEQL); BenchmarkJava clonado em
# experimento/BenchmarkJava no commit registrado em logs/versoes.txt.
# Uso (a partir de experimento/): CODEQL=/caminho/codeql/codeql bash scripts/executar_codeql_owasp.sh
set -uo pipefail
E="$(pwd)"
Q="${CODEQL:-$HOME/tcc-ferramentas/codeql/codeql}"
DB="${CODEQL_DB:-$HOME/tcc-ferramentas/db-benchmark}"
R="$E/BenchmarkJava/results_novos"
mkdir -p "$R"
cd "$E/BenchmarkJava"
inicio=$(date +%s)
"$Q" database create "$DB" --language=java --overwrite --source-root=. --command="mvn -B clean package -DskipTests" > "$E/logs/codeql_db.log" 2>&1
echo "base de dados: código $? em $(( $(date +%s) - inicio )) s"
for s in java-code-scanning java-security-extended; do
  inicio=$(date +%s)
  "$Q" database analyze "$DB" codeql/java-queries:codeql-suites/$s.qls --format=sarifv2.1.0 \
    --output="$R/Benchmark_1.2-codeql-v2.27.4-$s.sarif" -j0 > "$E/logs/codeql_$s.log" 2>&1
  echo "$s: código $? em $(( $(date +%s) - inicio )) s"
done
