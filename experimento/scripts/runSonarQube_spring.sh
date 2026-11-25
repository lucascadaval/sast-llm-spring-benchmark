#!/usr/bin/env bash
# Executa o SonarQube Community Build nas duas aplicações do corpus Spring e exporta os achados de segurança.
# Mesma imagem (por digest) e mesmo procedimento de configuração de runSonarQube_tcc.sh, que segue o script
# oficial do OWASP Benchmark. As credenciais são de um contêiner local descartável.
# Exporta, por aplicação, as issues do tipo VULNERABILITY, os hotspots e as CWEs de cada regra
# (campo securityStandards da API), em saidas_brutas/spring/sonarqube_<app>.json.
#
# Antes, em cada aplicação: mvn compile dependency:copy-dependencies (bibliotecas para a análise semântica).
# Uso (a partir de experimento/): bash scripts/runSonarQube_spring.sh

set -euo pipefail

sonar_image="sonarqube@sha256:f95aaa9016dd4e92c7d70691167a6d96dbb5d8acffd61eba1cb4335d364a7840"
scanner_image="sonarsource/sonar-scanner-cli@sha256:38207bba3d98c8ce6f6c051ea2b9f05a24480da78c9ee5945ceafc3d9de02b88"
container_name="sonarqube-spring"
sonar_host="http://localhost:9877"
sonar_docker_host="http://host.docker.internal:9877"
sonar_user="admin"
sonar_password="P4ssword!!!!"
saida="$(pwd)/saidas_brutas/spring"

docker run --rm -d --name "$container_name" -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 9877:9000 "$sonar_image"
trap 'docker stop "$container_name" > /dev/null' EXIT

until [[ "$(curl --silent "$sonar_host/api/system/status" | jq -r '.status' 2>/dev/null)" == "UP" ]]; do
  sleep 3
done

curl "$sonar_host/api/users/change_password" --silent -u "$sonar_user:admin" -X POST \
  --data-raw "login=$sonar_user&password=$sonar_password&previousPassword=admin" -o /dev/null
sonar_token=$(curl "$sonar_host/api/user_tokens/generate" --silent -u "$sonar_user:$sonar_password" -X POST \
  --data-raw "name=spring" | jq -r '.token')

for app in app-a app-b; do
  projeto="spring-$app"
  curl "$sonar_host/api/projects/create" --silent -u "$sonar_user:$sonar_password" -X POST \
    --data-raw "project=$projeto&name=$projeto" -o /dev/null
  inicio=$(date +%s)
  docker run --rm -v "$(pwd)/corpus_spring/$app":/app -w /app "$scanner_image" \
    -Dsonar.projectBaseDir=/app \
    -Dsonar.projectKey="$projeto" \
    -Dsonar.host.url="$sonar_docker_host" \
    -Dsonar.token="$sonar_token" \
    -Dsonar.sources=src/main/java \
    -Dsonar.java.binaries=target/classes \
    -Dsonar.java.libraries="target/dependency/*.jar" \
    -Dsonar.scm.disabled=true
  until [[ "$(curl --silent -u "$sonar_token:" "$sonar_host/api/ce/component?component=$projeto" | jq -r '.current.status')" =~ ^(SUCCESS|FAILED|CANCELED)$ ]]; do
    sleep 3
  done
  status=$(curl --silent -u "$sonar_token:" "$sonar_host/api/ce/component?component=$projeto" | jq -r '.current.status')
  echo "$app: tarefa $status em $(( $(date +%s) - inicio ))s"
  [[ "$status" == "SUCCESS" ]] || exit 1

  issues=$(curl --silent -u "$sonar_token:" "$sonar_host/api/issues/search?componentKeys=$projeto&types=VULNERABILITY&ps=500")
  hotspots=$(curl --silent -u "$sonar_token:" "$sonar_host/api/hotspots/search?project=$projeto&ps=500")
  regras=$(jq -r '[.issues[].rule, .hotspots[].ruleKey] | unique | join(",")' <<< "{\"issues\": $(jq '.issues' <<< "$issues"), \"hotspots\": $(jq '.hotspots' <<< "$hotspots")}")
  cwes='{}'
  for regra in ${regras//,/ }; do
    padroes=$(curl --silent -u "$sonar_token:" "$sonar_host/api/rules/show?key=$regra" | jq -c '.rule.securityStandards // []')
    cwes=$(jq -c --arg r "$regra" --argjson p "$padroes" '. + {($r): $p}' <<< "$cwes")
  done
  jq -n --argjson i "$issues" --argjson h "$hotspots" --argjson c "$cwes" \
    --arg v "$(curl --silent "$sonar_host/api/server/version")" \
    '{versao: $v, issues: $i.issues, hotspots: $h.hotspots, regras: $c}' > "$saida/sonarqube_$app.json"
done
