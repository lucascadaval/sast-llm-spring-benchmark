#!/usr/bin/env bash
# Cópia do scripts/runSonarQube.sh oficial do OWASP Benchmark (commit 8b67a88), com a imagem
# fixada em sonarqube:community. As credenciais são as do script oficial, de um contêiner local
# descartável, e são exigidas pela classe SonarReport do próprio Benchmark.
# Alterações em 04/11/2026, após a 1ª execução falhar no git blame (clone parcial blob:none):
# - sonar.scm.disabled=true: o SCM só alimenta autoria/linhas novas, não a detecção de regras;
# - MANTER_SONAR=1 mantém o servidor no ar ao final, para extrair os resultados pela API;
# - o script aborta se o scanner falhar, e a espera pela tarefa aborta se o status for FAILED ou CANCELED (o original ficava em laço).

# this script will
# - create a sonarqube server using the default configuration
# - setup basic things (account, project, token)
# - start a scan (takes >= 1 hour on mac)
# - create a report file
# - shutdown sonarqube server

source scripts/requireCommand.sh

requireCommand curl
requireCommand docker
requireCommand jq

# Check for install/updates at https://github.com/SonarSource/sonarqube

container_name="sonarqube-benchmark"
sonar_external_port="9876"
sonar_internal_port="9000"
sonar_host="http://localhost:$sonar_external_port"
sonar_project="benchmark"
sonar_user="admin"
sonar_default_password="admin"
sonar_password="P4ssword!!!!"

docker pull sonarqube:community
docker pull sonarsource/sonar-scanner-cli

echo "Creating temporary SonarQube instance..."

# start local sonarqube
docker run --rm -d --name "$container_name" -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p "$sonar_external_port:$sonar_internal_port" sonarqube:community

echo "Waiting for SonarQube to start..."

while [[ "$(curl --connect-timeout 5 --max-time 5 --retry 60 --retry-delay 0 --retry-max-time 120 -s -o /dev/null -w '%{http_code}' "$sonar_host")" != "200" ]]; do
  echo -n "."
  sleep 3
done

echo ""
echo "Waiting for SonarQube to become ready..."

while [[ "$(curl --silent "$sonar_host/api/system/status" | jq -r '.status')" != "UP" ]]; do
  echo -n "."
  sleep 3
done

echo ""
echo "SonarQube ready. Setting up instance..."

# change default password
curl "$sonar_host/api/users/change_password" --silent -u "$sonar_user:$sonar_default_password" -X POST --data-raw "login=$sonar_user&password=$sonar_password&previousPassword=$sonar_default_password" -o /dev/null

# create project
curl "$sonar_host/api/projects/create" --silent -u "$sonar_user:$sonar_password" -X POST --data-raw "project=$sonar_project&name=$sonar_project" -o /dev/null

# create token
sonar_token=$(curl "$sonar_host/api/user_tokens/generate" --silent -u "$sonar_user:$sonar_password" -X POST --data-raw "name=$(date)" | jq -r '.token')

echo "Starting scan... (might take some time!)"

container_ip=$(docker inspect "$container_name" | jq -r '.[0].NetworkSettings.Networks.bridge.IPAddress' )
sonar_docker_host="http://$container_ip:$sonar_internal_port"

docker run --env SONAR_SCANNER_OPTS=-Xmx4g --rm -v ~/.m2:/root/.m2 -v "$(pwd)":/benchmark -w "/benchmark" sonarsource/sonar-scanner-cli \
  -Dsonar.projectBaseDir="/benchmark" \
  -Dsonar.java.binaries="target" \
  -Dsonar.projectKey="$sonar_project" \
  -Dsonar.host.url="$sonar_docker_host" \
  -Dsonar.token="$sonar_token" \
  -Dsonar.sources="src" \
  -Dsonar.scm.disabled=true \
  -Dsonar.exclusions="results/**,scorecard/**,scripts/**,tools/**,VMs/**,**/*.js" \
  || { echo "Scanner falhou"; docker stop "$container_name"; exit 1; }

echo "Waiting for SonarQube CE to finish task..."

while true; do
  ce_status="$(curl --silent -u "$sonar_token:" "$sonar_host/api/ce/component?component=$sonar_project" | jq -r '.current.status')"
  [[ "$ce_status" == "SUCCESS" ]] && break
  if [[ "$ce_status" == "FAILED" || "$ce_status" == "CANCELED" ]]; then
    echo "Tarefa do SonarQube terminou com status $ce_status"; docker stop "$container_name"; exit 1
  fi
  echo -n "."
  sleep 3
done

echo ""
echo "Generating report..."

mvn compile
mvn exec:java -Dexec.mainClass="org.owasp.benchmark.report.sonarqube.SonarReport"

if [[ -n "$MANTER_SONAR" ]]; then
  echo "MANTER_SONAR definido: servidor mantido em $sonar_host"; exit 0
fi

echo "Shutting down SonarQube..."

docker stop "$container_name"
