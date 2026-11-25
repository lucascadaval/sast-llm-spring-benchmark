#!/usr/bin/env bash
# Monta a cópia que vai para o repositório público (por padrão em ../sast-llm-spring-benchmark, fora do controle
# de versão deste repositório): só os arquivos versionados do experimento e do artigo, o protocolo, o README e
# as licenças.
# Não leva os PDFs de artigos de terceiros, as notas de trabalho, o pré-projeto, a chave da API (.env, que não
# é versionada) nem o histórico do Git deste repositório.
# Uso (a partir de experimento/): bash scripts/exportar_repositorio_publico.sh [pasta_de_destino]
set -euo pipefail
RAIZ="$(cd .. && pwd)"
DEST="${1:-$RAIZ/sast-llm-spring-benchmark}"
if [ -e "$DEST" ]; then echo "Já existe $DEST; apague-o antes de exportar de novo."; exit 1; fi
mkdir -p "$DEST/experimento" "$DEST/artigo"
cd "$RAIZ"
git ls-files -z experimento | while IFS= read -r -d '' f; do
  case "$f" in experimento/publicacao/*) continue ;; esac
  mkdir -p "$DEST/$(dirname "$f")"; cp -p "$f" "$DEST/$f"
done
git ls-files -z SBC_Conferences_Papers_template_URI | while IFS= read -r -d '' f; do
  case "$f" in *fig1.jpg|*fig2.jpg|*table.jpg) continue ;; esac
  rel="${f#SBC_Conferences_Papers_template_URI/}"
  mkdir -p "$DEST/artigo/$(dirname "$rel")"; cp -p "$f" "$DEST/artigo/$rel"
done
cp -p ESCOPO_FINAL.md "$DEST/PROTOCOLO.md"
cp -p experimento/publicacao/README.md "$DEST/README.md"
cp -p experimento/publicacao/LICENSE "$DEST/LICENSE"
cp -p experimento/publicacao/LICENSE-DADOS.md "$DEST/LICENSE-DADOS.md"
printf '.env\n*.aux\n*.log\n!experimento/logs/*.log\n*.bbl\n*.blg\n*.out\n__pycache__/\nexperimento/BenchmarkJava/\nexperimento/ferramentas/*\n!experimento/ferramentas/listas/\nexperimento/corpus_spring/app-*/target/\nexperimento/corpus_spring/testes_corpus_*.csv\n.DS_Store\n' > "$DEST/.gitignore"
# Procura chaves do OpenRouter (prefixo seguido de 20 ou mais caracteres hexadecimais).
if grep -rIlE 'sk-or-v1-[0-9a-f]{20,}' "$DEST" >/dev/null 2>&1; then echo "ERRO: possível chave de API na exportação"; exit 1; fi
echo "Exportado para $DEST: $(find "$DEST" -type f | wc -l | tr -d ' ') arquivos, $(du -sh "$DEST" | cut -f1)"
