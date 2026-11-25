#!/usr/bin/env python3
"""Agrega a validação executável do conjunto Spring Boot (análise posterior ao protocolo).

Os testes de integração em `corpus_spring/app-a` e `corpus_spring/app-b` sobem cada aplicação e
tentam explorar a falha de cada unidade. Cada aplicação grava um CSV (`testes_corpus_A.csv`,
`testes_corpus_B.csv`) com, para cada par, se a falha era esperada (unidade vulnerável) e se a sonda
conseguiu explorá-la. Este script reúne os dois arquivos, confere que toda unidade vulnerável foi
explorável e toda corrigida foi bloqueada, e grava `resultados/validacao_corpus_spring.csv`.

Como gerar os CSVs (a partir de experimento/corpus_spring/):
    (cd app-a && mvn -o test) && (cd app-b && mvn -o test)

Uso (a partir de experimento/):
    python3 -I scripts/validar_corpus_spring.py
"""
import csv
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ler(app):
    caminho = os.path.join(RAIZ, "corpus_spring", f"testes_corpus_{app}.csv")
    if not os.path.exists(caminho):
        sys.exit(f"Falta {caminho}. Rode `mvn -o test` em corpus_spring/app-{app.lower()} antes.")
    with open(caminho, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def main():
    linhas = ler("A") + ler("B")
    linhas.sort(key=lambda r: (r["par"], r["aplicacao"]))
    destino = os.path.join(RAIZ, "resultados", "validacao_corpus_spring.csv")
    os.makedirs(os.path.dirname(destino), exist_ok=True)
    with open(destino, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["par", "aplicacao", "esperado_vulneravel", "exploravel", "coerente"])
        w.writeheader()
        incoerentes = 0
        for r in linhas:
            coerente = r["esperado_vulneravel"] == r["exploravel"]
            incoerentes += not coerente
            w.writerow({**r, "coerente": str(coerente).lower()})

    vuln = sum(r["esperado_vulneravel"] == "true" for r in linhas)
    exploradas = sum(r["esperado_vulneravel"] == "true" and r["exploravel"] == "true" for r in linhas)
    corrig = sum(r["esperado_vulneravel"] == "false" for r in linhas)
    bloqueadas = sum(r["esperado_vulneravel"] == "false" and r["exploravel"] == "false" for r in linhas)
    print(f"Unidades avaliadas: {len(linhas)} (esperadas vulneráveis: {vuln}, corrigidas: {corrig})")
    print(f"Vulneráveis exploradas pela sonda: {exploradas}/{vuln}")
    print(f"Corrigidas que bloquearam a sonda: {bloqueadas}/{corrig}")
    print(f"Incoerências com o gabarito: {incoerentes}")
    print(f"Gravado em {os.path.relpath(destino, RAIZ)}")
    sys.exit(1 if incoerentes else 0)


if __name__ == "__main__":
    main()
