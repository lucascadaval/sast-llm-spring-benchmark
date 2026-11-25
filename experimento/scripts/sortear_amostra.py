#!/usr/bin/env python3
"""Sorteia a amostra estratificada do OWASP Benchmark usada nas condições com LLM.

Estratos: categoria do Benchmark x rótulo (vulnerável / decoy). São sorteados N casos
de cada estrato, com semente fixa, o que dá 11 categorias x 2 rótulos x N casos.

Uso: python3 sortear_amostra.py expectedresults-1.2.csv amostra_owasp.csv
"""
import csv, random, sys

SEMENTE = 20261103  # data de fixação do protocolo (03/11/2026)
N_POR_ESTRATO = 10


def main(gabarito, saida):
    estratos = {}
    with open(gabarito, encoding="utf-8") as f:
        for linha in f:
            if linha.startswith("#"):
                continue
            teste, categoria, vulneravel, cwe = [c.strip() for c in linha.split(",")[:4]]
            estratos.setdefault((categoria, vulneravel), []).append((teste, categoria, vulneravel, cwe))

    rng = random.Random(SEMENTE)
    amostra = []
    for chave in sorted(estratos):
        casos = sorted(estratos[chave])
        amostra.extend(rng.sample(casos, N_POR_ESTRATO))

    with open(saida, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["teste", "categoria", "vulneravel", "cwe"])
        w.writerows(sorted(amostra))
    print(f"{len(amostra)} casos em {len(estratos)} estratos; semente {SEMENTE}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
