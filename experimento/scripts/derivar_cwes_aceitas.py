#!/usr/bin/env python3
"""Deriva do catálogo oficial da MITRE (visão 1000) o conjunto de CWEs aceitas para cada categoria de um corpus.

Regra: aceita-se a CWE da categoria, as filhas diretas e os pais diretos, exceto
  - pais com abstração Pillar (genéricos demais);
  - qualquer CWE que seja, ela própria, outra categoria do mesmo corpus, ou ancestral de outra categoria
    (para que o alerta de uma categoria não conte como acerto em outra).

Uso: python3 derivar_cwes_aceitas.py cwec_vX.xml saida.csv owasp|spring
"""
import csv, sys
import xml.etree.ElementTree as ET

CORPORA = {
    "owasp": {"cmdi": 78, "crypto": 327, "hash": 328, "ldapi": 90, "pathtraver": 22, "securecookie": 614,
              "sqli": 89, "trustbound": 501, "weakrand": 330, "xpathi": 643, "xss": 79},
    "spring": {str(c): c for c in (89, 22, 79, 502, 918, 639, 862, 915, 942, 347)},
}


def ler_catalogo(caminho):
    raiz = ET.parse(caminho).getroot()
    ns = raiz.tag.split("}")[0] + "}"
    abstracao, pais, filhas = {}, {}, {}
    for w in raiz.iter(ns + "Weakness"):
        cwe = int(w.get("ID"))
        abstracao[cwe] = w.get("Abstraction")
        for r in w.iter(ns + "Related_Weakness"):
            if r.get("Nature") == "ChildOf" and r.get("View_ID") == "1000":
                p = int(r.get("CWE_ID"))
                pais.setdefault(cwe, set()).add(p)
                filhas.setdefault(p, set()).add(cwe)
    return raiz.get("Version"), abstracao, pais, filhas


def ancestrais(cwe, pais):
    vistos, pilha = set(), [cwe]
    while pilha:
        for p in pais.get(pilha.pop(), ()):
            if p not in vistos:
                vistos.add(p)
                pilha.append(p)
    return vistos


def main(catalogo, saida, corpus):
    versao, abstracao, pais, filhas = ler_catalogo(catalogo)
    categorias = CORPORA[corpus]
    linhas = []
    for nome, cwe in categorias.items():
        outras = {c for n, c in categorias.items() if n != nome}
        proibidas = outras | {a for c in outras for a in ancestrais(c, pais)}
        aceitas = {cwe} | (filhas.get(cwe, set()) - proibidas)
        aceitas |= {p for p in pais.get(cwe, set()) if abstracao.get(p) != "Pillar" and p not in proibidas}
        excluidas = (filhas.get(cwe, set()) | pais.get(cwe, set())) - aceitas
        linhas.append({"categoria": nome, "cwe": cwe, "aceitas": ";".join(map(str, sorted(aceitas))),
                       "excluidas": ";".join(map(str, sorted(excluidas))), "catalogo": f"CWE {versao}"})
    with open(saida, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)
    for l in linhas:
        print(f"{l['categoria']:12} aceitas={l['aceitas']:40} excluídas={l['excluidas']}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
