#!/usr/bin/env python3
"""Mapeia as CWEs avaliadas no experimento para o OWASP Top 10:2025 e o CWE Top 25 de 2025
(Metodologia, "Métricas de Avaliação", item Cobertura).

Fontes, versionadas em ferramentas/listas/:
  - owasp_top10_2025/A*.html: páginas oficiais de cada categoria (top10.owasp.org/2025/), seção
    "List of Mapped CWEs"; a contagem extraída é conferida com o número "CWEs Mapped" da própria página;
  - cwe_top25/top25_2025.html: lista oficial de 2025 (cwe.mitre.org), conferida com a visão 1435 do
    catálogo CWE v5.0 (ferramentas/cwe/cwec_v5.0.xml).
A correspondência é pelo identificador exato da CWE, sem relação hierárquica.

Uso (a partir de experimento/): python3 -I scripts/mapear_cobertura.py resultados
"""
import csv, glob, html, os, re, sys

LISTAS = "ferramentas/listas"
CATALOGO = "ferramentas/cwe/cwec_v5.0.xml"


def texto(caminho):
    t = open(caminho, encoding="utf-8", errors="replace").read()
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t)))


def owasp_top10():
    mapa = {}
    for arq in sorted(glob.glob(os.path.join(LISTAS, "owasp_top10_2025", "A*_2025-*.html"))):
        cat = os.path.basename(arq)[:3]
        nome = os.path.basename(arq)[9:-5].replace("_", " ")
        txt = texto(arq)
        declarado = int(re.search(r"CWEs Mapped.*?Total CVEs\s+(\d+)", txt).group(1))
        secao = txt[txt.rfind("List of Mapped CWEs"):]
        cwes = list(dict.fromkeys(int(c) for c in re.findall(r"CWE-(\d+)", secao)))
        assert len(cwes) == declarado, (cat, len(cwes), declarado)
        for c in cwes:
            mapa.setdefault(c, []).append(f"{cat}:2025 {nome}")
    assert len({os.path.basename(a)[:3] for a in glob.glob(os.path.join(LISTAS, "owasp_top10_2025", "A*.html"))}) == 10
    return mapa


def cwe_top25():
    txt = texto(os.path.join(LISTAS, "cwe_top25", "top25_2025.html"))
    corpo = txt[txt.find("Rank ID Name Score"):]
    ranking = {}
    for pos, cwe in re.findall(r"(?:^|\s)(\d{1,2}) CWE-(\d+) ", corpo):
        if int(pos) <= 25 and int(cwe) not in ranking and int(pos) == len(ranking) + 1:
            ranking[int(cwe)] = int(pos)
    xml = open(CATALOGO, encoding="utf-8").read()
    visao = re.search(r'<View ID="1435".*?</View>', xml, re.S).group(0)
    membros = {int(c) for c in re.findall(r'<Has_Member CWE_ID="(\d+)" View_ID="1435"/>', visao)}
    assert len(ranking) == 25 and set(ranking) == membros, "lista do site difere da visão 1435 do catálogo"
    return ranking


def nomes_catalogo(ids):
    xml = open(CATALOGO, encoding="utf-8").read()
    return {i: re.search(rf'<Weakness ID="{i}" Name="([^"]*)"', xml).group(1) for i in ids}


def main(pasta):
    owasp = {}
    for l in csv.DictReader(open("amostra_owasp.csv", encoding="utf-8")):
        owasp.setdefault(int(l["cwe"]), l["categoria"])
    spring = {int(l["cwe"]) for l in csv.DictReader(open("corpus_spring/gabarito_spring.csv", encoding="utf-8"))}
    top10, top25 = owasp_top10(), cwe_top25()
    ids = sorted(set(owasp) | spring)
    nomes = nomes_catalogo(ids)
    linhas = []
    for c in ids:
        conj = "+".join(x for x, ok in (("OWASP", c in owasp), ("Spring", c in spring)) if ok)
        linhas.append({"cwe": c, "nome": nomes[c], "conjunto": conj, "categoria_owasp_benchmark": owasp.get(c, ""),
                       "owasp_top10_2025": "; ".join(top10.get(c, [])), "cwe_top25_2025_posicao": top25.get(c, "")})
    with open(os.path.join(pasta, "cobertura_listas.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)
    for l in linhas:
        print(l)
    print("Top 25 cobertas:", sum(1 for l in linhas if l["cwe_top25_2025_posicao"] != ""), "de 25")
    print("Categorias do Top 10 cobertas:", sorted({x[:3] for l in linhas for x in l["owasp_top10_2025"].split("; ") if x}))


if __name__ == "__main__":
    main(sys.argv[1])
