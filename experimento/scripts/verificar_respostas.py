#!/usr/bin/env python3
"""Verificação automática das respostas válidas dos LLMs (Metodologia, "Ameaças à validade").

Condição L: para cada achado, verifica se a CWE existe no catálogo da MITRE v5.0, se é uma fraqueza
(e não uma categoria ou visão), se está depreciada e se a linha citada existe no arquivo analisado.
Condição H: verifica se cada resposta classifica todos os alertas recebidos, sem ids inexistentes ou
repetidos (alerta não classificado conta como descartado em pontuar_llm.py).
Usa o último registro de cada chamada, como pontuar_llm.py. Não detecta justificativas incorretas
sobre código existente.

Uso (a partir de experimento/): python3 -I scripts/verificar_respostas.py resultados
"""
import csv, glob, json, os, re, sys

CATALOGO = "ferramentas/cwe/cwec_v5.0.xml"


def ultimos(caminho):
    ult = {}
    for linha in open(caminho, encoding="utf-8"):
        r = json.loads(linha)
        ult[(r["corpus"], r["unidade"], r["repeticao"])] = r
    return ult


def n_linhas(corpus, unidade):
    if corpus == "owasp":
        arq = glob.glob(f"BenchmarkJava/src/main/java/**/{unidade}.java", recursive=True)[0]
    else:
        app, rel = unidade.split(":", 1)
        arq = f"corpus_spring/app-{app.lower()}/{rel}"
    return open(arq, encoding="utf-8").read().count("\n") + 1


def main(pasta):
    xml = open(CATALOGO, encoding="utf-8").read()
    todos = {int(i) for i in re.findall(r'<(?:Weakness|Category|View) ID="(\d+)"', xml)}
    fraquezas = {int(i) for i in re.findall(r'<Weakness ID="(\d+)"', xml)}
    depreciadas = {int(i) for i in re.findall(r'<Weakness ID="(\d+)"[^>]*Status="Deprecated"', xml)}
    linhas_cache, saida = {}, []
    for pasta_modelo in sorted(glob.glob("saidas_brutas/llm/*/")):
        modelo = os.path.basename(pasta_modelo.rstrip("/")).replace("__", "/")
        lin = {"modelo": modelo, "achados_L": 0, "cwe_inexistente": 0, "cwe_nao_fraqueza": 0,
               "cwe_depreciada": 0, "linha_fora_do_arquivo": 0,
               "respostas_H": 0, "alertas_nao_classificados": 0, "ids_inexistentes": 0, "ids_repetidos": 0}
        for chave, r in ultimos(os.path.join(pasta_modelo, "L.jsonl")).items():
            if not r.get("resposta"):
                continue
            n = linhas_cache.setdefault(chave[:2], n_linhas(*chave[:2]))
            for f in r["resposta"]["findings"]:
                lin["achados_L"] += 1
                lin["cwe_inexistente"] += f["cwe"] not in todos
                lin["cwe_nao_fraqueza"] += f["cwe"] in todos and f["cwe"] not in fraquezas
                lin["cwe_depreciada"] += f["cwe"] in depreciadas
                lin["linha_fora_do_arquivo"] += not 1 <= f["line"] <= n
        for r in ultimos(os.path.join(pasta_modelo, "H.jsonl")).values():
            if not r.get("resposta"):
                continue
            lin["respostas_H"] += 1
            esperados = set(range(1, len(r["alertas"]) + 1))
            ids = [a["id"] for a in r["resposta"]["alerts"]]
            lin["alertas_nao_classificados"] += len(esperados - set(ids))
            lin["ids_inexistentes"] += len(set(ids) - esperados)
            lin["ids_repetidos"] += len(ids) - len(set(ids))
        saida.append(lin)
        print(lin)
    with open(os.path.join(pasta, "llm_verificacao.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(saida[0]))
        w.writeheader()
        w.writerows(saida)


if __name__ == "__main__":
    main(sys.argv[1])
