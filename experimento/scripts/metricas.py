#!/usr/bin/env python3
"""Calcula as métricas das ferramentas a partir dos CSVs por teste do scorecard oficial do OWASP Benchmark.

Entrada: a pasta scorecard/ gerada pelo BenchmarkUtils (um CSV "Benchmark_v1.2_Scorecard_for_*.csv"
por ferramenta) e a amostra estratificada (amostra_owasp.csv). Para cada ferramenta e para cada
conjunto (completo e amostra), grava:
  - metricas_agregadas.csv: TP, FP, FN, TN, TPR, FPR, J, precisão, F1, acurácia balanceada,
    com IC de 95% por bootstrap (10.000 reamostragens, estratificadas por categoria x rótulo) para J,
    e a média de J por categoria, que é o escore que o próprio scorecard do OWASP divulga;
  - metricas_por_categoria.csv: as mesmas contagens e taxas por categoria.

Uso: python3 metricas.py pontuacao/scorecard amostra_owasp.csv resultados
"""
import csv, glob, os, random, re, sys

SEMENTE = 20261103
N_BOOTSTRAP = 10000


def ler_scorecard(caminho):
    casos = {}
    with open(caminho, encoding="utf-8") as f:
        for linha in f:
            if linha.startswith("#") or not linha.strip():
                continue
            teste, categoria, cwe, real, detectado = [c.strip() for c in linha.split(",")[:5]]
            casos[teste] = (categoria, real == "true", detectado == "true")
    return casos


def nome_ferramenta(caminho):
    return re.sub(r"^Benchmark_v[\d.]+_Scorecard_for_|\.csv$", "", os.path.basename(caminho))


def contar(casos):
    tp = fp = fn = tn = 0
    for _, real, det in casos:
        if real and det: tp += 1
        elif real: fn += 1
        elif det: fp += 1
        else: tn += 1
    return tp, fp, fn, tn


def taxas(tp, fp, fn, tn):
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return {"TPR": tpr, "FPR": fpr, "J": tpr - fpr, "precisao": prec, "F1": f1,
            "acur_bal": (tpr + 1 - fpr) / 2}


def j_medio_categorias(casos):
    por_cat = {}
    for c in casos:
        por_cat.setdefault(c[0], []).append(c)
    js = [taxas(*contar(v))["J"] for v in por_cat.values()]
    return sum(js) / len(js)


def ic_bootstrap_j(casos, rng):
    estratos = {}
    for c in casos:
        estratos.setdefault((c[0], c[1]), []).append(c)
    js = []
    for _ in range(N_BOOTSTRAP):
        reamostra = [rng.choice(v) for v in estratos.values() for _ in v]
        js.append(taxas(*contar(reamostra))["J"])
    js.sort()
    return js[int(0.025 * N_BOOTSTRAP)], js[int(0.975 * N_BOOTSTRAP) - 1]


def main(pasta_scorecard, arq_amostra, pasta_saida):
    with open(arq_amostra, encoding="utf-8") as f:
        amostra = {linha["teste"] for linha in csv.DictReader(f)}
    os.makedirs(pasta_saida, exist_ok=True)
    agregadas, por_categoria = [], []
    for caminho in sorted(glob.glob(os.path.join(pasta_scorecard, "Benchmark_v*_Scorecard_for_*.csv"))):
        ferramenta = nome_ferramenta(caminho)
        todos = ler_scorecard(caminho)
        for conjunto, ids in (("completo", todos.keys()), ("amostra220", amostra)):
            casos = [todos[t] for t in sorted(ids)]
            tp, fp, fn, tn = contar(casos)
            t = taxas(tp, fp, fn, tn)
            lo, hi = ic_bootstrap_j(casos, random.Random(SEMENTE))
            agregadas.append({"ferramenta": ferramenta, "conjunto": conjunto, "n": len(casos),
                              "TP": tp, "FP": fp, "FN": fn, "TN": tn,
                              **{k: round(v, 4) for k, v in t.items()},
                              "J_IC95_inf": round(lo, 4), "J_IC95_sup": round(hi, 4),
                              "J_medio_categorias": round(j_medio_categorias(casos), 4)})
            for cat in sorted({c[0] for c in casos}):
                sub = [c for c in casos if c[0] == cat]
                c4 = contar(sub)
                por_categoria.append({"ferramenta": ferramenta, "conjunto": conjunto, "categoria": cat,
                                      "n": len(sub), "TP": c4[0], "FP": c4[1], "FN": c4[2], "TN": c4[3],
                                      **{k: round(v, 4) for k, v in taxas(*c4).items()}})
    for nome, linhas in (("metricas_agregadas.csv", agregadas), ("metricas_por_categoria.csv", por_categoria)):
        with open(os.path.join(pasta_saida, nome), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(linhas[0]))
            w.writeheader()
            w.writerows(linhas)
    for a in agregadas:
        print(f"{a['ferramenta']:40} {a['conjunto']:10} n={a['n']:4} TPR={a['TPR']:.3f} FPR={a['FPR']:.3f} "
              f"J={a['J']:.3f} [{a['J_IC95_inf']:.3f}; {a['J_IC95_sup']:.3f}] Jcat={a['J_medio_categorias']:.3f} "
              f"P={a['precisao']:.3f} F1={a['F1']:.3f}")


if __name__ == "__main__":
    main(*sys.argv[1:4])
