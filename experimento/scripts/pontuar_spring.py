#!/usr/bin/env python3
"""Pontua as ferramentas SAST no corpus Spring a partir das saídas brutas e do gabarito.

Regra de acerto (Metodologia): a unidade é um arquivo. Uma unidade é marcada pela ferramenta quando há ao menos
um alerta no arquivo cuja CWE pertence ao conjunto aceito para a CWE da unidade (cwes_aceitas.csv, fixado antes
da execução). Alerta em unidade vulnerável -> TP; em unidade corrigida -> FP. Alertas de outras CWEs, ou fora
das unidades, não entram na matriz de confusão e são contados à parte.

CWE de cada alerta, por ferramenta:
  - Semgrep: etiquetas "CWE-<n>: ..." da regra no SARIF;
  - CodeQL: etiquetas "external/cwe/cwe-<n>" da regra no SARIF;
  - SpotBugs + FindSecBugs: atributo cweid de cada BugInstance;
  - SonarQube: securityStandards.CWE da regra no sonar-java-plugin (sonarqube_regras_cwe.json).

Uso: python3 pontuar_spring.py corpus_spring saidas_brutas/spring resultados [arquivo_cwes_aceitas]
"""
import csv, json, os, re, sys
import xml.etree.ElementTree as ET

PREFIXO = "src/main/java/"
APPS = {"A": "app-a", "B": "app-b"}


def cwes_sarif(regra):
    cwes = set()
    for tag in regra.get("properties", {}).get("tags", []):
        m = re.match(r"(?:external/cwe/cwe-|CWE-)0*(\d+)", tag, re.I)
        if m:
            cwes.add(int(m.group(1)))
    return cwes


def ler_sarif(caminho):
    run = json.load(open(caminho, encoding="utf-8"))["runs"][0]
    regras = {}
    for comp in [run["tool"]["driver"]] + run["tool"].get("extensions", []):
        for r in comp.get("rules", []):
            regras[r["id"]] = cwes_sarif(r)
    alertas = []
    for res in run["results"]:
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        alertas.append((uri, res["ruleId"], regras.get(res["ruleId"], set())))
    return alertas


def ler_findsecbugs(caminho):
    alertas = []
    for bug in ET.parse(caminho).getroot().iter("BugInstance"):
        linha = bug.find("SourceLine")
        uri = PREFIXO + linha.get("sourcepath")
        cwe = {int(bug.get("cweid"))} if bug.get("cweid") else set()
        alertas.append((uri, bug.get("type"), cwe))
    return alertas


def ler_sonarqube(caminho, mapa):
    dados = json.load(open(caminho, encoding="utf-8"))
    alertas = []
    for item in dados["issues"] + dados["hotspots"]:
        regra = item.get("rule") or item.get("ruleKey")
        uri = item["component"].split(":", 1)[1]
        alertas.append((uri, regra, set(mapa.get(regra, []))))
    return alertas


def ferramentas(pasta):
    mapa_sonar = json.load(open(os.path.join(pasta, "sonarqube_regras_cwe.json")))["regras"]
    return {
        "SpotBugs+FindSecBugs": lambda app: ler_findsecbugs(os.path.join(pasta, f"findsecbugs_{app}.xml")),
        "Semgrep": lambda app: ler_sarif(os.path.join(pasta, f"semgrep_{app}.sarif")),
        "CodeQL code-scanning": lambda app: ler_sarif(os.path.join(pasta, f"codeql_java-code-scanning_{app}.sarif")),
        "CodeQL security-extended": lambda app: ler_sarif(os.path.join(pasta, f"codeql_java-security-extended_{app}.sarif")),
        "SonarQube": lambda app: ler_sonarqube(os.path.join(pasta, f"sonarqube_{app}.json"), mapa_sonar),
    }


def taxas(tp, fp, fn, tn):
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return {"TPR": tpr, "FPR": fpr, "J": tpr - fpr, "precisao": prec, "F1": f1, "acur_bal": (tpr + 1 - fpr) / 2}


def main(corpus, pasta_saidas, pasta_resultados, arq_aceitas="cwes_aceitas_catalogo.csv"):
    gabarito = list(csv.DictReader(open(os.path.join(corpus, "gabarito_spring.csv"), encoding="utf-8")))
    aceitas = {l["cwe"]: {int(c) for c in l["aceitas"].split(";")}
               for l in csv.DictReader(open(os.path.join(corpus, arq_aceitas), encoding="utf-8"))}
    unidades = {(u["aplicacao"], u["arquivo"]): u for u in gabarito}

    decisoes, agregadas, fora = [], [], []
    for nome, ler in ferramentas(pasta_saidas).items():
        alertas = {app: ler(pasta) for app, pasta in APPS.items()}
        for u in gabarito:
            no_arquivo = [a for a in alertas[u["aplicacao"]] if a[0] == u["arquivo"]]
            corretos = [a for a in no_arquivo if a[2] & aceitas[u["cwe"]]]
            decisoes.append({"ferramenta": nome, "unidade": u["unidade"], "par": u["par"], "cwe": u["cwe"],
                             "vulneravel": u["vulneravel"], "detectado": "true" if corretos else "false",
                             "regras_corretas": ";".join(sorted({a[1] for a in corretos})),
                             "outros_alertas": ";".join(sorted({f"{a[1]}(CWE-{'/'.join(map(str, sorted(a[2]))) or '?'})"
                                                                for a in no_arquivo if a not in corretos}))})
        n_fora = sum(1 for app, lista in alertas.items() for a in lista if (app, a[0]) not in unidades)
        n_outra_cwe = sum(1 for app, lista in alertas.items() for a in lista
                          if (app, a[0]) in unidades and not a[2] & aceitas[unidades[(app, a[0])]["cwe"]])
        fora.append({"ferramenta": nome, "alertas_total": sum(len(l) for l in alertas.values()),
                     "alertas_fora_das_unidades": n_fora, "alertas_em_unidade_com_outra_cwe": n_outra_cwe})

    for nome in ferramentas(pasta_saidas):
        d = [x for x in decisoes if x["ferramenta"] == nome]
        tp = sum(x["vulneravel"] == "true" and x["detectado"] == "true" for x in d)
        fn = sum(x["vulneravel"] == "true" and x["detectado"] == "false" for x in d)
        fp = sum(x["vulneravel"] == "false" and x["detectado"] == "true" for x in d)
        tn = sum(x["vulneravel"] == "false" and x["detectado"] == "false" for x in d)
        pares_ok = sum(1 for par in {x["par"] for x in d}
                       if [y["detectado"] for y in d if y["par"] == par and y["vulneravel"] == "true"] == ["true"]
                       and [y["detectado"] for y in d if y["par"] == par and y["vulneravel"] == "false"] == ["false"])
        agregadas.append({"ferramenta": nome, "n": len(d), "TP": tp, "FP": fp, "FN": fn, "TN": tn,
                          **{k: round(v, 4) for k, v in taxas(tp, fp, fn, tn).items()},
                          "pares_distinguidos": pares_ok})

    os.makedirs(pasta_resultados, exist_ok=True)
    for arquivo, linhas in (("spring_decisoes.csv", decisoes), ("spring_metricas.csv", agregadas),
                            ("spring_alertas_nao_pontuados.csv", fora)):
        with open(os.path.join(pasta_resultados, arquivo), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(linhas[0]))
            w.writeheader()
            w.writerows(linhas)
    for a, f_ in zip(agregadas, fora):
        print(f"{a['ferramenta']:26} TP={a['TP']:2} FP={a['FP']:2} FN={a['FN']:2} TN={a['TN']:2} "
              f"TPR={a['TPR']:.2f} FPR={a['FPR']:.2f} J={a['J']:.2f} pares={a['pares_distinguidos']:2}/20 "
              f"| alertas={f_['alertas_total']} fora={f_['alertas_fora_das_unidades']} outra_cwe={f_['alertas_em_unidade_com_outra_cwe']}")


if __name__ == "__main__":
    main(*sys.argv[1:5])
