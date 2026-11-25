#!/usr/bin/env python3
"""Busca de literatura documentada e reproduzível (resposta à revisão do orientador).

Executa as mesmas três strings em três bases com API pública (OpenAlex, arXiv e Semantic Scholar), no período
2020-2026, e salva as respostas brutas em revisao_literatura/brutos/ e a lista unificada (sem duplicatas, por
DOI, identificador arXiv ou título normalizado) em revisao_literatura/registros.csv, para a triagem por título e
resumo (revisao_literatura/triagem.csv).

Strings (título e resumo):
  S1 Spring:  (SAST | static analysis) E (LLM) E (Spring) E (vulnerabilidade)
  S2 Java:    (SAST | static analysis) E (LLM) E (Java) E (vulnerabilidade)
  S3 triagem: (SAST | static analysis) E (LLM) E (falso positivo | triagem) E (vulnerabilidade)

Uso (a partir de experimento/): python3 -I scripts/busca_literatura.py
"""
import csv, json, os, re, time, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET

PASTA = "revisao_literatura"
UA = {"User-Agent": "tcc-revisao-literatura/1.0"}
ANOS = (2020, 2026)
SAST = ['"static application security testing"', "SAST", '"static analysis"', '"static analyzer"']
LLM = ['"large language model"', '"large language models"', "LLM", "LLMs"]
VULN = ["vulnerability", "vulnerabilities"]
STRINGS = {"S1_spring": ['"Spring Boot"', "Spring"], "S2_java": ["Java"],
           "S3_triagem": ['"false positive"', '"false positives"', "triage"]}


def get(url, tentativas=6):
    for i in range(tentativas):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=90).read()
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503) and i < tentativas - 1:
                time.sleep(5 * 2 ** i)
                continue
            raise


def ou(termos, sep=" OR "):
    return "(" + sep.join(termos) + ")"


def openalex(nome, extra):
    s = " AND ".join([ou(SAST), ou(LLM), ou(extra), ou(VULN)])
    regs, cursor = [], "*"
    while cursor:
        url = "https://api.openalex.org/works?" + urllib.parse.urlencode(
            {"filter": f"title_and_abstract.search:{s},publication_year:{ANOS[0]}-{ANOS[1]}", "per-page": "200", "cursor": cursor})
        d = json.loads(get(url))
        regs += d["results"]
        cursor = d["meta"].get("next_cursor") if d["results"] else None
        time.sleep(1.5)
    json.dump({"consulta": s, "resultados": regs}, open(f"{PASTA}/brutos/openalex_{nome}.json", "w"), ensure_ascii=False)
    out = []
    for r in regs:
        resumo = ""
        inv = r.get("abstract_inverted_index") or {}
        if inv:
            pos = sorted((p, w) for w, ps in inv.items() for p in ps)
            resumo = " ".join(w for _, w in pos)
        out.append({"base": "OpenAlex", "string": nome, "titulo": r.get("title") or "", "ano": r.get("publication_year"),
                    "doi": (r.get("doi") or "").replace("https://doi.org/", "").lower(), "arxiv": "",
                    "veiculo": ((r.get("primary_location") or {}).get("source") or {}).get("display_name") or "",
                    "resumo": resumo})
    return s, out


def arxiv(nome, extra):
    def campo(termos):
        return "(" + " OR ".join(f"abs:{t}" for t in termos) + ")"
    s = " AND ".join([campo(SAST), campo(LLM), campo(extra), campo(VULN)])
    regs, inicio = [], 0
    ns = {"a": "http://www.w3.org/2005/Atom"}
    while True:
        url = "http://export.arxiv.org/api/query?" + urllib.parse.urlencode(
            {"search_query": s, "start": inicio, "max_results": 200})
        raiz = ET.fromstring(get(url))
        itens = raiz.findall("a:entry", ns)
        for e in itens:
            ano = int(e.findtext("a:published", "", ns)[:4])
            if ANOS[0] <= ano <= ANOS[1]:
                regs.append({"base": "arXiv", "string": nome, "titulo": re.sub(r"\s+", " ", e.findtext("a:title", "", ns)).strip(),
                             "ano": ano, "doi": (e.findtext("{http://arxiv.org/schemas/atom}doi", "") or "").lower(),
                             "arxiv": e.findtext("a:id", "", ns).split("/abs/")[-1].split("v")[0],
                             "veiculo": "arXiv", "resumo": re.sub(r"\s+", " ", e.findtext("a:summary", "", ns)).strip()})
        if len(itens) < 200:
            break
        inicio += 200
        time.sleep(3)
    open(f"{PASTA}/brutos/arxiv_{nome}.json", "w").write(json.dumps({"consulta": s, "resultados": regs}, ensure_ascii=False))
    return s, regs


def semantic(nome, extra):
    def g(termos):
        return "(" + " | ".join(termos) + ")"
    s = " + ".join([g(SAST), g(LLM), g(extra), g(VULN)])
    regs, token = [], None
    while True:
        q = {"query": s, "year": f"{ANOS[0]}-{ANOS[1]}", "fields": "title,abstract,year,externalIds,venue"}
        if token:
            q["token"] = token
        d = json.loads(get("https://api.semanticscholar.org/graph/v1/paper/search/bulk?" + urllib.parse.urlencode(q)))
        regs += d.get("data") or []
        token = d.get("token")
        time.sleep(3)
        if not token:
            break
    json.dump({"consulta": s, "resultados": regs}, open(f"{PASTA}/brutos/semanticscholar_{nome}.json", "w"), ensure_ascii=False)
    return s, [{"base": "Semantic Scholar", "string": nome, "titulo": r.get("title") or "", "ano": r.get("year"),
                "doi": ((r.get("externalIds") or {}).get("DOI") or "").lower(),
                "arxiv": (r.get("externalIds") or {}).get("ArXiv") or "", "veiculo": r.get("venue") or "",
                "resumo": r.get("abstract") or ""} for r in regs]


def chave(r):
    if r["arxiv"]:
        return "arxiv:" + r["arxiv"]
    if r["doi"]:
        m = re.search(r"arxiv\.(\d{4}\.\d{4,5})", r["doi"])
        return "arxiv:" + m.group(1) if m else "doi:" + r["doi"]
    return "titulo:" + re.sub(r"[^a-z0-9]", "", r["titulo"].lower())


def main():
    os.makedirs(f"{PASTA}/brutos", exist_ok=True)
    todos, contagem = [], []
    for nome, extra in STRINGS.items():
        for base, f in (("OpenAlex", openalex), ("arXiv", arxiv), ("Semantic Scholar", semantic)):
            consulta, regs = f(nome, extra)
            contagem.append({"base": base, "string": nome, "registros": len(regs), "consulta": consulta})
            todos += regs
            print(base, nome, len(regs))
    unidos = {}
    for r in todos:
        k = chave(r)
        if k not in unidos:
            unidos[k] = {**r, "bases": set(), "strings": set()}
        unidos[k]["bases"].add(r["base"]); unidos[k]["strings"].add(r["string"])
        if len(r["resumo"]) > len(unidos[k]["resumo"]):
            unidos[k]["resumo"] = r["resumo"]
    titulos = {}
    for k, r in list(unidos.items()):
        t = re.sub(r"[^a-z0-9]", "", r["titulo"].lower())
        if t in titulos:
            alvo = unidos[titulos[t]]
            alvo["bases"] |= r["bases"]; alvo["strings"] |= r["strings"]
            del unidos[k]
        else:
            titulos[t] = k
    with open(f"{PASTA}/contagem_busca.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["base", "string", "registros", "consulta"]); w.writeheader(); w.writerows(contagem)
    with open(f"{PASTA}/registros.csv", "w", newline="", encoding="utf-8") as f:
        campos = ["id", "chave", "titulo", "ano", "veiculo", "doi", "arxiv", "bases", "strings", "resumo"]
        w = csv.DictWriter(f, fieldnames=campos); w.writeheader()
        for i, (k, r) in enumerate(sorted(unidos.items(), key=lambda x: x[1]["titulo"].lower()), 1):
            w.writerow({"id": i, "chave": k, "titulo": r["titulo"], "ano": r["ano"], "veiculo": r["veiculo"], "doi": r["doi"],
                        "arxiv": r["arxiv"], "bases": ";".join(sorted(r["bases"])), "strings": ";".join(sorted(r["strings"])),
                        "resumo": r["resumo"]})
    print("total bruto:", len(todos), "| sem duplicatas:", len(unidos))


if __name__ == "__main__":
    main()
