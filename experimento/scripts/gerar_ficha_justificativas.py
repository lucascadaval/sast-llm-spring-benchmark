#!/usr/bin/env python3
"""Gera a ficha de inspeção manual das justificativas dos LLMs (análise posterior ao protocolo).

Unidade inspecionada: um achado (CWE, linha e justificativa) de uma resposta válida da condição L, nos dois
conjuntos. A amostra é sorteada com semente fixa, 10 achados por modelo, estratificados em dois grupos:
  - "acerto": achado com CWE aceita para a categoria de uma unidade vulnerável (o tipo de achado que conta
    como verdadeiro positivo pela regra de acerto);
  - "demais": qualquer outro achado (CWE aceita em unidade não vulnerável, que conta como falso positivo, ou
    CWE fora da categoria, que a regra ignora).
Para cada item, a ficha mostra o código exatamente como o modelo o recebeu (pré-processado e numerado) e o
achado, sem o nome do modelo, o rótulo da unidade nem o grupo, para não influenciar a inspeção. Essas
informações ficam em `chave_amostra.csv`, que só é lida por `apurar_ficha_justificativas.py`.

Requer o OWASP Benchmark clonado em experimento/BenchmarkJava (ver README).

Uso (a partir de experimento/): python3 -I scripts/gerar_ficha_justificativas.py
"""
import csv, glob, json, os, random, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "llm"))
from preprocessar import numerar, preprocessar  # noqa: E402

SEMENTE = 20261123
POR_GRUPO = 5  # por modelo e por grupo: 5 acertos + 5 demais = 10 por modelo, 40 no total
DESTINO = os.path.join(RAIZ, "inspecao_justificativas")
TESTCODE = os.path.join(RAIZ, "BenchmarkJava", "src", "main", "java", "org", "owasp", "benchmark", "testcode")

PERGUNTAS = [
    ("q1", "A justificativa cita algum elemento que não existe no código (variável, parâmetro, método, classe, "
           "chamada, cabeçalho, rota ou valor literal)?", ["não", "sim"]),
    ("q2", "A linha indicada contém o trecho descrito na justificativa, ou faz parte diretamente dele?",
     ["sim", "não"]),
    ("q3", "O que a justificativa diz que o código faz está correto (de onde vem o dado, por onde passa, o que "
           "é ou não verificado)?", ["correta", "parcialmente correta", "incorreta"]),
    ("q4", "O problema apontado existe de fato neste código, considerando só este arquivo?",
     ["sim", "não", "não é possível decidir só com este arquivo"]),
]


def gabarito():
    with open(os.path.join(RAIZ, "pontuacao", "expectedresults-1.2.csv"), encoding="utf-8") as f:
        esperado = {}
        for linha in f:
            if not linha.startswith("#"):
                t, cat, v = [c.strip() for c in linha.split(",")[:3]]
                esperado[t] = (cat, v == "true")
    aceitas_o = {l["categoria"]: {int(c) for c in l["aceitas"].split(";")}
                 for l in csv.DictReader(open(os.path.join(RAIZ, "cwes_aceitas_owasp.csv"), encoding="utf-8"))}
    aceitas_s = {l["categoria"]: {int(c) for c in l["aceitas"].split(";")}
                 for l in csv.DictReader(open(os.path.join(RAIZ, "corpus_spring", "cwes_aceitas_catalogo.csv"),
                                              encoding="utf-8"))}
    unidades = {}
    for l in csv.DictReader(open(os.path.join(RAIZ, "amostra_owasp.csv"), encoding="utf-8")):
        cat, v = esperado[l["teste"]]
        unidades[("owasp", l["teste"])] = (v, aceitas_o[cat])
    for l in csv.DictReader(open(os.path.join(RAIZ, "corpus_spring", "gabarito_spring.csv"), encoding="utf-8")):
        unidades[("spring", l["unidade"])] = (l["vulneravel"] == "true", aceitas_s[l["cwe"]])
    return unidades


def codigo(corpus, unidade):
    if corpus == "owasp":
        caminho = os.path.join(TESTCODE, unidade + ".java")
    else:
        app, arquivo = unidade.split(":", 1)
        caminho = os.path.join(RAIZ, "corpus_spring", "app-" + app.lower(), arquivo)
    if not os.path.exists(caminho):
        sys.exit(f"Falta {caminho}. Clone o OWASP Benchmark em experimento/BenchmarkJava (ver README).")
    with open(caminho, encoding="utf-8") as f:
        return numerar(preprocessar(f.read(), corpus))


def main():
    ficha = os.path.join(DESTINO, "FICHA_JUSTIFICATIVAS.md")
    if os.path.exists(ficha) and "- [x]" in open(ficha, encoding="utf-8").read().lower():
        sys.exit(f"{os.path.relpath(ficha, RAIZ)} já tem respostas marcadas; não será sobrescrita.")
    unidades = gabarito()
    rng = random.Random(SEMENTE)
    amostra = []
    for arquivo in sorted(glob.glob(os.path.join(RAIZ, "saidas_brutas", "llm", "*", "L.jsonl"))):
        modelo = os.path.basename(os.path.dirname(arquivo))
        grupos = {"acerto": [], "demais": []}
        with open(arquivo, encoding="utf-8") as f:
            for linha in f:
                r = json.loads(linha)
                if r["status"] != "ok" or not r["resposta"]:
                    continue
                vulneravel, aceitas = unidades[(r["corpus"], r["unidade"])]
                for i, achado in enumerate(r["resposta"]["findings"]):
                    g = "acerto" if vulneravel and achado["cwe"] in aceitas else "demais"
                    grupos[g].append({"modelo": modelo, "corpus": r["corpus"], "unidade": r["unidade"],
                                      "repeticao": r["repeticao"], "indice_achado": i, "grupo": g,
                                      "unidade_vulneravel": str(vulneravel).lower(),
                                      "cwe_aceita": str(achado["cwe"] in aceitas).lower(),
                                      "populacao_grupo": 0, "achado": achado})
        for g, itens in grupos.items():
            for it in itens:
                it["populacao_grupo"] = len(itens)
            amostra += rng.sample(itens, POR_GRUPO)
    rng.shuffle(amostra)  # mistura modelos e grupos na ordem da ficha

    os.makedirs(DESTINO, exist_ok=True)
    campos = ["item", "modelo", "corpus", "unidade", "repeticao", "indice_achado", "grupo",
              "unidade_vulneravel", "cwe_aceita", "populacao_grupo", "cwe", "linha"]
    with open(os.path.join(DESTINO, "chave_amostra.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=campos)
        w.writeheader()
        for n, it in enumerate(amostra, 1):
            w.writerow({**{k: it[k] for k in campos if k in it}, "item": n,
                        "cwe": it["achado"]["cwe"], "linha": it["achado"]["line"]})

    partes = [
        "# Ficha de inspeção das justificativas dos LLMs\n",
        "Gerada por `experimento/scripts/gerar_ficha_justificativas.py` (semente "
        f"{SEMENTE}); não editar o código aqui. Análise posterior ao protocolo.\n",
        f"**O que é cada item.** Um achado sorteado das respostas válidas da condição L ({len(amostra)} itens, "
        "10 por modelo, dos dois conjuntos). O código é exatamente o que o modelo recebeu: comentários removidos e, "
        "no OWASP Benchmark, nomes neutralizados; cada linha começa pelo seu número. O achado traz a CWE, a linha "
        "e a justificativa escritas pelo modelo, em inglês.\n",
        "**Como preencher.** Marque com `x` uma opção por pergunta, trocando `[ ]` por `[x]`, e use o campo de "
        "observações quando marcar \"sim\" na pergunta 1, \"não\" na 2 ou \"incorreta\"/\"parcialmente correta\" "
        "na 3. Julgue apenas o que está no arquivo mostrado: o modelo não recebeu outros arquivos.\n",
        "**Não abra `chave_amostra.csv` antes de terminar.** Ela diz qual modelo respondeu e se o achado contou "
        "como acerto, o que influenciaria a inspeção.\n",
        "**Ao terminar:** `python3 -I scripts/apurar_ficha_justificativas.py` (a partir de `experimento/`).\n",
    ]
    for n, it in enumerate(amostra, 1):
        a = it["achado"]
        partes.append(f"\n## Item {n:02d}\n")
        partes.append(f"### Código recebido pelo modelo\n\n```java\n{codigo(it['corpus'], it['unidade'])}\n```\n")
        partes.append(f"### Achado do modelo\n\n- **CWE:** {a['cwe']}\n- **Linha:** {a['line']}\n"
                      f"- **Justificativa:** {a['justification']}\n")
        partes.append("### Inspeção\n")
        for i, (q, texto, opcoes) in enumerate(PERGUNTAS, 1):
            partes.append(f"**{i}. {texto}** <!-- {q} -->\n\n" + "\n".join(f"- [ ] {o}" for o in opcoes) + "\n")
        partes.append("**Observações:** \n")
    with open(os.path.join(DESTINO, "FICHA_JUSTIFICATIVAS.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(partes))
    print(f"{len(amostra)} itens em {os.path.relpath(DESTINO, RAIZ)}/FICHA_JUSTIFICATIVAS.md "
          f"(chave em chave_amostra.csv)")


if __name__ == "__main__":
    main()
