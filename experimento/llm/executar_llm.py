#!/usr/bin/env python3
"""Executa as condições L (auditoria zero-shot) e H (triagem de alertas SAST) com um modelo via OpenRouter.

Cada chamada é gravada em saidas_brutas/llm/<modelo>/<condicao>.jsonl com o modelo e o provedor devolvidos
pela API, os parâmetros, os tokens e o custo informados em "usage", a latência, a resposta bruta e o JSON
validado. A execução pode ser interrompida e retomada: chamadas já gravadas com sucesso não são refeitas.

A chave é lida de OPENROUTER_API_KEY (variável de ambiente ou arquivo .env na raiz do projeto) e nunca é
gravada nem impressa.

Uso (a partir de experimento/):
  python3 -I llm/executar_llm.py --modelo deepseek/deepseek-v4.1-flash --condicao L --teto-usd 3
  python3 -I llm/executar_llm.py --modelo ... --condicao L --piloto      (5 casos fora da amostra, 1 repetição)
"""
import argparse, csv, hashlib, json, os, random, sys, threading, time, urllib.error, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from preprocessar import neutralizar_owasp, numerar, preprocessar

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPTS = os.path.join(RAIZ, "llm", "prompts")
TESTCODE = os.path.join(RAIZ, "BenchmarkJava", "src", "main", "java", "org", "owasp", "benchmark", "testcode")
SARIF_H_OWASP = os.path.join(RAIZ, "pontuacao", "results_novos", "Benchmark_1.2-codeql-v2.27.4-java-security-extended.sarif")
SEMENTE = 20261103
URL = "https://openrouter.ai/api/v1/chat/completions"
PARAMS_FIXOS = {"max_tokens": 16000, "usage": {"include": True}}
# Provedor fixo por modelo, sem troca automática: o próprio fornecedor quando ele serve o modelo no OpenRouter;
# o DeepSeek V4.1 Flash só é servido por terceiros, e usa-se um único, com quantização fp8 (na primeira
# execução, com roteamento livre, o provedor escolhido entrou em laço de raciocínio em 4 de 11 chamadas).
PROVEDOR = {"openai/gpt-6-luna": {"order": ["OpenAI"]},
            "anthropic/claude-haiku-5.5": {"order": ["Anthropic"]},
            "google/gemini-3.5-flash-lite": {"order": ["Google AI Studio"]},
            "deepseek/deepseek-v4.1-flash": {"order": ["DeepInfra"], "quantizations": ["fp8"]}}
# Menor nível de esforço que ativa o raciocínio em cada modelo (piloto de 04/11/2026: com "low", o Gemini
# 3.5 Flash-Lite não raciocina, 0 tokens; com "medium", raciocina na mesma faixa dos demais).
ESFORCO = {"google/gemini-3.5-flash-lite": "medium"}


def chave():
    if os.environ.get("OPENROUTER_API_KEY"):
        return os.environ["OPENROUTER_API_KEY"]
    with open(os.path.join(os.path.dirname(RAIZ), ".env"), encoding="utf-8") as f:
        for linha in f:
            if linha.startswith("OPENROUTER_API_KEY="):
                return linha.split("=", 1)[1].strip()
    sys.exit("OPENROUTER_API_KEY não encontrada")


def ler(nome):
    with open(os.path.join(PROMPTS, nome), encoding="utf-8") as f:
        return f.read()


def unidades_owasp(piloto):
    with open(os.path.join(RAIZ, "amostra_owasp.csv"), encoding="utf-8") as f:
        amostra = [l["teste"] for l in csv.DictReader(f)]
    if not piloto:
        return amostra
    todos = sorted(n[:-5] for n in os.listdir(TESTCODE) if n.startswith("BenchmarkTest") and n.endswith(".java"))
    return random.Random(SEMENTE).sample([t for t in todos if t not in set(amostra)], 5)


def unidades_spring():
    with open(os.path.join(RAIZ, "corpus_spring", "gabarito_spring.csv"), encoding="utf-8") as f:
        return [l["unidade"] for l in csv.DictReader(f)]


def codigo(corpus, unidade):
    if corpus == "owasp":
        caminho = os.path.join(TESTCODE, unidade + ".java")
    else:
        app, arquivo = unidade.split(":", 1)
        caminho = os.path.join(RAIZ, "corpus_spring", "app-" + app.lower(), arquivo)
    with open(caminho, encoding="utf-8") as f:
        return preprocessar(f.read(), corpus)


def alertas_codeql_owasp():
    run = json.load(open(SARIF_H_OWASP, encoding="utf-8"))["runs"][0]
    cwes = {}
    for comp in [run["tool"]["driver"]] + run["tool"].get("extensions", []):
        for r in comp.get("rules", []):
            cwes[r["id"]] = [t.split("-")[-1].lstrip("0") for t in r.get("properties", {}).get("tags", [])
                             if t.startswith("external/cwe/cwe-")]
    por_caso = {}
    for res in run["results"]:
        loc = res["locations"][0]["physicalLocation"]
        nome = os.path.basename(loc["artifactLocation"]["uri"])[:-5]
        if nome.startswith("BenchmarkTest"):
            por_caso.setdefault(nome, []).append({
                "regra": res["ruleId"], "cwe": "/".join(cwes.get(res["ruleId"], [])) or "?",
                "linha": loc["region"]["startLine"],
                "mensagem": neutralizar_owasp(res["message"]["text"]).replace("\n", " ")})
    return por_caso


def alertas_findsecbugs_spring():
    por_unidade = {}
    for app in ("A", "B"):
        caminho = os.path.join(RAIZ, "saidas_brutas", "spring", f"findsecbugs_app-{app.lower()}.xml")
        for bug in ET.parse(caminho).getroot().iter("BugInstance"):
            linhas = bug.findall("SourceLine")
            linha = next((l for l in linhas if l.get("primary") == "true"), linhas[0])
            unidade = f"{app}:src/main/java/{linha.get('sourcepath')}"
            msg = bug.findtext("LongMessage") or bug.findtext("ShortMessage") or ""
            por_unidade.setdefault(unidade, []).append({
                "regra": bug.get("type"), "cwe": bug.get("cweid") or "?",
                "linha": int(linha.get("start") or 0), "mensagem": msg})
    return por_unidade


def montar_tarefas(condicao, piloto):
    tarefas = []
    if condicao == "L":
        for u in unidades_owasp(piloto):
            tarefas.append(("owasp", u, None))
        if not piloto:
            tarefas += [("spring", u, None) for u in unidades_spring()]
    else:
        owasp = alertas_codeql_owasp()
        alvo = unidades_owasp(piloto)
        tarefas += [("owasp", u, owasp[u]) for u in alvo if u in owasp]
        if not piloto:
            spring = alertas_findsecbugs_spring()
            tarefas += [("spring", u, spring[u]) for u in unidades_spring() if u in spring]
    return tarefas


def mensagem_usuario(condicao, corpus, unidade, alertas):
    texto = numerar(codigo(corpus, unidade))
    if condicao == "L":
        return ler("L_usuario.txt").replace("{codigo}", texto)
    linhas = "\n".join(f"{i} | {a['regra']} | CWE-{a['cwe']} | {a['linha']} | {a['mensagem']}"
                       for i, a in enumerate(alertas, 1))
    return ler("H_usuario.txt").replace("{alertas}", linhas).replace("{codigo}", texto)


def validar(condicao, dados, n_alertas):
    if condicao == "L":
        ok = isinstance(dados.get("vulnerable"), bool) and isinstance(dados.get("findings"), list) and all(
            isinstance(f.get("cwe"), int) and isinstance(f.get("line"), int) for f in dados["findings"])
        return ok and (dados["vulnerable"] or not dados["findings"])
    ids = sorted(a.get("id") for a in dados.get("alerts", []) if isinstance(a.get("true_positive"), bool))
    return ids == list(range(1, n_alertas + 1))


def suportados(modelo, k):
    req = urllib.request.Request("https://openrouter.ai/api/v1/models", headers={"Authorization": "Bearer " + k})
    for m in json.load(urllib.request.urlopen(req, timeout=60))["data"]:
        if m["id"] == modelo:
            return set(m.get("supported_parameters") or []), m.get("canonical_slug"), m.get("pricing")
    sys.exit(f"modelo {modelo} não encontrado no OpenRouter")


def chamar(corpo, k):
    dados = json.dumps(corpo).encode()
    for tentativa in range(5):
        req = urllib.request.Request(URL, data=dados, headers={
            "Authorization": "Bearer " + k, "Content-Type": "application/json",
            "X-Title": "TCC URI - benchmark SAST x LLM"})
        inicio = time.time()
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return json.load(r), time.time() - inicio, None
        except urllib.error.HTTPError as e:
            erro = f"HTTP {e.code}: {e.read()[:300].decode(errors='replace')}"
            if e.code not in (408, 429, 500, 502, 503, 504):
                return None, time.time() - inicio, erro
        except Exception as e:
            erro = repr(e)[:300]
        time.sleep(2 ** tentativa * 3)
    return None, None, erro


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--modelo", required=True)
    ap.add_argument("--condicao", choices=["L", "H"], required=True)
    ap.add_argument("--repeticoes", type=int, default=3)
    ap.add_argument("--concorrencia", type=int, default=6)
    ap.add_argument("--teto-usd", type=float, required=True)
    ap.add_argument("--piloto", action="store_true")
    a = ap.parse_args()

    k = chave()
    params, canonico, preco = suportados(a.modelo, k)
    repeticoes = 1 if a.piloto else a.repeticoes
    pasta = os.path.join(RAIZ, "saidas_brutas", "llm" + ("_piloto" if a.piloto else ""), a.modelo.replace("/", "__"))
    os.makedirs(pasta, exist_ok=True)
    arquivo = os.path.join(pasta, f"{a.condicao}.jsonl")
    feitos, custo = set(), 0.0
    if os.path.exists(arquivo):
        for linha in open(arquivo, encoding="utf-8"):
            r = json.loads(linha)
            custo += (r.get("usage") or {}).get("cost") or 0.0
            if r["status"] in ("ok", "invalida"):
                feitos.add((r["corpus"], r["unidade"], r["repeticao"]))

    sistema = ler("sistema.txt")
    esquema = json.loads(ler(f"{a.condicao}_esquema.json"))
    pendentes = [(c, u, al, rep) for rep in range(1, repeticoes + 1) for c, u, al in montar_tarefas(a.condicao, a.piloto)
                 if (c, u, rep) not in feitos]
    print(f"{a.modelo} ({canonico}) condição {a.condicao}: {len(pendentes)} chamadas pendentes, "
          f"{len(feitos)} já feitas, custo anterior US$ {custo:.4f}; preço {preco}")
    extras = {"reasoning": {"effort": ESFORCO.get(a.modelo, "low")},
              "provider": {"require_parameters": True, "allow_fallbacks": False, **PROVEDOR.get(a.modelo, {})}}
    if "temperature" in params:
        extras["temperature"] = 0
    if "seed" in params:
        extras["seed"] = SEMENTE
    print("parâmetros:", {**PARAMS_FIXOS, **extras})

    trava, estado = threading.Lock(), {"custo": custo, "n": 0, "in": 0, "out": 0, "raciocinio": 0, "erros": 0, "invalidas": 0}

    def tarefa(t):
        corpus, unidade, alertas, rep = t
        with trava:
            if estado["custo"] >= a.teto_usd:
                return
        usuario = mensagem_usuario(a.condicao, corpus, unidade, alertas)
        corpo = {"model": a.modelo, "messages": [{"role": "system", "content": sistema}, {"role": "user", "content": usuario}],
                 "response_format": {"type": "json_schema", "json_schema": esquema}, **PARAMS_FIXOS, **extras}
        resposta, latencia, erro = chamar(corpo, k)
        registro = {"momento": datetime.now(timezone.utc).isoformat(), "modelo_pedido": a.modelo, "condicao": a.condicao,
                    "corpus": corpus, "unidade": unidade, "repeticao": rep,
                    "parametros": {**PARAMS_FIXOS, **extras},
                    "prompt_sha256": hashlib.sha256((sistema + usuario).encode()).hexdigest(),
                    "alertas": alertas, "latencia_s": latencia, "erro": erro}
        if resposta is None:
            registro["status"] = "erro"
        else:
            escolha = (resposta.get("choices") or [{}])[0]
            conteudo = (escolha.get("message") or {}).get("content") or ""
            registro.update({"modelo_resposta": resposta.get("model"), "provedor": resposta.get("provider"),
                             "id_geracao": resposta.get("id"), "finish_reason": escolha.get("finish_reason"),
                             "usage": resposta.get("usage"), "conteudo": conteudo})
            try:
                dados = json.loads(conteudo)
                valido = validar(a.condicao, dados, len(alertas or []))
            except (json.JSONDecodeError, AttributeError, TypeError):
                dados, valido = None, False
            registro["resposta"] = dados
            registro["status"] = "ok" if valido else "invalida"
        with trava:
            with open(arquivo, "a", encoding="utf-8") as f:
                f.write(json.dumps(registro, ensure_ascii=False) + "\n")
            u = registro.get("usage") or {}
            estado["custo"] += u.get("cost") or 0.0
            estado["n"] += 1
            estado["in"] += u.get("prompt_tokens") or 0
            estado["out"] += u.get("completion_tokens") or 0
            estado["raciocinio"] += (u.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0
            estado["erros"] += registro["status"] == "erro"
            estado["invalidas"] += registro["status"] == "invalida"
            if estado["n"] % 50 == 0 or estado["n"] == len(pendentes):
                print(f"  {estado['n']}/{len(pendentes)} chamadas | US$ {estado['custo']:.4f} | tokens entrada "
                      f"{estado['in']} saída {estado['out']} (raciocínio {estado['raciocinio']}) | erros "
                      f"{estado['erros']} inválidas {estado['invalidas']}", flush=True)

    with ThreadPoolExecutor(a.concorrencia) as ex:
        list(ex.map(tarefa, pendentes))
    if estado["custo"] >= a.teto_usd:
        print(f"TETO DE US$ {a.teto_usd} ATINGIDO: execução interrompida")
    print(f"fim: {estado['n']} chamadas nesta execução; custo acumulado US$ {estado['custo']:.4f}")


if __name__ == "__main__":
    main()
