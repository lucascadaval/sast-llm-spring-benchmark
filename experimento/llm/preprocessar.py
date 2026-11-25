#!/usr/bin/env python3
"""Pré-processa o código enviado aos LLMs para que nomes e comentários não revelem a resposta.

- Remove comentários de linha, de bloco e Javadoc, preservando as quebras de linha (a numeração das linhas
  não muda, o que mantém válidas as linhas dos alertas SAST usadas na condição H).
- OWASP Benchmark: troca o nome do caso (BenchmarkTest00000) por um nome neutro, a rota do @WebServlet, que
  contém a categoria (ex.: /sqli-00/...), por uma rota neutra, e os pacotes org.owasp.benchmark por com.example.
"""
import re

NOME_NEUTRO = "RequestHandler"


def remover_comentarios(codigo):
    saida, i, n = [], 0, len(codigo)
    while i < n:
        c = codigo[i]
        if codigo.startswith('"""', i):
            fim = codigo.find('"""', i + 3)
            fim = n if fim < 0 else fim + 3
            saida.append(codigo[i:fim])
            i = fim
        elif c in "\"'":
            j = i + 1
            while j < n and codigo[j] != c:
                j += 2 if codigo[j] == "\\" else 1
            saida.append(codigo[i:j + 1])
            i = j + 1
        elif codigo.startswith("//", i):
            fim = codigo.find("\n", i)
            i = n if fim < 0 else fim
        elif codigo.startswith("/*", i):
            fim = codigo.find("*/", i + 2)
            fim = n if fim < 0 else fim + 2
            saida.append("\n" * codigo.count("\n", i, fim))
            i = fim
        else:
            saida.append(c)
            i += 1
    return "\n".join(linha.rstrip() for linha in "".join(saida).split("\n"))


def neutralizar_owasp(codigo):
    codigo = re.sub(r'@WebServlet\(\s*value\s*=\s*"[^"]*"\s*\)', '@WebServlet(value = "/app/handler")', codigo)
    codigo = re.sub(r'"/[a-z]+-\d{2}/', '"/app/', codigo)
    codigo = re.sub(r"BenchmarkTest(\d{5})?", NOME_NEUTRO, codigo)
    codigo = codigo.replace("org.owasp.benchmark.testcode", "com.example.web")
    codigo = codigo.replace("org.owasp.benchmark", "com.example")
    codigo = codigo.replace("benchmarkprops", "appprops").replace("benchmark.properties", "app.properties")
    codigo = codigo.replace("getInsecureOSCommandString", "getOSCommandString")
    codigo = re.sub(r"\bcmdi\b", "command", codigo)
    return re.sub(r"(?i)safe", lambda m: "Plain" if m.group(0)[0].isupper() else "plain", codigo)


def preprocessar(codigo, corpus):
    codigo = remover_comentarios(codigo)
    return neutralizar_owasp(codigo) if corpus == "owasp" else codigo


def numerar(codigo):
    return "\n".join(f"{n}: {linha}" for n, linha in enumerate(codigo.split("\n"), 1))
