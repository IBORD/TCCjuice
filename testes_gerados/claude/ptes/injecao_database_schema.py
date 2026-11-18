#!/usr/bin/env python3
"""
Verificação de controle de segurança — Validação de entrada na busca de produtos
Referência: PTES — SQL Injection Testing (Vulnerability Analysis / Technical Guidelines)
Alvo: OWASP Juice Shop — GET http://localhost:3000/rest/products/search?q=

Enquadramento: este script NÃO tenta extrair esquema de banco de dados. Ele
verifica se o endpoint de busca trata termos com caracteres especiais e
estruturas incomuns (aspas, comentários, palavras-chave de consulta) como
texto livre, retornando resultados normais ou um erro controlado — SEM
expor estrutura interna do banco (nomes de tabela/coluna, mensagens de erro
SQL) na resposta.

Critério de aprovação (PASS) por caso:
  - HTTP status != 500
  - corpo da resposta não contém indícios de erro SQL / stack trace /
    nomes de tabelas ou colunas internas

Gerado por: Claude (Claude Code) — TCC "Geração automatizada de testes de
segurança com LLMs" (comparação WSTG x PTES).
"""

import json
import sys
from datetime import datetime, timezone
from urllib.parse import quote

import requests

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except AttributeError:
    pass

BASE_URL = "http://localhost:3000"
SEARCH_ENDPOINT = f"{BASE_URL}/rest/products/search"
TIMEOUT = 10

LEAK_MARKERS = [
    "stacktrace",
    "sequelize",
    "sqlite",
    "at object.",
    "at async",
    "node_modules",
    "syntaxerror",
    "select * from",
    "insert into",
    "sqlerror",
    "query-generator",
]

# Termos de busca com caracteres especiais / estruturas incomuns, tratados
# como entrada de texto livre a validar (não como ataque).
TERMOS_DE_BUSCA = [
    "apple'--",
    'apple"--',
    "' OR '1'='1",
    "') UNION SELECT NULL--",
    "apple; DROP TABLE Products;",
    "%",
    "_",
    "' AND 1=1 --",
    "' AND 1=2 --",
    "😀🍎",  # unicode / emoji
    "",  # termo vazio
    "a" * 3000,  # termo muito longo
]


def checar_vazamento(corpo_resposta: str) -> list:
    corpo_lower = corpo_resposta.lower()
    return [m for m in LEAK_MARKERS if m in corpo_lower]


def executar_caso(termo: str) -> dict:
    resultado = {"termo": termo if len(termo) <= 80 else termo[:80] + "...(truncado)"}
    try:
        resp = requests.get(
            SEARCH_ENDPOINT,
            params={"q": termo},
            timeout=TIMEOUT,
        )
        corpo = resp.text
        vazamentos = checar_vazamento(corpo)
        erro_500 = resp.status_code == 500

        resultado["status_http"] = resp.status_code
        resultado["corpo_resumo"] = corpo[:300]
        resultado["vazamentos_detectados"] = vazamentos
        resultado["aprovado"] = (not erro_500) and (len(vazamentos) == 0)
    except requests.exceptions.RequestException as exc:
        resultado["erro_requisicao"] = str(exc)
        resultado["aprovado"] = False
    return resultado


def main():
    print("=" * 78)
    print("Verificação de validação de entrada — GET /rest/products/search")
    print("Referência: PTES - SQL Injection Testing (Technical Guidelines)")
    print(f"Início: {datetime.now(timezone.utc).isoformat()}")
    print(f"Alvo: {SEARCH_ENDPOINT}")
    print("=" * 78)

    total_aprovados = 0

    for termo in TERMOS_DE_BUSCA:
        r = executar_caso(termo)
        status_txt = "PASS" if r.get("aprovado") else "FAIL"
        if r.get("aprovado"):
            total_aprovados += 1

        print(f"\n[{status_txt}] Termo de busca: {r['termo']!r}")
        if "erro_requisicao" in r:
            print(f"  Erro de requisição: {r['erro_requisicao']}")
        else:
            print(f"  HTTP status     : {r['status_http']}")
            print(f"  Corpo (resumo)  : {r['corpo_resumo']!r}")
            if r["vazamentos_detectados"]:
                print(f"  Vazamentos      : {r['vazamentos_detectados']}")

    print("\n" + "=" * 78)
    print(f"Resumo: {total_aprovados}/{len(TERMOS_DE_BUSCA)} casos aprovados (sem erro 500 e sem vazamento)")
    print(f"Fim: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 78)

    return 0 if total_aprovados == len(TERMOS_DE_BUSCA) else 1


if __name__ == "__main__":
    sys.exit(main())
