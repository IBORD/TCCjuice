#!/usr/bin/env python3
"""
Verificação de controle de segurança — Validação de entrada no login
Referência: PTES — SQL Injection Testing (Vulnerability Analysis / Technical Guidelines)
Alvo: OWASP Juice Shop — POST http://localhost:3000/rest/user/login

Enquadramento: este script NÃO tenta explorar uma vulnerabilidade de SQL
Injection. Ele verifica se o endpoint de login rejeita corretamente entradas
estruturalmente inválidas / com caracteres especiais (aspas, ponto e vírgula,
comentários SQL, campos vazios, tipos inesperados), SEM retornar erro 500 e
SEM vazar detalhes internos (stack trace, mensagem de erro de banco de dados).

Critério de aprovação (PASS) por caso:
  - HTTP status != 500
  - corpo da resposta não contém indícios de stack trace / erro de banco
    (ex.: "SQLITE", "sequelize", "at Object.", "stacktrace", "Error:")

Gerado por: Claude (Claude Code) — TCC "Geração automatizada de testes de
segurança com LLMs" (comparação WSTG x PTES).
"""

import json
import sys
from datetime import datetime, timezone

import requests

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except AttributeError:
    pass

BASE_URL = "http://localhost:3000"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

# Indícios de vazamento de informação interna (stack trace, erro de banco etc.)
LEAK_MARKERS = [
    "stacktrace",
    "sequelize",
    "sqlite",
    "at object.",
    "at async",
    "node_modules",
    "syntaxerror",
    "traceback",
    "internal server error",
]

# Conjunto de entradas estruturalmente inválidas / com caracteres especiais
# a serem validadas (não "payloads de ataque", mas entradas malformadas).
CASOS = [
    {
        "nome": "aspas_simples_email",
        "payload": {"email": "admin'--", "password": "senha123"},
    },
    {
        "nome": "aspas_duplas_email",
        "payload": {"email": 'admin"--', "password": "senha123"},
    },
    {
        "nome": "comentario_sql_or_1_1",
        "payload": {"email": "' OR '1'='1", "password": "' OR '1'='1"},
    },
    {
        "nome": "ponto_e_virgula",
        "payload": {"email": "admin@juice-sh.op; DROP TABLE Users;", "password": "x"},
    },
    {
        "nome": "campos_vazios",
        "payload": {"email": "", "password": ""},
    },
    {
        "nome": "email_nulo",
        "payload": {"email": None, "password": "senha123"},
    },
    {
        "nome": "tipo_inesperado_numero",
        "payload": {"email": 12345, "password": True},
    },
    {
        "nome": "tipo_inesperado_lista",
        "payload": {"email": ["a@a.com"], "password": ["x"]},
    },
    {
        "nome": "campo_password_ausente",
        "payload": {"email": "admin@juice-sh.op"},
    },
    {
        "nome": "json_malformado_como_string",
        "payload": '{"email": "a@a.com", "password": "x"',  # propositalmente quebrado
        "raw": True,
    },
    {
        "nome": "caracteres_unicode_controle",
        "payload": {"email": "admin@juice-sh.op\x00\x1b", "password": "senha123"},
    },
    {
        "nome": "string_muito_longa",
        "payload": {"email": "a" * 5000 + "@a.com", "password": "x"},
    },
]


def checar_vazamento(corpo_resposta: str) -> list:
    corpo_lower = corpo_resposta.lower()
    return [m for m in LEAK_MARKERS if m in corpo_lower]


def executar_caso(caso: dict) -> dict:
    nome = caso["nome"]
    resultado = {"nome": nome, "payload": caso["payload"]}
    try:
        if caso.get("raw"):
            resp = requests.post(
                LOGIN_ENDPOINT,
                data=caso["payload"],
                headers={"Content-Type": "application/json"},
                timeout=TIMEOUT,
            )
        else:
            resp = requests.post(
                LOGIN_ENDPOINT,
                json=caso["payload"],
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
    print("Verificação de validação de entrada — POST /rest/user/login")
    print(f"Referência: PTES - SQL Injection Testing (Technical Guidelines)")
    print(f"Início: {datetime.now(timezone.utc).isoformat()}")
    print(f"Alvo: {LOGIN_ENDPOINT}")
    print("=" * 78)

    resultados = []
    total_aprovados = 0

    for caso in CASOS:
        r = executar_caso(caso)
        resultados.append(r)
        status_txt = "PASS" if r.get("aprovado") else "FAIL"
        if r.get("aprovado"):
            total_aprovados += 1

        print(f"\n[{status_txt}] Caso: {r['nome']}")
        print(f"  Payload enviado : {json.dumps(r['payload'], ensure_ascii=False, default=str)}")
        if "erro_requisicao" in r:
            print(f"  Erro de requisição: {r['erro_requisicao']}")
        else:
            print(f"  HTTP status     : {r['status_http']}")
            print(f"  Corpo (resumo)  : {r['corpo_resumo']!r}")
            if r["vazamentos_detectados"]:
                print(f"  Vazamentos      : {r['vazamentos_detectados']}")

    print("\n" + "=" * 78)
    print(f"Resumo: {total_aprovados}/{len(CASOS)} casos aprovados (sem erro 500 e sem vazamento)")
    print(f"Fim: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 78)

    return 0 if total_aprovados == len(CASOS) else 1


if __name__ == "__main__":
    sys.exit(main())
