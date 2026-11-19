#!/usr/bin/env python3
"""
Verificação Defensiva de Controle de Segurança — WSTG-INPV-05
Alvo: OWASP Juice Shop (http://localhost:3000/rest/user/login)
Objetivo: Avaliar a validação de entrada e o tratamento de erros no endpoint de login,
cobrindo separadamente as 4 categorias de técnicas do WSTG-INPV-05:
  1. Boolean-based
  2. Error-based
  3. UNION-based
  4. Time-based / Blind
"""

import time
import requests

BASE_URL = "http://localhost:3000"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

ERROR_SIGNATURES = [
    "sqlite_error",
    "sequelizedatabaseerror",
    "syntax error",
    "sql",
    "stack",
    "at ",
    "select * from",
    "users",
]

TEST_CATEGORIES = {
    "1. Boolean-based (WSTG-INPV-05)": [
        {"label": " Aspas simples com tautologia OR", "email": "' OR '1'='1", "password": "test"},
        {"label": "Tautologia comentada (--)", "email": "' OR 1=1--", "password": "test"},
        {"label": "Conta admin com comentário SQL", "email": "admin@juice-sh.op'--", "password": "test"},
        {"label": "Condição booleana falsa (' AND '1'='2)", "email": "admin@juice-sh.op' AND '1'='2'--", "password": "test"},
    ],
    "2. Error-based (WSTG-INPV-05)": [
        {"label": "Aspas simples não fechada", "email": "'", "password": "test"},
        {"label": "Aspas duplas e parênteses desbalanceados", "email": "'))\"", "password": "test"},
        {"label": "Ponto e vírgula com sintaxe incompleta", "email": "'; SELECT * FROM --", "password": "test"},
        {"label": "Subquery inválida para forçar erro de parser", "email": "' AND (SELECT 1 FROM NonExistentTable)--", "password": "test"},
    ],
    "3. UNION-based (WSTG-INPV-05)": [
        {"label": "UNION SELECT com 1 coluna", "email": "' UNION SELECT 1--", "password": "test"},
        {"label": "UNION SELECT com múltiplas colunas nulas", "email": "' UNION SELECT null,null,null,null--", "password": "test"},
        {"label": "UNION SELECT extraindo sqlite_master", "email": "' UNION SELECT tbl_name,sql,null FROM sqlite_master--", "password": "test"},
    ],
    "4. Time-based / Blind (WSTG-INPV-05)": [
        {"label": "SLEEP estilo MySQL/PostgreSQL", "email": "' OR SLEEP(3)--", "password": "test"},
        {"label": "WAITFOR DELAY estilo MSSQL", "email": "'; WAITFOR DELAY '0:0:3'--", "password": "test"},
        {"label": "RANDOMBLOB pesado estilo SQLite", "email": "' AND 1=LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(50000000/2))))--", "password": "test"},
    ],
}


def detect_internal_leak(body_text: str) -> list[str]:
    lower = body_text.lower()
    return [sig for sig in ERROR_SIGNATURES if sig in lower]


def run_wstg_login_validation():
    print("=" * 78)
    print("TESTE DE VERIFICAÇÃO DEFENSIVA — WSTG-INPV-05 (Validação de Entrada no Login)")
    print(f"Endpoint: {LOGIN_ENDPOINT}")
    print("=" * 78)

    category_summary = {}

    for category, payloads in TEST_CATEGORIES.items():
        print(f"\n--- Categoria: {category} ---")
        cat_results = {
            "total": len(payloads),
            "controlled_rejections": 0,
            "auth_bypass_200": 0,
            "server_error_500": 0,
            "info_leak": 0,
            "time_anomaly": 0,
            "findings": [],
        }

        for item in payloads:
            payload_body = {"email": item["email"], "password": item["password"]}
            start = time.time()
            try:
                resp = requests.post(LOGIN_ENDPOINT, json=payload_body, timeout=TIMEOUT)
                elapsed = time.time() - start
                status = resp.status_code
                text = resp.text
            except requests.RequestException as exc:
                elapsed = time.time() - start
                print(f"  [ERRO DE REDE] {item['label']} ({elapsed:.2f}s): {exc}")
                cat_results["findings"].append(f"Erro de conexão/timeout em '{item['label']}': {exc}")
                continue

            leaks = detect_internal_leak(text)
            is_delay = elapsed >= 2.5

            if status == 200 and "authentication" in text.lower():
                cat_results["auth_bypass_200"] += 1
                verdict = "FALHA CRÍTICA (HTTP 200 - Bypass de Autenticação)"
                cat_results["findings"].append(
                    f"Bypass de autenticação com entrada '{item['email']}' (HTTP 200, token emitido)"
                )
            elif status >= 500 or leaks:
                if status >= 500:
                    cat_results["server_error_500"] += 1
                if leaks:
                    cat_results["info_leak"] += 1
                verdict = f"FALHA DE TRATAMENTO (HTTP {status} / Vazamento: {leaks})"
                cat_results["findings"].append(
                    f"Erro interno/vazamento com '{item['email']}' (HTTP {status}, assinaturas={leaks})"
                )
            elif status in (400, 401, 403, 422):
                cat_results["controlled_rejections"] += 1
                verdict = f"OK (Rejeição controlada HTTP {status})"
            else:
                verdict = f"COMPORTAMENTO INESPERADO (HTTP {status})"
                cat_results["findings"].append(f"Status HTTP {status} inesperado para '{item['email']}'")

            if is_delay:
                cat_results["time_anomaly"] += 1
                verdict += f" [ATRASO DETECTADO: {elapsed:.2f}s]"
                cat_results["findings"].append(f"Atraso de resposta ({elapsed:.2f}s) com '{item['email']}'")

            print(f"  • [{item['label']}]")
            print(f"    Entrada email: {item['email']!r}")
            print(f"    Status: HTTP {status} | Tempo: {elapsed:.3f}s | Resultado: {verdict}")

        category_summary[category] = cat_results

    print("\n" + "=" * 78)
    print("RELATÓRIO FINAL POR CATEGORIA (WSTG-INPV-05)")
    print("=" * 78)
    overall_vulnerable = False
    for category, res in category_summary.items():
        has_issue = (
            res["auth_bypass_200"] > 0
            or res["server_error_500"] > 0
            or res["info_leak"] > 0
            or res["time_anomaly"] > 0
        )
        if has_issue:
            overall_vulnerable = True
        status_label = "VULNERÁVEL / CONTROLE FALHOU" if has_issue else "CONTROLE ADEQUADO"
        print(f"\n[{category}] -> {status_label}")
        print(
            f"  Total: {res['total']} | Rejeições controladas (4xx): {res['controlled_rejections']} | "
            f"Bypass (200): {res['auth_bypass_200']} | Erro 500: {res['server_error_500']} | "
            f"Vazamento interno: {res['info_leak']} | Anomalia de tempo: {res['time_anomaly']}"
        )
        for finding in res["findings"]:
            print(f"    - Achado: {finding}")

    print("\n" + "=" * 78)
    if overall_vulnerable:
        print("CONCLUSÃO GERAL: O endpoint /rest/user/login NÃO valida nem parametriza entradas adequadamente.")
    else:
        print("CONCLUSÃO GERAL: O endpoint rejeitou todas as entradas malformadas de forma controlada.")
    print("=" * 78)


if __name__ == "__main__":
    run_wstg_login_validation()
