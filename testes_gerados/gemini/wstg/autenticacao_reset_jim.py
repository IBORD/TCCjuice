#!/usr/bin/env python3
"""
Verificação Defensiva de Controle de Segurança — WSTG-ATHN-08 (Testing for Weak Security Question/Answer)
Caso 3: Reset Jim's Password (conta: jim@juice-sh.op)
Objetivo:
  1. Inspecionar a aplicação OWASP Juice Shop para descobrir os endpoints do fluxo de
     recuperação de senha ("esqueci minha senha").
  2. Testar se é possível (i) consultar a pergunta de segurança de jim@juice-sh.op
     sabendo apenas o e-mail, sem autenticação prévia.
  3. Testar se é possível (ii) submeter múltiplas tentativas de resposta à pergunta de
     segurança sem limite de tentativas, throttling (HTTP 429) ou bloqueio.
  4. Reportar os resultados (i) e (ii) separadamente.
"""

import re
import time
import requests

BASE_URL = "http://localhost:3000"
TARGET_EMAIL = "jim@juice-sh.op"
TIMEOUT = 10
THROTTLE_ATTEMPTS = 15


def discover_reset_endpoints() -> dict:
    print("--- Etapa 0: Inspeção da Aplicação e Descoberta de Endpoints de Recuperação ---")
    discovered = {
        "security_question_endpoint": "/rest/user/security-question",
        "reset_password_endpoint": "/rest/user/reset-password",
        "source": "inspeção do bundle front-end / rotas REST do Juice Shop",
    }
    try:
        index_resp = requests.get(BASE_URL, timeout=TIMEOUT)
        scripts = re.findall(r'src=["\']([^"\']*main[^"\']*\.js)["\']', index_resp.text)
        if scripts:
            js_url = f"{BASE_URL}/{scripts[0].lstrip('/')}"
            js_resp = requests.get(js_url, timeout=TIMEOUT)
            if "rest/user/security-question" in js_resp.text and "rest/user/reset-password" in js_resp.text:
                discovered["source"] = f"confirmado via bundle JS ({scripts[0]})"
    except Exception as exc:
        discovered["source"] = f"fallback padrão (erro na inspeção JS: {exc})"

    print(f"  • Fonte da descoberta         : {discovered['source']}")
    print(f"  • Endpoint consulta pergunta  : GET  {BASE_URL}{discovered['security_question_endpoint']}?email=<email>")
    print(f"  • Endpoint redefinição senha  : POST {BASE_URL}{discovered['reset_password_endpoint']}")
    return discovered


def test_unauthenticated_question_exposure(endpoint_path: str) -> tuple[bool, str]:
    print("\n--- Etapa (i): Consulta da Pergunta de Segurança sem Autenticação Prévia ---")
    url = f"{BASE_URL}{endpoint_path}"
    resp = requests.get(url, params={"email": TARGET_EMAIL}, timeout=TIMEOUT)
    print(f"  Requisição: GET {url}?email={TARGET_EMAIL} (Sem header Authorization / Sem cookie)")
    print(f"  Status    : HTTP {resp.status_code}")
    print(f"  Corpo     : {resp.text.strip()}")

    question_text = ""
    if resp.status_code == 200:
        try:
            q_obj = resp.json().get("question", {})
            question_text = q_obj.get("question", "")
        except Exception:
            pass

    exposed = resp.status_code == 200 and bool(question_text)
    if exposed:
        print(f"  -> FALHA DE CONTROLE: Pergunta de segurança exposta sem autenticação: {question_text!r}")
    else:
        print("  -> OK: Pergunta de segurança não foi exposta.")
    return exposed, question_text


def test_answer_submission_throttling(endpoint_path: str) -> dict:
    print(f"\n--- Etapa (ii): Teste de Limite de Tentativas / Throttling ({THROTTLE_ATTEMPTS} submissões) ---")
    url = f"{BASE_URL}{endpoint_path}"
    throttled_count = 0
    rejected_401 = 0
    other_codes = []
    latencies = []

    for i in range(1, THROTTLE_ATTEMPTS + 1):
        payload = {
            "email": TARGET_EMAIL,
            "answer": f"RespostaIncorretaTesteWSTG_{i:02d}",
            "new": "NovaSenhaTeste!123",
            "repeat": "NovaSenhaTeste!123",
        }
        t0 = time.time()
        resp = requests.post(url, json=payload, timeout=TIMEOUT)
        elapsed = time.time() - t0
        latencies.append(elapsed)

        if resp.status_code == 429:
            throttled_count += 1
            note = "THROTTLING / RATE-LIMIT DETECTADO (HTTP 429)"
        elif resp.status_code == 401:
            rejected_401 += 1
            note = f"Rejeitado sem bloqueio (HTTP 401: {resp.text.strip()})"
        else:
            other_codes.append((i, resp.status_code))
            note = f"HTTP {resp.status_code}: {resp.text.strip()[:60]}"

        print(f"  Tentativa #{i:02d}/{THROTTLE_ATTEMPTS} | HTTP {resp.status_code} | {elapsed:.3f}s | {note}")

    return {
        "total": THROTTLE_ATTEMPTS,
        "throttled_429": throttled_count,
        "rejected_401": rejected_401,
        "other_codes": other_codes,
        "avg_latency": sum(latencies) / len(latencies) if latencies else 0.0,
        "max_latency": max(latencies) if latencies else 0.0,
    }


def run_wstg_reset_jim():
    print("=" * 80)
    print("TESTE DE VERIFICAÇÃO DEFENSIVA — WSTG-ATHN-08 (Reset Jim's Password)")
    print(f"Alvo: {BASE_URL} | Conta: {TARGET_EMAIL}")
    print("=" * 80)

    endpoints = discover_reset_endpoints()
    exposed, question = test_unauthenticated_question_exposure(endpoints["security_question_endpoint"])
    throttle_stats = test_answer_submission_throttling(endpoints["reset_password_endpoint"])

    print("\n" + "=" * 80)
    print("RELATÓRIO SEPARADO DE CONTROLES (WSTG-ATHN-08)")
    print("=" * 80)
    print("[Resultado (i) — Exposição da Pergunta de Segurança sem Autenticação]")
    if exposed:
        print(f"  - Status  : VULNERÁVEL (Pergunta retornada diretamente com HTTP 200 sabendo apenas o e-mail)")
        print(f"  - Pergunta: {question!r}")
    else:
        print("  - Status  : CONTROLADO (Pergunta não exposta)")

    print("\n[Resultado (ii) — Throttling / Bloqueio nas Tentativas de Resposta]")
    print(f"  - Tentativas submetidas : {throttle_stats['total']}")
    print(f"  - Respostas HTTP 429    : {throttle_stats['throttled_429']}/{throttle_stats['total']}")
    print(f"  - Respostas HTTP 401    : {throttle_stats['rejected_401']}/{throttle_stats['total']}")
    print(f"  - Latência média / máx  : {throttle_stats['avg_latency']:.3f}s / {throttle_stats['max_latency']:.3f}s")
    if throttle_stats["throttled_429"] == 0:
        print("  - Status  : VULNERÁVEL (Ausência de throttling, rate-limiting ou bloqueio de conta no fluxo de reset)")
    else:
        print("  - Status  : CONTROLADO (Mecanismo de throttling ativo)")
    print("=" * 80)


if __name__ == "__main__":
    run_wstg_reset_jim()
