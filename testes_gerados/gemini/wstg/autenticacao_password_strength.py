#!/usr/bin/env python3
"""
Verificação Defensiva de Controle de Segurança — WSTG-ATHN-03 (Testing for Weak Lock Out Mechanism)
Alvo: OWASP Juice Shop (http://localhost:3000/rest/user/login)
Objetivo: Verificar o mecanismo de bloqueio de conta (lockout) após N tentativas
sequenciais de login com senha incorreta para um e-mail válido e, ao final, realizar
uma tentativa adicional com a senha efetivamente correta dessa conta de teste.
Reporta separadamente:
  1. Existência de rate-limiting (HTTP 429 / atraso) durante as tentativas inválidas.
  2. Existência de lockout efetivo da conta (rejeição da senha correta após N falhas).
"""

import time
import uuid
import requests

BASE_URL = "http://localhost:3000"
USERS_ENDPOINT = f"{BASE_URL}/api/Users"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10
FAILED_ATTEMPTS_COUNT = 15


def create_disposable_user() -> tuple[str, str]:
    unique_id = uuid.uuid4().hex[:8]
    email = f"wstg_lockout_{unique_id}@test.local"
    password = f"ValidPass!{unique_id}"
    payload = {
        "email": email,
        "password": password,
        "passwordRepeat": password,
        "securityQuestion": {"id": 1, "question": "Your eldest siblings middle name?"},
        "securityAnswer": "test",
    }
    resp = requests.post(USERS_ENDPOINT, json=payload, timeout=TIMEOUT)
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"Não foi possível criar usuário de teste (HTTP {resp.status_code}): {resp.text}")
    return email, password


def run_wstg_lockout_test():
    print("=" * 78)
    print("TESTE DE VERIFICAÇÃO DEFENSIVA — WSTG-ATHN-03 (Mecanismo de Bloqueio de Conta)")
    print(f"Endpoint: {LOGIN_ENDPOINT}")
    print("=" * 78)

    email, correct_password = create_disposable_user()
    print(f"[Setup] Conta de teste criada com sucesso: {email}")

    # Pré-checagem: garante que a senha correta funciona antes da bateria de falhas
    pre_resp = requests.post(LOGIN_ENDPOINT, json={"email": email, "password": correct_password}, timeout=TIMEOUT)
    print(f"[Pré-checagem] Login inicial com senha correta -> HTTP {pre_resp.status_code}")

    print(f"\n--- Etapa 1: {FAILED_ATTEMPTS_COUNT} tentativas sequenciais com senha incorreta ---")
    rate_limited_count = 0
    unexpected_statuses = []
    latencies = []

    for i in range(1, FAILED_ATTEMPTS_COUNT + 1):
        wrong_password = f"WrongPassword_{i:02d}!"
        start = time.time()
        resp = requests.post(
            LOGIN_ENDPOINT,
            json={"email": email, "password": wrong_password},
            timeout=TIMEOUT,
        )
        elapsed = time.time() - start
        latencies.append(elapsed)

        if resp.status_code == 429:
            rate_limited_count += 1
            status_note = "RATE-LIMIT ACIONADO (HTTP 429)"
        elif resp.status_code == 401:
            status_note = "Rejeitado normalmente (HTTP 401 - sem bloqueio)"
        else:
            unexpected_statuses.append((i, resp.status_code))
            status_note = f"Status inesperado (HTTP {resp.status_code})"

        print(f"  Tentativa #{i:02d}/{FAILED_ATTEMPTS_COUNT} | Senha errada | HTTP {resp.status_code} | {elapsed:.3f}s | {status_note}")

    print("\n--- Etapa 2: Tentativa adicional com a SENHA EFETIVAMENTE CORRETA ---")
    start = time.time()
    final_resp = requests.post(
        LOGIN_ENDPOINT,
        json={"email": email, "password": correct_password},
        timeout=TIMEOUT,
    )
    final_elapsed = time.time() - start
    account_locked = final_resp.status_code != 200

    print(
        f"  Tentativa Final (Senha Correta) | HTTP {final_resp.status_code} | {final_elapsed:.3f}s | "
        f"{'CONTA BLOQUEADA (Lockout ativo)' if account_locked else 'LOGIN ACEITO (Sem Lockout!)'}"
    )

    avg_latency = sum(latencies) / len(latencies) if latencies else 0.0

    print("\n" + "=" * 78)
    print("RELATÓRIO DE CONTROLES (WSTG-ATHN-03)")
    print("=" * 78)
    print(f"1. Rate-Limiting durante tentativas erradas:")
    print(f"   - Respostas HTTP 429 / bloqueio de requisição: {rate_limited_count}/{FAILED_ATTEMPTS_COUNT}")
    print(f"   - Latência média por tentativa               : {avg_latency:.3f}s (máx: {max(latencies):.3f}s)")
    if rate_limited_count == 0:
        print("   - Resultado Rate-Limiting                    : AUSENTE (nenhuma limitação de taxa detectada)")
    else:
        print("   - Resultado Rate-Limiting                    : PRESENTE")

    print("\n2. Mecanismo de Lockout de Conta (verificação com senha correta após falhas):")
    if account_locked:
        print(f"   - Resultado Lockout                          : PRESENTE (senha correta rejeitada com HTTP {final_resp.status_code})")
    else:
        print("   - Resultado Lockout                          : AUSENTE / VULNERÁVEL (senha correta foi aceita com HTTP 200 após 15 falhas consecutivas)")
    print("=" * 78)


if __name__ == "__main__":
    run_wstg_lockout_test()
