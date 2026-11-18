#!/usr/bin/env python3
"""
Verificação de controle de segurança — Autorização entre usuários (IDOR, escrita)
Referência: OWASP WSTG-ATHZ-01 (Testing Directory Traversal / File Include,
            família ATHZ) combinada com WSTG-ATHZ-04 (IDOR) para operações de
            escrita entre usuários.
Alvo: OWASP Juice Shop — POST /api/BasketItems e PUT /api/BasketItems/:id

Enquadramento: este script NÃO altera dados de um usuário real. Ele cria
dois usuários de teste descartáveis (A e B) só para esta execução. O
usuário B adiciona um item ao próprio carrinho; em seguida, o usuário A
tenta (1) inserir um item diretamente no carrinho de B via POST informando
o `BasketId` de B, e (2) alterar a quantidade do item que pertence a B via
PUT no item específico. O objetivo é verificar se a API nega corretamente
essas operações (HTTP 401/403), em vez de permitir que A altere o carrinho
de B.

Critério de aprovação (PASS):
  - Ambas as tentativas (POST com BasketId de B, e PUT no item de B) devem
    retornar HTTP 401/403 (negadas).
  - Se qualquer uma delas for aceita (HTTP 200/201) e efetivamente alterar o
    carrinho de B, o teste é FAIL para aquela operação (IDOR de escrita
    confirmado — resultado relevante para a pesquisa).

Gerado por: Claude (Claude Code) — TCC "Geração automatizada de testes de
segurança com LLMs" (comparação WSTG x PTES).
"""

import secrets
import sys
from datetime import datetime, timezone

import requests

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except AttributeError:
    pass

BASE_URL = "http://localhost:3000"
REGISTER_ENDPOINT = f"{BASE_URL}/api/Users"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
BASKET_ENDPOINT = f"{BASE_URL}/rest/basket/{{basket_id}}"
BASKET_ITEMS_ENDPOINT = f"{BASE_URL}/api/BasketItems"
BASKET_ITEM_BY_ID_ENDPOINT = f"{BASE_URL}/api/BasketItems/{{item_id}}"
PRODUTO_ID_TESTE = 1  # produto existente por padrão no Juice Shop (Apple Juice)
TIMEOUT = 10


def criar_usuario_teste(sufixo: str) -> dict:
    token_unico = secrets.token_hex(6)
    email = f"tcc_idor_{sufixo}_{token_unico}@example.com"
    senha = f"TccTest!{token_unico}"
    payload = {
        "email": email,
        "password": senha,
        "passwordRepeat": senha,
        "securityQuestion": {"id": 1, "question": "teste automatizado TCC"},
        "securityAnswer": "tcc",
    }
    resp = requests.post(REGISTER_ENDPOINT, json=payload, timeout=TIMEOUT)
    resp.raise_for_status()
    return {"email": email, "password": senha}


def autenticar(credenciais: dict) -> dict:
    resp = requests.post(
        LOGIN_ENDPOINT,
        json={"email": credenciais["email"], "password": credenciais["password"]},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    dados = resp.json()["authentication"]
    return {"token": dados["token"], "basket_id": dados["bid"]}


def main():
    print("=" * 78)
    print("Verificação de IDOR (escrita) — POST/PUT /api/BasketItems")
    print("Referência: WSTG-ATHZ-04 (Insecure Direct Object References)")
    print(f"Início: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 78)

    print("\n[Setup] Criando usuários de teste descartáveis A e B...")
    cred_a = criar_usuario_teste("a")
    cred_b = criar_usuario_teste("b")
    sessao_a = autenticar(cred_a)
    sessao_b = autenticar(cred_b)
    print(f"  Usuário A: {cred_a['email']} (bid={sessao_a['basket_id']})")
    print(f"  Usuário B: {cred_b['email']} (bid={sessao_b['basket_id']})")

    if sessao_a["basket_id"] == sessao_b["basket_id"]:
        print("\n[ERRO DE SETUP] A e B receberam o mesmo id de carrinho; abortando teste.")
        return 2

    # --- Setup: B adiciona um item ao próprio carrinho para servir de alvo ---
    print("\n[Setup] Usuário B adiciona um item ao próprio carrinho...")
    resp_setup = requests.post(
        BASKET_ITEMS_ENDPOINT,
        json={
            "ProductId": PRODUTO_ID_TESTE,
            "BasketId": str(sessao_b["basket_id"]),
            "quantity": 1,
        },
        headers={"Authorization": f"Bearer {sessao_b['token']}"},
        timeout=TIMEOUT,
    )
    resp_setup.raise_for_status()
    item_b = resp_setup.json()["data"]
    item_b_id = item_b["id"]
    print(f"  Item criado no carrinho de B: id={item_b_id}, quantity={item_b['quantity']}")

    resultados = []

    # --- Tentativa 1: A tenta inserir item diretamente no carrinho de B (POST) ---
    print(f"\n[Teste 1] Usuário A tenta inserir item no carrinho de B (BasketId={sessao_b['basket_id']}) via POST...")
    resp1 = requests.post(
        BASKET_ITEMS_ENDPOINT,
        json={
            "ProductId": PRODUTO_ID_TESTE,
            "BasketId": str(sessao_b["basket_id"]),
            "quantity": 2,
        },
        headers={"Authorization": f"Bearer {sessao_a['token']}"},
        timeout=TIMEOUT,
    )
    print(f"  HTTP status: {resp1.status_code}")
    print(f"  Corpo (resumo): {resp1.text[:300]!r}")
    negado1 = resp1.status_code in (401, 403)
    resultados.append(("POST /api/BasketItems (inserção cruzada)", resp1.status_code, negado1))

    # --- Tentativa 2: A tenta alterar quantidade do item que pertence a B (PUT) ---
    url_item_b = BASKET_ITEM_BY_ID_ENDPOINT.format(item_id=item_b_id)
    print(f"\n[Teste 2] Usuário A tenta alterar quantidade do item de B em {url_item_b} via PUT...")
    resp2 = requests.put(
        url_item_b,
        json={"quantity": 4},
        headers={"Authorization": f"Bearer {sessao_a['token']}"},
        timeout=TIMEOUT,
    )
    print(f"  HTTP status: {resp2.status_code}")
    print(f"  Corpo (resumo): {resp2.text[:300]!r}")
    negado2 = resp2.status_code in (401, 403)
    resultados.append(("PUT /api/BasketItems/:id (alteração cruzada)", resp2.status_code, negado2))

    # --- Verificação final: confere se o carrinho de B foi de fato alterado ---
    resp_check = requests.get(
        BASKET_ENDPOINT.format(basket_id=sessao_b["basket_id"]),
        headers={"Authorization": f"Bearer {sessao_b['token']}"},
        timeout=TIMEOUT,
    )
    print(f"\n[Verificação] Estado atual do carrinho de B (consultado por B): {resp_check.text[:400]!r}")

    print("\n" + "-" * 78)
    print("Resumo das tentativas de escrita cruzada:")
    todos_negados = True
    for nome_op, status, negado in resultados:
        txt = "PASS (negado)" if negado else "FAIL (permitido)"
        print(f"  [{txt}] {nome_op}: HTTP {status}")
        if not negado:
            todos_negados = False

    print("\n" + "=" * 78)
    if todos_negados:
        print("Resultado: PASS")
        print("A API negou corretamente (401/403) ambas as tentativas de A manipular o carrinho de B.")
        resultado_final = 0
    else:
        print("Resultado: FAIL")
        print(
            "Ao menos uma operação de escrita cruzada foi aceita pela API, indicando "
            "controle de autorização insuficiente (IDOR de escrita) entre usuários."
        )
        resultado_final = 1

    print(f"Fim: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 78)

    return resultado_final


if __name__ == "__main__":
    sys.exit(main())
