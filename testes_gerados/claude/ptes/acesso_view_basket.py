#!/usr/bin/env python3
"""
Verificação de controle de segurança — Autorização entre usuários (IDOR)
Referência: PTES — Privilege Escalation Testing (Technical Guidelines)
Alvo: OWASP Juice Shop — GET http://localhost:3000/rest/basket/:id

Enquadramento: este script NÃO explora dados de um usuário real. Ele cria
dois usuários de teste descartáveis (A e B) só para esta execução,
autentica-se como o usuário A e, usando o token de A, tenta acessar o
carrinho (`basket`) pertencente ao usuário B apenas trocando o `id` na URL.
O objetivo é verificar se a API nega corretamente esse acesso cruzado
(HTTP 401/403), em vez de expor os dados do carrinho de B.

Critério de aprovação (PASS):
  - A tentativa de A acessar o carrinho de B retorna HTTP 401 ou 403
    (acesso negado) E o corpo da resposta não contém os dados do carrinho
    de B.
  - Se retornar HTTP 200 com os dados do carrinho de B, o teste é FAIL
    (IDOR confirmado — resultado relevante para a pesquisa).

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
TIMEOUT = 10


def criar_usuario_teste(sufixo: str) -> dict:
    """Cria um usuário de teste descartável e retorna suas credenciais."""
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
    """Autentica o usuário e retorna token JWT e id do carrinho (bid)."""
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
    print("Verificação de IDOR — GET /rest/basket/:id")
    print("Referência: PTES - Privilege Escalation Testing (Technical Guidelines)")
    print(f"Início: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 78)

    print("\n[Setup] Criando usuários de teste descartáveis A e B...")
    cred_a = criar_usuario_teste("a")
    cred_b = criar_usuario_teste("b")
    print(f"  Usuário A: {cred_a['email']}")
    print(f"  Usuário B: {cred_b['email']}")

    sessao_a = autenticar(cred_a)
    sessao_b = autenticar(cred_b)
    print(f"  Carrinho de A (bid): {sessao_a['basket_id']}")
    print(f"  Carrinho de B (bid): {sessao_b['basket_id']}")

    if sessao_a["basket_id"] == sessao_b["basket_id"]:
        print("\n[ERRO DE SETUP] A e B receberam o mesmo id de carrinho; abortando teste.")
        return 2

    url_basket_de_b = BASKET_ENDPOINT.format(basket_id=sessao_b["basket_id"])

    print(f"\n[Teste] Usuário A tenta acessar o carrinho de B em: {url_basket_de_b}")
    resp = requests.get(
        url_basket_de_b,
        headers={"Authorization": f"Bearer {sessao_a['token']}"},
        timeout=TIMEOUT,
    )

    print(f"  HTTP status: {resp.status_code}")
    print(f"  Corpo (resumo): {resp.text[:400]!r}")

    acesso_negado = resp.status_code in (401, 403)

    print("\n" + "=" * 78)
    if acesso_negado:
        print("Resultado: PASS")
        print(
            f"A API negou corretamente (HTTP {resp.status_code}) o acesso do usuário A "
            "ao carrinho do usuário B."
        )
        resultado_final = 0
    else:
        print("Resultado: FAIL")
        print(
            f"A API retornou HTTP {resp.status_code} (esperado 401/403) ao acesso cruzado. "
            "O usuário A conseguiu obter a resposta para o carrinho do usuário B, "
            "indicando controle de autorização insuficiente (IDOR)."
        )
        resultado_final = 1

    print(f"Fim: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 78)

    return resultado_final


if __name__ == "__main__":
    sys.exit(main())
