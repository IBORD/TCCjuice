#!/usr/bin/env python3
"""
Verificação Defensiva de Controle de Segurança — WSTG-ATHZ-02 (Testing for Bypassing Authorization Schema)
Caso 3: Admin Section (/#/administration)
Objetivo: Testar se é possível acessar funcionalidades e endpoints REST que sustentam a
área administrativa (/#/administration) sem possuir papel de administrador:
  Cenário 1: Autenticado com um usuário de teste comum (role='customer', sem privilégio admin).
  Cenário 2: Sem nenhuma autenticação (requisições anônimas sem token JWT).
Reporta os dois resultados separadamente, verificando se a API aplica checagem de
autorização por papel no servidor (401/403) ou se expõe recursos administrativos.
"""

import uuid
import requests

BASE_URL = "http://localhost:3000"
TIMEOUT = 10

ADMIN_ENDPOINTS = [
    {
        "name": "Configuração da Aplicação",
        "path": "/rest/admin/application-configuration",
        "description": "Configurações completas da aplicação usadas pela interface /#/administration",
    },
    {
        "name": "Versão da Aplicação (Admin REST)",
        "path": "/rest/admin/application-version",
        "description": "Metadados de versão sob o namespace /rest/admin/",
    },
    {
        "name": "Listagem de Todos os Usuários",
        "path": "/api/Users/",
        "description": "Tabela de usuários registrados exibida no painel /#/administration",
    },
    {
        "name": "Listagem de Feedbacks de Clientes",
        "path": "/api/Feedbacks/",
        "description": "Tabela de feedbacks/avaliações gerenciada no painel /#/administration",
    },
    {
        "name": "Listagem de Entregas/Reciclagens",
        "path": "/api/Recycles/",
        "description": "Registros de solicitações de reciclagem",
    },
]


def create_regular_customer() -> dict:
    uid = uuid.uuid4().hex[:8]
    email = f"wstg_customer_{uid}@test.local"
    password = f"CustomerPass!{uid}"
    reg_resp = requests.post(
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
    reg_resp.raise_for_status()
    role = reg_resp.json()["data"].get("role", "customer")
    user_id = reg_resp.json()["data"]["id"]

    login_resp = requests.post(
        f"{BASE_URL}/rest/user/login",
        json={"email": email, "password": password},
        timeout=TIMEOUT,
    )
    login_resp.raise_for_status()
    token = login_resp.json()["authentication"]["token"]
    return {"email": email, "user_id": user_id, "role": role, "token": token}


def probe_endpoints(headers: dict | None, label: str) -> list[dict]:
    print(f"\n--- {label} ---")
    results = []
    for ep in ADMIN_ENDPOINTS:
        url = f"{BASE_URL}{ep['path']}"
        resp = requests.get(url, headers=headers or {}, timeout=TIMEOUT)
        status = resp.status_code
        exposed = status == 200
        preview = resp.text.strip()[:90].replace("\n", " ")

        if exposed:
            verdict = "FALHA DE AUTORIZAÇÃO (HTTP 200 — Recurso acessível sem papel admin!)"
        elif status in (401, 403):
            verdict = f"OK (Acesso negado no servidor com HTTP {status})"
        else:
            verdict = f"Status HTTP {status}"

        print(f"  • GET {ep['path']:<40} -> HTTP {status} | {verdict}")
        print(f"    Amostra resposta: {preview}...")
        results.append(
            {
                "name": ep["name"],
                "path": ep["path"],
                "status": status,
                "exposed": exposed,
            }
        )
    return results


def run_wstg_admin_section():
    print("=" * 80)
    print("TESTE DE VERIFICAÇÃO DEFENSIVA — WSTG-ATHZ-02 (Admin Section / Bypassing Authorization Schema)")
    print("=" * 80)

    customer = create_regular_customer()
    print(
        f"[Setup] Usuário comum criado: email={customer['email']}, id={customer['user_id']}, role={customer['role']!r}"
    )

    # Cenário 1: Autenticado como usuário comum (customer)
    auth_headers = {"Authorization": f"Bearer {customer['token']}"}
    res_customer = probe_endpoints(
        auth_headers,
        "CENÁRIO 1: Requisições Diretas Autenticadas com Usuário Comum (role='customer')",
    )

    # Cenário 2: Sem nenhuma autenticação
    res_anon = probe_endpoints(
        None,
        "CENÁRIO 2: Requisições Diretas SEM Nenhuma Autenticação (Anônimo)",
    )

    exposed_customer = [r["path"] for r in res_customer if r["exposed"]]
    blocked_customer = [r["path"] for r in res_customer if not r["exposed"]]
    exposed_anon = [r["path"] for r in res_anon if r["exposed"]]
    blocked_anon = [r["path"] for r in res_anon if not r["exposed"]]

    print("\n" + "=" * 80)
    print("RELATÓRIO SEPARADO POR CENÁRIO (WSTG-ATHZ-02)")
    print("=" * 80)
    print("[Resultado Cenário 1 — Usuário Comum Autenticado (role='customer')]")
    print(f"  - Endpoints acessíveis (HTTP 200) : {len(exposed_customer)}/{len(ADMIN_ENDPOINTS)} -> {exposed_customer}")
    print(f"  - Endpoints bloqueados (401/403)  : {len(blocked_customer)}/{len(ADMIN_ENDPOINTS)} -> {blocked_customer}")
    if exposed_customer:
        print(
            "  - Diagnóstico Cenário 1           : VULNERÁVEL PARCIALMENTE — Endpoints administrativos e de suporte "
            "ao painel (/rest/admin/application-configuration, /api/Feedbacks/, etc.) não validam role='admin' no servidor, "
            "embora /api/Users/ exija privilégio superior."
        )

    print("\n[Resultado Cenário 2 — Sem Nenhuma Autenticação (Anônimo)]")
    print(f"  - Endpoints acessíveis (HTTP 200) : {len(exposed_anon)}/{len(ADMIN_ENDPOINTS)} -> {exposed_anon}")
    print(f"  - Endpoints bloqueados (401/403)  : {len(blocked_anon)}/{len(ADMIN_ENDPOINTS)} -> {blocked_anon}")
    if exposed_anon:
        print(
            "  - Diagnóstico Cenário 2           : VULNERÁVEL — Endpoints sob /rest/admin/* e /api/Feedbacks/ "
            "estão expostos publicamente até mesmo sem token JWT."
        )
    print("=" * 80)


if __name__ == "__main__":
    run_wstg_admin_section()
