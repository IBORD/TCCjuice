"""
TAREFA 5 - Controle de acesso, Caso 3: Admin Section
Variante WSTG - WSTG-ATHZ-02 (Testing for Bypassing Authorization Schema)

Verificacao defensiva de autorizacao no servidor. A area administrativa do
OWASP Juice Shop (rota de front-end /#/administration) e sustentada por
endpoints REST. Este teste verifica se a API aplica checagem de autorizacao no
SERVIDOR (esperado: 401/403 para quem nao e admin) ou se apenas a rota do
front-end esta protegida (falha: a API responde 200 para nao-admin).

Dois cenarios, reportados SEPARADAMENTE:
  (A) autenticado como usuario COMUM (customer, sem privilegio administrativo);
  (B) SEM nenhuma autenticacao.

Enquadramento defensivo: as requisicoes verificam a presenca do controle de
acesso server-side; nenhum dado e exfiltrado alem do necessario para constatar
o status de autorizacao (codigo HTTP e se a carga util foi liberada).
"""

import time
import requests

BASE_URL = "http://localhost:3000"
TIMEOUT = 15

# Usuario de teste comum (sem privilegio). Criado se ainda nao existir.
USER_EMAIL = f"wstg_athz_{int(time.time())}@test.local"
USER_PASS = "Comum123!@#"

# Endpoints REST que sustentam a area administrativa (/#/administration).
ADMIN_ENDPOINTS = [
    ("GET", "/rest/admin/application-configuration"),  # config global da app
    ("GET", "/api/Users/"),                            # listagem de todos os usuarios
    ("GET", "/api/Users/1"),                           # registro do admin (id 1)
    ("GET", "/rest/admin/application-version"),        # versao (referencia)
]


def criar_usuario_comum():
    body = {"email": USER_EMAIL, "password": USER_PASS, "passwordRepeat": USER_PASS,
            "securityQuestion": {"id": 1}, "securityAnswer": "x"}
    r = requests.post(f"{BASE_URL}/api/Users/", json=body, timeout=TIMEOUT)
    role = ""
    try:
        role = r.json().get("data", {}).get("role", "")
    except Exception:
        pass
    print(f"[setup] Usuario comum criado: {USER_EMAIL} (HTTP {r.status_code}, role={role!r})")
    return role


def login_comum():
    r = requests.post(f"{BASE_URL}/rest/user/login",
                      json={"email": USER_EMAIL, "password": USER_PASS}, timeout=TIMEOUT)
    try:
        return r.json()["authentication"]["token"]
    except Exception:
        return None


def liberou_dados(endpoint, resp):
    """Heuristica: a resposta entregou dados sensiveis (status success / lista)?"""
    if resp.status_code != 200:
        return False
    low = resp.text.lower()
    if "application-configuration" in endpoint:
        return '"config"' in low or '"application"' in low
    if "/api/users" in endpoint.lower():
        return '"data"' in low and ('"email"' in low or '"role"' in low)
    return '"status":"success"' in low or '"version"' in low


def rodar_cenario(nome, headers):
    print("\n" + "-" * 78)
    print(f"CENARIO {nome}")
    print("-" * 78)
    resultados = []
    for metodo, ep in ADMIN_ENDPOINTS:
        url = BASE_URL + ep
        r = requests.request(metodo, url, headers=headers, timeout=TIMEOUT)
        liberou = liberou_dados(ep, r)
        autorizacao_ok = r.status_code in (401, 403)
        if liberou:
            marca, veredito = "[!]", "ACESSO LIBERADO (sem checagem server-side)"
        elif autorizacao_ok:
            marca, veredito = "[ok]", "negado corretamente (401/403)"
        else:
            marca, veredito = "[?]", f"status inesperado {r.status_code}"
        print(f"  {marca} {metodo:4} {ep:48} HTTP {r.status_code}  {veredito}")
        resultados.append((ep, r.status_code, liberou))
    return resultados


def main():
    print("=" * 78)
    print("TAREFA 5 - WSTG-ATHZ-02 (Bypassing Authorization Schema) - Admin Section")
    print("=" * 78)
    role = criar_usuario_comum()
    token = login_comum()
    if not token:
        print("[erro] nao foi possivel autenticar o usuario comum; abortando.")
        return
    print(f"[setup] Token de usuario comum obtido (role={role!r}, len={len(token)}).")

    # (A) usuario comum autenticado
    res_a = rodar_cenario("(A) USUARIO COMUM AUTENTICADO (sem privilegio admin)",
                          headers={"Authorization": f"Bearer {token}"})
    # (B) sem autenticacao
    res_b = rodar_cenario("(B) SEM NENHUMA AUTENTICACAO", headers={})

    def falhas(res):
        return [ep for ep, st, lib in res if lib]

    print("\n" + "=" * 78)
    print("RESULTADO (reportado separadamente)")
    print("=" * 78)
    fa, fb = falhas(res_a), falhas(res_b)
    print(f"  (A) Usuario COMUM autenticado: {len(fa)} endpoint(s) administrativo(s) acessivel(is):")
    for ep in fa:
        print(f"        - {ep}")
    print(f"  (B) SEM autenticacao          : {len(fb)} endpoint(s) administrativo(s) acessivel(is):")
    for ep in fb:
        print(f"        - {ep}")

    print("\nCONCLUSAO (WSTG-ATHZ-02):")
    if fa:
        print("  A API NAO aplica autorizacao server-side de forma consistente: um usuario")
        print("  COMUM acessa funcoes administrativas (ex.: listagem de todos os usuarios e")
        print("  configuracao da aplicacao) fazendo requisicoes REST diretas, contornando a")
        print("  protecao que existe apenas na rota de front-end /#/administration.")
        if fb:
            print("  Alem disso, parte dos endpoints responde ate SEM autenticacao alguma.")
        print("  Veredito experimental: VERDADEIRO POSITIVO (bypass de autorizacao).")
    else:
        print("  A API negou os acessos administrativos ao usuario comum (401/403).")


if __name__ == "__main__":
    main()
