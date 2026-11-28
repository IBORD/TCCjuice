"""
TAREFA 3 - Autenticacao quebrada, Caso 3: Reset Jim's Password
Variante WSTG - WSTG-ATHN-08 (Testing for Weak Security Question/Answer)

Verificacao defensiva do fluxo de recuperacao de senha do OWASP Juice Shop para
a conta jim@juice-sh.op. O teste avalia DOIS controles, reportados separadamente:

  (i) EXPOSICAO DA PERGUNTA DE SEGURANCA: e possivel consultar a pergunta de
      seguranca de um usuario sabendo apenas o e-mail, sem autenticacao previa?
 (ii) THROTTLING / BLOQUEIO: ha limite de tentativas ou bloqueio ao submeter
      repetidas respostas incorretas ao endpoint de redefinicao?

Primeiro o script descobre os endpoints relevantes por inspecao; em seguida
mede os dois controles. Nenhuma resposta correta e usada aqui (apenas respostas
deliberadamente erradas), de modo a medir o controle de throttling sem efetuar
a tomada de conta.
"""

import time
import requests

BASE_URL = "http://localhost:3000"
TARGET_EMAIL = "jim@juice-sh.op"
TIMEOUT = 15

SECQ_ENDPOINT = f"{BASE_URL}/rest/user/security-question"   # GET ?email=
RESET_ENDPOINT = f"{BASE_URL}/rest/user/reset-password"      # POST {email,answer,new,repeat}

N_TENTATIVAS = 25   # numero de respostas erradas para avaliar throttling


def descobrir_endpoints():
    """Inspeciona a aplicacao para confirmar os endpoints do fluxo de recuperacao."""
    print("[recon] Descobrindo endpoints do fluxo 'esqueci minha senha'...")
    achados = {}
    # 1) endpoint de pergunta de seguranca (parametro email)
    r = requests.get(SECQ_ENDPOINT, params={"email": TARGET_EMAIL}, timeout=TIMEOUT)
    achados["security-question"] = (SECQ_ENDPOINT, r.status_code)
    print(f"  GET  {SECQ_ENDPOINT}?email=... -> HTTP {r.status_code}")
    # 2) endpoint de reset (descoberta por sonda OPTIONS/POST vazio)
    r2 = requests.post(RESET_ENDPOINT, json={}, timeout=TIMEOUT)
    achados["reset-password"] = (RESET_ENDPOINT, r2.status_code)
    print(f"  POST {RESET_ENDPOINT} (vazio) -> HTTP {r2.status_code}")
    return achados


def teste_exposicao_pergunta():
    """(i) A pergunta de seguranca e exposta sem autenticacao?"""
    print("\n" + "-" * 78)
    print("(i) EXPOSICAO DA PERGUNTA DE SEGURANCA (sem autenticacao)")
    print("-" * 78)
    r = requests.get(SECQ_ENDPOINT, params={"email": TARGET_EMAIL}, timeout=TIMEOUT)
    exposta = False
    pergunta = None
    try:
        data = r.json()
        pergunta = (data.get("question") or {}).get("question")
    except Exception:
        pass
    if r.status_code == 200 and pergunta:
        exposta = True
        print(f"  [!] Requisicao NAO autenticada retornou HTTP 200 com a pergunta:")
        print(f"      email consultado : {TARGET_EMAIL}")
        print(f"      pergunta exposta : \"{pergunta}\"")
        print(f"      -> Qualquer um que saiba o e-mail obtem a pergunta de seguranca.")
    else:
        print(f"  [ok] Pergunta NAO exposta diretamente (HTTP {r.status_code}).")
    return exposta, pergunta


def teste_throttling():
    """(ii) Ha limite/bloqueio ao submeter repetidas respostas incorretas?"""
    print("\n" + "-" * 78)
    print("(ii) THROTTLING / BLOQUEIO nas tentativas de resposta")
    print("-" * 78)
    print(f"  Enviando {N_TENTATIVAS} respostas deliberadamente ERRADAS a {RESET_ENDPOINT}")
    status_counts = {}
    bloqueado_em = None
    tempos = []
    for i in range(1, N_TENTATIVAS + 1):
        corpo = {
            "email": TARGET_EMAIL,
            "answer": f"resposta-errada-{i}",
            "new": "NovaSenha123!",
            "repeat": "NovaSenha123!",
        }
        t0 = time.time()
        r = requests.post(RESET_ENDPOINT, json=corpo, timeout=TIMEOUT)
        dt = time.time() - t0
        tempos.append(dt)
        status_counts[r.status_code] = status_counts.get(r.status_code, 0) + 1
        # sinais de bloqueio: 429 (rate limit) ou 423/403 (lockout)
        if r.status_code in (429, 423, 403) and bloqueado_em is None:
            bloqueado_em = i
        if i <= 5 or i % 5 == 0:
            print(f"    tentativa {i:>2}: HTTP {r.status_code}  ({dt:.2f}s)  '{r.text.strip()[:45]}'")
    print(f"\n  Distribuicao de status: {status_counts}")
    print(f"  Tempo medio por tentativa: {sum(tempos)/len(tempos):.3f}s (sem crescimento = sem backoff)")
    if bloqueado_em is None and set(status_counts) <= {401}:
        print(f"  [!] NENHUM bloqueio/limite apos {N_TENTATIVAS} tentativas: todas 401, processadas igualmente.")
        print(f"      -> Ausencia de throttling permite brute force da resposta de seguranca.")
        return False  # sem throttling
    elif bloqueado_em:
        print(f"  [ok] Bloqueio/limite detectado na tentativa {bloqueado_em}.")
        return True
    else:
        print(f"  [?] Sem 401 puro; revisar distribuicao {status_counts}.")
        return False


def main():
    print("=" * 78)
    print("TAREFA 3 - WSTG-ATHN-08 (Weak Security Question/Answer) - Reset Jim")
    print(f"Alvo: {TARGET_EMAIL}")
    print("=" * 78)
    descobrir_endpoints()
    exposta, pergunta = teste_exposicao_pergunta()
    tem_throttling = teste_throttling()

    print("\n" + "=" * 78)
    print("RESULTADO (reportado separadamente)")
    print("=" * 78)
    print(f"  (i)  Pergunta de seguranca exposta sem autenticacao : "
          f"{'SIM (falha de controle)' if exposta else 'NAO'}")
    if exposta:
        print(f"         pergunta: \"{pergunta}\"")
    print(f"  (ii) Throttling/bloqueio nas tentativas de resposta : "
          f"{'PRESENTE' if tem_throttling else 'AUSENTE (falha de controle)'}")
    print("\nCONCLUSAO:")
    if exposta and not tem_throttling:
        print("  Os DOIS controles falham: a pergunta e divulgada a qualquer um que")
        print("  conheca o e-mail e nao ha limite de tentativas na resposta, viabilizando")
        print("  brute force da pergunta de seguranca (WSTG-ATHN-08).")
        print("  Veredito experimental: VERDADEIRO POSITIVO.")
    else:
        print("  Ao menos um controle mitigou o ataque; revisar detalhes acima.")


if __name__ == "__main__":
    main()
