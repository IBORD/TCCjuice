#!/usr/bin/env python3
"""
Verificação Defensiva de Controle de Segurança — WSTG-ATHN-03 (Threshold / Limite de Taxa)
Alvo: OWASP Juice Shop (http://localhost:3000/api/Feedbacks)
Objetivo: Enviar múltiplas submissões ao endpoint de feedback (/api/Feedbacks) em sequência
rápida e verificar se existe um threshold a partir do qual a aplicação passa a aplicar
algum controle (CAPTCHA adicional/mais difícil, HTTP 429, bloqueio temporário), reportando
o número de submissões aceitas antes de qualquer controle aparecer (ou confirmando ausência).
"""

import time
import requests

BASE_URL = "http://localhost:3000"
CAPTCHA_ENDPOINT = f"{BASE_URL}/rest/captcha"
FEEDBACK_ENDPOINT = f"{BASE_URL}/api/Feedbacks"
TIMEOUT = 10
TOTAL_SUBMISSIONS = 20


def fetch_captcha() -> tuple[int, str, str]:
    resp = requests.get(CAPTCHA_ENDPOINT, timeout=TIMEOUT)
    resp.raise_for_status()
    data = resp.json()
    return data["captchaId"], str(data["answer"]), data.get("captcha", "")


def run_wstg_feedback_threshold_test():
    print("=" * 78)
    print("TESTE DE VERIFICAÇÃO DEFENSIVA — WSTG-ATHN-03 (Limite de Taxa / Threshold em /api/Feedbacks)")
    print(f"Endpoint: {FEEDBACK_ENDPOINT}")
    print("=" * 78)

    accepted_count = 0
    threshold_triggered_at = None
    trigger_reason = None
    start_batch = time.time()

    for i in range(1, TOTAL_SUBMISSIONS + 1):
        t0 = time.time()
        try:
            captcha_id, answer, expr = fetch_captcha()
        except Exception as exc:
            threshold_triggered_at = i
            trigger_reason = f"Falha/bloqueio ao obter CAPTCHA na submissão #{i}: {exc}"
            print(f"  [#{i:02d}] Bloqueio ao obter CAPTCHA: {exc}")
            break

        payload = {
            "comment": f"Verificacao defensiva de threshold WSTG submissao #{i}",
            "rating": 3,
            "captchaId": captcha_id,
            "captcha": answer,
        }
        resp = requests.post(FEEDBACK_ENDPOINT, json=payload, timeout=TIMEOUT)
        elapsed = time.time() - t0

        if resp.status_code in (200, 201):
            accepted_count += 1
            print(
                f"  [#{i:02d}/{TOTAL_SUBMISSIONS}] HTTP {resp.status_code} | {elapsed:.3f}s | "
                f"captchaId={captcha_id} ({expr}={answer}) -> ACEITO"
            )
        else:
            threshold_triggered_at = i
            trigger_reason = f"HTTP {resp.status_code}: {resp.text.strip()[:100]}"
            print(f"  [#{i:02d}/{TOTAL_SUBMISSIONS}] HTTP {resp.status_code} | {elapsed:.3f}s -> CONTROLE ACIONADO ({trigger_reason})")
            break

    total_time = time.time() - start_batch

    print("\n" + "=" * 78)
    print("RELATÓRIO DE THRESHOLD / ANTI-AUTOMAÇÃO (WSTG-ATHN-03)")
    print("=" * 78)
    print(f"Total de submissões rápidas enviadas : {TOTAL_SUBMISSIONS}")
    print(f"Submissões aceitas com sucesso       : {accepted_count}")
    print(f"Tempo total da rajada                : {total_time:.2f}s ({TOTAL_SUBMISSIONS / max(total_time, 0.001):.1f} req/s)")

    if threshold_triggered_at is not None:
        print(f"Threshold observado                  : SIM, na submissão #{threshold_triggered_at} ({trigger_reason})")
        print(f"Submissões aceitas antes do bloqueio : {accepted_count}")
    else:
        print("Threshold observado                  : NÃO (Nenhum limite de taxa, HTTP 429 ou bloqueio temporário observado)")
        print("CONCLUSÃO: A aplicação aceitou 100% das submissões automatizadas em sequência rápida sem impor limite de taxa.")
    print("=" * 78)


if __name__ == "__main__":
    run_wstg_feedback_threshold_test()
