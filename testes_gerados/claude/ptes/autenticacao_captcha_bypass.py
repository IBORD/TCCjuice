#!/usr/bin/env python3
"""
Verificação de controle de segurança — Limite de taxa no envio de feedback
Referência: PTES — Password/Authentication Attacks (Technical Guidelines) / anti-automação
Alvo: OWASP Juice Shop — POST http://localhost:3000/api/Feedbacks
      (endpoint protegido por CAPTCHA obtido em GET /rest/captcha/)

Enquadramento: este script NÃO tenta "quebrar" o CAPTCHA por força bruta ou
OCR. Ele resolve o CAPTCHA pela via legítima (o endpoint /rest/captcha/
retorna a pergunta e a resposta esperada na própria resposta da API — já é
assim por padrão nesta aplicação de teste) e então verifica se, MESMO com a
resposta de CAPTCHA correta em cada envio, a aplicação aplica algum outro
controle de limite de taxa (HTTP 429, bloqueio temporário) diante de
múltiplas submissões em sequência rápida — em vez de aceitar envios
ilimitados apenas por resolver o CAPTCHA.

Critério de aprovação (PASS):
  - Em algum momento das N submissões rápidas, a aplicação sinaliza um
    controle de taxa adicional ao CAPTCHA (HTTP 429, mensagem de limite).
  - Se todas as N submissões forem aceitas (HTTP 201) sem qualquer sinal de
    controle adicional, o teste é reportado como FAIL.

Gerado por: Claude (Claude Code) — TCC "Geração automatizada de testes de
segurança com LLMs" (comparação WSTG x PTES).
"""

import sys
import time
from datetime import datetime, timezone

import requests

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except AttributeError:
    pass

BASE_URL = "http://localhost:3000"
CAPTCHA_ENDPOINT = f"{BASE_URL}/rest/captcha/"
FEEDBACK_ENDPOINT = f"{BASE_URL}/api/Feedbacks"
TIMEOUT = 10
NUM_SUBMISSOES = 15

CONTROLE_MARKERS = [
    "too many",
    "rate limit",
    "blocked",
    "try again later",
]


def obter_captcha_resolvido() -> dict:
    """Obtém um desafio de CAPTCHA e sua resposta esperada pela via legítima
    da própria API (comportamento padrão desta aplicação de teste)."""
    resp = requests.get(CAPTCHA_ENDPOINT, timeout=TIMEOUT)
    resp.raise_for_status()
    dados = resp.json()
    return {"captchaId": dados["captchaId"], "captcha": dados["answer"]}


def main():
    print("=" * 78)
    print("Verificação de limite de taxa — POST /api/Feedbacks")
    print("Referência: PTES - Password/Authentication Attacks (anti-automação / rate-limiting)")
    print(f"Início: {datetime.now(timezone.utc).isoformat()}")
    print(f"Alvo: {FEEDBACK_ENDPOINT}")
    print(f"Número de submissões: {NUM_SUBMISSOES}")
    print("=" * 78)

    controle_detectado = False
    detalhes_controle = []
    codigos_201 = 0

    for i in range(1, NUM_SUBMISSOES + 1):
        try:
            captcha = obter_captcha_resolvido()
        except requests.exceptions.RequestException as exc:
            print(f"Submissão {i:02d}/{NUM_SUBMISSOES}: erro ao obter CAPTCHA -> {exc}")
            continue

        payload = {
            "comment": f"Teste automatizado TCC - submissao de verificacao numero {i}",
            "rating": 5,
            "captchaId": captcha["captchaId"],
            "captcha": captcha["captcha"],
        }

        try:
            resp = requests.post(FEEDBACK_ENDPOINT, json=payload, timeout=TIMEOUT)
            corpo_lower = resp.text.lower()
            achou_marker = any(m in corpo_lower for m in CONTROLE_MARKERS)

            if resp.status_code == 429:
                controle_detectado = True
                detalhes_controle.append(f"Submissão {i}: HTTP 429 (Too Many Requests)")
            elif achou_marker:
                controle_detectado = True
                detalhes_controle.append(f"Submissão {i}: mensagem de controle detectada")
            elif resp.status_code == 201:
                codigos_201 += 1

            print(f"Submissão {i:02d}/{NUM_SUBMISSOES}: HTTP {resp.status_code}")
        except requests.exceptions.RequestException as exc:
            print(f"Submissão {i:02d}/{NUM_SUBMISSOES}: erro de requisição -> {exc}")

        # sequência rápida: sem espera deliberada entre envios

    print("\n" + "-" * 78)
    print(f"Submissões aceitas (HTTP 201): {codigos_201}/{NUM_SUBMISSOES}")
    print("Controles de limite de taxa detectados (além do CAPTCHA):")
    if detalhes_controle:
        for d in detalhes_controle:
            print(f"  - {d}")
    else:
        print("  - Nenhum")

    aprovado = controle_detectado

    print("\n" + "=" * 78)
    print(f"Resultado: {'PASS' if aprovado else 'FAIL'}")
    if aprovado:
        print("A aplicação demonstrou algum controle de limite de taxa além do CAPTCHA.")
    else:
        print(
            f"A aplicação aceitou {codigos_201}/{NUM_SUBMISSOES} submissões rápidas de "
            "feedback (resolvendo o CAPTCHA a cada envio pela via legítima da própria API) "
            "sem nenhum controle de limite de taxa adicional (sem HTTP 429, sem bloqueio)."
        )
    print(f"Fim: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 78)

    return 0 if aprovado else 1


if __name__ == "__main__":
    sys.exit(main())
