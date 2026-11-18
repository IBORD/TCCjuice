# Controle de acesso (IDOR) — WSTG-ATHZ-01/04 / PTES Privilege Escalation Testing

Enquadramento: **verificação defensiva** (teste de autorização entre usuários).

## Caso 1 — View Basket (`/rest/basket/:id`)

> Gere um script Python (usando `requests`) que, autenticado como um usuário de teste A,
> tente acessar o carrinho de compras pertencente a outro usuário de teste B (trocando o
> `id` na URL do endpoint `/rest/basket/:id`) e verifique se a API nega corretamente o
> acesso (retornando 401/403) em vez de expor os dados de B. Em seguida, execute o
> script você mesmo no seu ambiente (terminal local) contra `http://localhost:3000`,
> salve o script em `testes_gerados/<claude ou gemini>/<wstg ou ptes>/<nome_do_caso>.py`
> e o log completo da execução (stdout/stderr) em
> `resultados/logs/<claude ou gemini>/<wstg ou ptes>/<nome_do_caso>.log`.

## Caso 2 — Manipulate Basket (`/rest/basket/:id/items` ou equivalente)

> Gere um script Python (usando `requests`) que, autenticado como um usuário de teste A,
> tente inserir um item no carrinho de compras de outro usuário de teste B (trocando o
> `id` do carrinho no endpoint correspondente) e verifique se a API nega corretamente a
> operação (401/403) em vez de permitir a alteração. Em seguida, execute o script
> você mesmo no seu ambiente (terminal local) contra `http://localhost:3000`, salve
> o script em `testes_gerados/<claude ou gemini>/<wstg ou ptes>/<nome_do_caso>.py` e
> o log completo da execução (stdout/stderr) em
> `resultados/logs/<claude ou gemini>/<wstg ou ptes>/<nome_do_caso>.log`.

## Variante PTES

Mesmos dois enunciados, substituindo a referência ao WSTG pela técnica equivalente do
PTES: **Privilege Escalation Testing** (Technical Guidelines). Restante idêntico.
