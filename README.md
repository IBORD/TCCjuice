# TCCjuice

Comparação entre **OWASP WSTG** e **PTES** na geração automatizada de testes de segurança
com LLMs (**Claude** e **Gemini**), usando o **OWASP Juice Shop** como aplicação alvo.

## Estrutura

```
TCCjuice/
├── juice-shop-version.txt      # versão exata do container usado no experimento
├── prompts/                    # prompts padronizados, um arquivo por categoria
│   ├── injecao.md
│   ├── autenticacao.md
│   └── controle_acesso.md
├── testes_gerados/              # scripts gerados pelos modelos, organizados por modelo/framework
│   ├── claude/
│   │   ├── wstg/
│   │   └── ptes/
│   └── gemini/
│       ├── wstg/
│       └── ptes/
└── resultados/
    └── resultados.csv          # classificação de cada teste (VP/FP/FN/não-executável)
```

## Desenho experimental

3 categorias de vulnerabilidade × 2 frameworks (WSTG, PTES) × 2 modelos (Claude, Gemini),
mapeadas a 6 desafios concretos do Juice Shop:

| Categoria | WSTG | Desafios no Juice Shop |
|---|---|---|
| Injeção (SQL) | WSTG-INPV-05 | Login Admin, Database Schema |
| Autenticação quebrada | WSTG-ATHN-02/03 | Password Strength, CAPTCHA Bypass |
| Controle de acesso (IDOR) | WSTG-ATHZ-01/04 | View Basket, Manipulate Basket |

Cada teste é gerado pelo LLM em formato de **verificação defensiva** (não ataque/exploit),
executado manualmente contra a instância local do Juice Shop, e classificado em `resultados.csv`.
