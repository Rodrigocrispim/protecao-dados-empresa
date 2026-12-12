# Proteção de Dados Internos de uma Empresa

Aplicação simples em Python para proteger **dados internos em repouso (*data at rest*)** — como folhas salariais ou relatórios armazenados localmente — garantindo confidencialidade, gestão segura de chaves e integridade.

## O que o projeto faz

- Gera um par de chaves assimétricas **RSA-2048** (`.pem`).
- Cifra ficheiros internos gerando uma chave simétrica aleatória por ficheiro (**AES-256-GCM**) e protegendo essa chave com **RSA-2048**.
- Calcula e verifica o hash **SHA-256** do ficheiro original para confirmar a integridade.
- Permite simular a adulteração de 1 byte num ficheiro cifrado para demonstrar a deteção de falhas de integridade.
- Inclui um script de **benchmark** para comparar tempos de cifragem/decifragem (**AES-128 vs AES-256** em ficheiros de 100 KB a 50 MB, face ao **RSA-2048** aplicado apenas à chave).

## Arquitetura

O sistema usa **cifragem híbrida** combinada com verificação de integridade:

1. **AES-256-GCM (Simétrica):** cifra o conteúdo do ficheiro. É rápida para ficheiros grandes e inclui autenticação integrada (tag GCM).
2. **RSA-2048 com OAEP-SHA256 (Assimétrica):** cifra apenas a chave AES de 32 bytes. Evita guardar a chave simétrica em texto limpo sem sofrer a lentidão e o limite de tamanho do RSA.
3. **SHA-256 (Hash):** gera a impressão digital do ficheiro original antes da cifragem e compara-a após a decifragem.

Para cada ficheiro protegido são guardados três artefactos separados:
- `<ficheiro>.enc` — *nonce* (12 bytes) + dados cifrados em AES-256-GCM
- `<ficheiro>.key.enc` — chave AES cifrada com a chave pública RSA
- `<ficheiro>.sha256` — hash SHA-256 do ficheiro original

## Estrutura

```text
protecao-dados-empresa/
├── proteger_ficheiro.py          # Script principal (menu no terminal)
├── benchmark.py                  # Testes de desempenho (AES vs RSA)
├── dados_exemplo/
│   └── salarios_2026.csv         # Ficheiro interno fictício para demonstração
├── requirements.txt              # Dependência: cryptography
└── README.md
```

Pastas geradas em execução (ignoradas pelo Git): `chaves/`, `ficheiros_protegidos/` e `ficheiros_recuperados/`.

## Execução

```bash
pip install -r requirements.txt
python3 proteger_ficheiro.py
python3 benchmark.py
```
