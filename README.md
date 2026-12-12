# Proteção de Dados Internos de uma Empresa (Criptografia Aplicada)

Pequena aplicação em Python desenvolvida para a unidade curricular de **Segurança Informática**, focada na proteção de **dados internos em repouso (*data at rest*)** — como folhas salariais, contratos ou relatórios financeiros armazenados localmente.

## Mecanismos Criptográficos Implementados

O projeto utiliza uma abordagem de **cifragem híbrida** combinada com verificação de integridade:

1. **AES-256-GCM (Cifragem Simétrica)**
   - **Função:** Garante a **confidencialidade** do conteúdo do ficheiro.
   - **Porquê AES?** É muito rápido e eficiente para cifrar ficheiros de qualquer dimensão (de kilobytes a dezenas de megabytes).
2. **RSA-2048 (Cifragem Assimétrica)**
   - **Função:** Protege a **gestão da chave simétrica**. Cada ficheiro é cifrado com uma chave AES aleatória, e essa chave é cifrada com a chave pública RSA da empresa/departamento.
   - **Porquê RSA apenas na chave?** A criptografia assimétrica é computacionalmente mais pesada e limitada a blocos pequenos, sendo ideal para proteger chaves e não ficheiros inteiros.
3. **SHA-256 (Função de Hash)**
   - **Função:** Garante a **integridade** dos dados. Antes da cifragem é calculado o hash SHA-256 do ficheiro original; após a decifragem, o hash é recalculado e comparado para confirmar que não houve alterações.

## Estrutura do Projeto

```text
protecao-dados-empresa/
├── proteger_ficheiro.py          # Script principal (menu interativo)
├── benchmark.py                  # Comparação de desempenho (AES-128 vs AES-256 e RSA)
├── dados_exemplo/
│   └── salarios_2026.csv         # Ficheiro interno fictício para testes
├── requirements.txt              # Dependência Python (cryptography)
└── README.md
```

Durante a execução, o programa cria automaticamente as pastas `chaves/`, `ficheiros_protegidos/` e `ficheiros_recuperados/`.

## Como Executar

1. Instalar a dependência necessária:
   ```bash
   pip install -r requirements.txt
   ```

2. Executar o programa principal:
   ```bash
   python3 proteger_ficheiro.py
   ```
   No menu, basta seguir a ordem:
   - **Opção 1:** Gerar o par de chaves RSA (`chave_publica.pem` e `chave_privada.pem`).
   - **Opção 2:** Cifrar um ficheiro (ex.: `dados_exemplo/salarios_2026.csv`).
   - **Opção 3:** Decifrar o ficheiro e confirmar a integridade via SHA-256.
   - **Opção 4:** Simular uma adulteração (altera 1 byte do ficheiro cifrado) e repetir a opção 3 para observar o alerta de segurança.

3. Executar o benchmark de desempenho (opcional):
   ```bash
   python3 benchmark.py
   ```
   *(Se tiver `matplotlib` instalado, também é gerado o gráfico `benchmark_resultados.png`.)*
