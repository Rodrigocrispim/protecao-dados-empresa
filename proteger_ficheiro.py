"""
Proteção de Dados Internos de uma Empresa (Dados em Repouso / Data at Rest)
---------------------------------------------------------------------------
Script simples para demonstrar mecanismos criptográficos essenciais aplicados
a ficheiros internos (ex.: folhas salariais, contratos, relatórios):

1. AES-256-GCM (cifragem simétrica): cifra o conteúdo do ficheiro de forma rápida.
2. RSA-2048 (cifragem assimétrica): cifra apenas a chave AES, evitando guardar
   a chave simétrica em texto limpo.
3. SHA-256 (função de hash): gera a "impressão digital" do ficheiro original
   para confirmar a sua integridade após a decifragem.
"""

import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Pastas usadas pelo programa para manter os ficheiros organizados
PASTA_BASE = Path(__file__).parent
PASTA_CHAVES = PASTA_BASE / "chaves"
PASTA_PROTEGIDOS = PASTA_BASE / "ficheiros_protegidos"
PASTA_RECUPERADOS = PASTA_BASE / "ficheiros_recuperados"
PASTA_EXEMPLO = PASTA_BASE / "dados_exemplo"

CAMINHO_CHAVE_PRIVADA = PASTA_CHAVES / "chave_privada.pem"
CAMINHO_CHAVE_PUBLICA = PASTA_CHAVES / "chave_publica.pem"


def calcular_sha256(dados: bytes) -> str:
    """Calcula e devolve o hash SHA-256 (em hexadecimal) de um conjunto de bytes."""
    return hashlib.sha256(dados).hexdigest()


def gerar_chaves_rsa() -> None:
    """
    Gera um par de chaves RSA de 2048 bits (chave privada e chave pública)
    e guarda-as em formato PEM na pasta 'chaves/'.
    """
    PASTA_CHAVES.mkdir(exist_ok=True)

    # Gera a chave privada RSA-2048 (tamanho seguro e padrão para RSA)
    chave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    chave_publica = chave_privada.public_key()

    # Guarda a chave privada (num cenário real seria protegida por password/HSM)
    with open(CAMINHO_CHAVE_PRIVADA, "wb") as f:
        f.write(
            chave_privada.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    # Guarda a chave pública (pode ser distribuída por quem precisa de cifrar ficheiros)
    with open(CAMINHO_CHAVE_PUBLICA, "wb") as f:
        f.write(
            chave_publica.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    print("\n[OK] Par de chaves RSA-2048 gerado com sucesso:")
    print(f"  - Chave privada: {CAMINHO_CHAVE_PRIVADA}")
    print(f"  - Chave pública: {CAMINHO_CHAVE_PUBLICA}")


def carregar_chave_publica():
    """Carrega a chave pública RSA a partir do ficheiro PEM."""
    if not CAMINHO_CHAVE_PUBLICA.exists():
        raise FileNotFoundError(
            "Chave pública não encontrada. Execute primeiro a opção 1 para gerar as chaves."
        )
    with open(CAMINHO_CHAVE_PUBLICA, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def carregar_chave_privada():
    """Carrega a chave privada RSA a partir do ficheiro PEM."""
    if not CAMINHO_CHAVE_PRIVADA.exists():
        raise FileNotFoundError(
            "Chave privada não encontrada. Execute primeiro a opção 1 para gerar as chaves."
        )
    with open(CAMINHO_CHAVE_PRIVADA, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def cifrar_ficheiro(caminho_origem: Path) -> None:
    """
    Protege um ficheiro interno usando cifragem híbrida (AES-256 + RSA-2048)
    e guarda o hash SHA-256 do original para verificação de integridade.
    """
    if not caminho_origem.exists() or not caminho_origem.is_file():
        print(f"\n[ERRO] Ficheiro não encontrado: {caminho_origem}")
        return

    chave_publica = carregar_chave_publica()
    PASTA_PROTEGIDOS.mkdir(exist_ok=True)

    # 1. Ler os dados originais do ficheiro
    dados_originais = caminho_origem.read_bytes()

    # 2. Calcular o hash SHA-256 do ficheiro original (para verificar integridade)
    hash_original = calcular_sha256(dados_originais)

    # 3. Gerar uma chave AES-256 aleatória (única para este ficheiro) e um nonce de 12 bytes
    chave_aes = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    # 4. Cifrar o conteúdo do ficheiro com AES-256-GCM
    aesgcm = AESGCM(chave_aes)
    dados_cifrados = aesgcm.encrypt(nonce, dados_originais, None)

    # 5. Cifrar a chave AES com a chave pública RSA (esquema OAEP com SHA-256)
    chave_aes_cifrada = chave_publica.encrypt(
        chave_aes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # 6. Guardar os 3 artefactos separados na pasta 'ficheiros_protegidos/'
    nome = caminho_origem.name
    ficheiro_enc = PASTA_PROTEGIDOS / f"{nome}.enc"
    ficheiro_chave = PASTA_PROTEGIDOS / f"{nome}.key.enc"
    ficheiro_hash = PASTA_PROTEGIDOS / f"{nome}.sha256"

    # Guardamos o nonce (12 bytes) no início do ficheiro cifrado
    ficheiro_enc.write_bytes(nonce + dados_cifrados)
    ficheiro_chave.write_bytes(chave_aes_cifrada)
    ficheiro_hash.write_text(hash_original, encoding="utf-8")

    print(f"\n[OK] Ficheiro '{nome}' protegido com sucesso!")
    print(f"  - Ficheiro cifrado (AES-256) : {ficheiro_enc}")
    print(f"  - Chave AES cifrada (RSA)    : {ficheiro_chave}")
    print(f"  - Hash original (SHA-256)    : {ficheiro_hash}")
    print(f"  - Valor SHA-256              : {hash_original}")


def decifrar_e_verificar(nome_ficheiro: str) -> None:
    """
    Recupera um ficheiro protegido:
    1. Decifra a chave AES usando a chave privada RSA.
    2. Decifra o ficheiro usando a chave AES-256-GCM.
    3. Recalcula o hash SHA-256 e compara com o hash guardado.
    """
    ficheiro_enc = PASTA_PROTEGIDOS / f"{nome_ficheiro}.enc"
    ficheiro_chave = PASTA_PROTEGIDOS / f"{nome_ficheiro}.key.enc"
    ficheiro_hash = PASTA_PROTEGIDOS / f"{nome_ficheiro}.sha256"

    for f in (ficheiro_enc, ficheiro_chave, ficheiro_hash):
        if not f.exists():
            print(f"\n[ERRO] Ficheiro em falta para decifragem: {f}")
            return

    chave_privada = carregar_chave_privada()

    # 1. Decifrar a chave AES com a chave privada RSA
    chave_aes_cifrada = ficheiro_chave.read_bytes()
    chave_aes = chave_privada.decrypt(
        chave_aes_cifrada,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # 2. Ler o ficheiro cifrado, separar o nonce (primeiros 12 bytes) e decifrar com AES
    conteudo_enc = ficheiro_enc.read_bytes()
    nonce = conteudo_enc[:12]
    dados_cifrados = conteudo_enc[12:]

    aesgcm = AESGCM(chave_aes)
    try:
        dados_decifrados = aesgcm.decrypt(nonce, dados_cifrados, None)
    except InvalidTag:
        print("\n[ALERTA DE SEGURANÇA] Falha ao decifrar o ficheiro!")
        print("  -> O ficheiro cifrado foi adulterado ou corrompido (tag AES-GCM inválida).")
        return

    # 3. Verificar integridade através do hash SHA-256
    hash_esperado = ficheiro_hash.read_text(encoding="utf-8").strip()
    hash_atual = calcular_sha256(dados_decifrados)

    print("\n--- Verificação de Integridade (SHA-256) ---")
    print(f"  Hash original guardado : {hash_esperado}")
    print(f"  Hash após decifragem   : {hash_atual}")

    if hash_atual != hash_esperado:
        print("\n[ALERTA DE SEGURANÇA] Os hashes não coincidem! O ficheiro pode ter sido alterado.")
        return

    # 4. Guardar o ficheiro recuperado na pasta 'ficheiros_recuperados/'
    PASTA_RECUPERADOS.mkdir(exist_ok=True)
    destino = PASTA_RECUPERADOS / nome_ficheiro
    destino.write_bytes(dados_decifrados)

    print("\n[OK] Integridade verificada e ficheiro recuperado com sucesso!")
    print(f"  - Ficheiro recuperado: {destino}")


def simular_adulteracao(nome_ficheiro: str) -> None:
    """
    Altera 1 byte no ficheiro cifrado (.enc) para demonstrar que o sistema
    deteta qualquer modificação não autorizada.
    """
    ficheiro_enc = PASTA_PROTEGIDOS / f"{nome_ficheiro}.enc"
    if not ficheiro_enc.exists():
        print(f"\n[ERRO] Ficheiro cifrado não encontrado: {ficheiro_enc}")
        return

    conteudo = bytearray(ficheiro_enc.read_bytes())
    # Inverte os bits do último byte do ficheiro cifrado
    conteudo[-1] ^= 0xFF
    ficheiro_enc.write_bytes(bytes(conteudo))

    print(f"\n[SIMULAÇÃO] Foi alterado 1 byte em '{ficheiro_enc.name}'.")
    print("  -> Tente agora executar a opção 3 (Decifrar) para ver o alerta de segurança.")


def menu() -> None:
    """Menu interativo simples no terminal."""
    ficheiro_padrao = PASTA_EXEMPLO / "salarios_2026.csv"

    while True:
        print("\n========================================================")
        print("  PROTEÇÃO DE DADOS INTERNOS (AES-256 + RSA + SHA-256)")
        print("========================================================")
        print("1. Gerar par de chaves RSA-2048")
        print("2. Cifrar ficheiro interno")
        print("3. Decifrar e verificar integridade de ficheiro")
        print("4. Simular adulteração de ficheiro cifrado")
        print("0. Sair")

        opcao = input("\nEscolha uma opção: ").strip()

        try:
            if opcao == "1":
                gerar_chaves_rsa()

            elif opcao == "2":
                caminho_input = input(
                    f"Caminho do ficheiro [Enter para '{ficheiro_padrao.relative_to(PASTA_BASE)}']: "
                ).strip()
                caminho = Path(caminho_input) if caminho_input else ficheiro_padrao
                cifrar_ficheiro(caminho)

            elif opcao == "3":
                nome = input(
                    "Nome do ficheiro original [Enter para 'salarios_2026.csv']: "
                ).strip() or "salarios_2026.csv"
                decifrar_e_verificar(nome)

            elif opcao == "4":
                nome = input(
                    "Nome do ficheiro original [Enter para 'salarios_2026.csv']: "
                ).strip() or "salarios_2026.csv"
                simular_adulteracao(nome)

            elif opcao == "0":
                print("A terminar...")
                break

            else:
                print("\n[AVISO] Opção inválida. Tente novamente.")

        except Exception as erro:
            print(f"\n[ERRO] {erro}")


if __name__ == "__main__":
    menu()
