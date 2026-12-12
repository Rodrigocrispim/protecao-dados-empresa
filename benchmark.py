"""
Comparação Experimental de Desempenho (Benchmark)
-------------------------------------------------
Mede os tempos de cifragem e decifragem para ficheiros de diferentes dimensões:
- AES-128-GCM vs AES-256-GCM (cifragem simétrica em ficheiros de 100 KB a 50 MB)
- RSA-2048 (cifragem assimétrica aplicada apenas a uma chave AES de 32 bytes)

Este teste demonstra na prática por que razão se usa AES para cifrar os dados
e RSA apenas para proteger a chave simétrica.
"""

import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Tamanhos de ficheiros simulados em memória (em bytes)
TAMANHOS = [
    ("100 KB", 100 * 1024),
    ("1 MB", 1 * 1024 * 1024),
    ("10 MB", 10 * 1024 * 1024),
    ("50 MB", 50 * 1024 * 1024),
]


def testar_aes(dados: bytes, bits_chave: int) -> tuple[float, float]:
    """Devolve (tempo_cifragem_ms, tempo_decifragem_ms) para AES-GCM."""
    chave = AESGCM.generate_key(bit_length=bits_chave)
    nonce = os.urandom(12)
    aesgcm = AESGCM(chave)

    # Medir cifragem
    inicio = time.perf_counter()
    cifrado = aesgcm.encrypt(nonce, dados, None)
    tempo_cifrar = (time.perf_counter() - inicio) * 1000

    # Medir decifragem
    inicio = time.perf_counter()
    aesgcm.decrypt(nonce, cifrado, None)
    tempo_decifrar = (time.perf_counter() - inicio) * 1000

    return tempo_cifrar, tempo_decifrar


def testar_rsa_chave_aes() -> tuple[float, float]:
    """
    Mede o tempo de cifrar e decifrar uma chave AES de 32 bytes com RSA-2048.
    Nota: O RSA-2048 com OAEP-SHA256 só permite cifrar até 190 bytes de cada vez,
    pelo que não é adequado para cifrar ficheiros diretamente.
    """
    chave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    chave_publica = chave_privada.public_key()
    chave_aes = os.urandom(32)  # 256 bits

    inicio = time.perf_counter()
    chave_cifrada = chave_publica.encrypt(
        chave_aes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    tempo_cifrar = (time.perf_counter() - inicio) * 1000

    inicio = time.perf_counter()
    chave_privada.decrypt(
        chave_cifrada,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    tempo_decifrar = (time.perf_counter() - inicio) * 1000

    return tempo_cifrar, tempo_decifrar


def gerar_grafico(resultados: list[dict]) -> None:
    """Se matplotlib estiver instalado, guarda um gráfico PNG para o relatório/poster."""
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print("\n[INFO] 'matplotlib' não está instalado (gráfico PNG ignorado).")
        return

    etiquetas = [r["tamanho"] for r in resultados]
    aes128_cif = [r["aes128_cif"] for r in resultados]
    aes256_cif = [r["aes256_cif"] for r in resultados]

    x = range(len(etiquetas))
    largura = 0.35

    plt.figure(figsize=(8, 4.5))
    plt.bar([i - largura / 2 for i in x], aes128_cif, width=largura, label="AES-128-GCM")
    plt.bar([i + largura / 2 for i in x], aes256_cif, width=largura, label="AES-256-GCM")
    plt.xticks(list(x), etiquetas)
    plt.ylabel("Tempo de cifragem (ms)")
    plt.title("Desempenho da Cifragem Simétrica por Tamanho de Ficheiro")
    plt.legend()
    plt.grid(axis="y", linestyle="--", alpha=0.5)
    plt.tight_layout()

    destino = Path(__file__).parent / "benchmark_resultados.png"
    plt.savefig(destino, dpi=150)
    print(f"\n[OK] Gráfico guardado em: {destino}")


def main() -> None:
    print("=========================================================================")
    print("  BENCHMARK DE DESEMPENHO: AES-128 vs AES-256 (e comparação com RSA-2048)")
    print("=========================================================================\n")

    print(
        f"{'Tamanho':<10} | {'AES-128 Cifrar':>15} | {'AES-128 Decifrar':>17} | "
        f"{'AES-256 Cifrar':>15} | {'AES-256 Decifrar':>17}"
    )
    print("-" * 86)

    resultados = []
    for nome_tam, num_bytes in TAMANHOS:
        dados_teste = os.urandom(num_bytes)
        c128, d128 = testar_aes(dados_teste, 128)
        c256, d256 = testar_aes(dados_teste, 256)

        resultados.append(
            {
                "tamanho": nome_tam,
                "aes128_cif": c128,
                "aes128_dec": d128,
                "aes256_cif": c256,
                "aes256_dec": d256,
            }
        )

        print(
            f"{nome_tam:<10} | {c128:>12.2f} ms | {d128:>14.2f} ms | "
            f"{c256:>12.2f} ms | {d256:>14.2f} ms"
        )

    rsa_cif, rsa_dec = testar_rsa_chave_aes()
    print("\n--- Cifragem Assimétrica (RSA-2048) apenas para 32 bytes (chave AES) ---")
    print(f"  Cifrar chave AES (32 bytes)   : {rsa_cif:.2f} ms")
    print(f"  Decifrar chave AES (32 bytes) : {rsa_dec:.2f} ms")
    print(
        "\nConclusão: O AES cifra dezenas de megabytes em poucos milissegundos, "
        "enquanto o RSA é muito mais lento e limitado a blocos pequenos — por isso "
        "combinam-se ambos (cifragem híbrida)."
    )

    gerar_grafico(resultados)


if __name__ == "__main__":
    main()
