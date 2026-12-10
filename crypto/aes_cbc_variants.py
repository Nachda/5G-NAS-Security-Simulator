
"""
Module AES-CBC
Projet : Simulateur5G_Crypto

Fonctionnalités :
- Chiffrement AES-CBC
- Déchiffrement AES-CBC
- Padding PKCS7
- Clés AES de 128, 192 ou 256 bits

Attention : AES-CBC seul ne garantit pas l'intégrité
ou l'authenticité du message.
"""

import os

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.primitives.padding import PKCS7
from cryptography.hazmat.backends import default_backend


AES_BLOCK_SIZE = 128  # Taille du bloc AES en bits
AES_KEY_SIZES = (16, 24, 32)  # Clés de 128, 192 ou 256 bits
IV_SIZE = 16  # AES utilise des blocs de 16 octets


def validate_key(key: bytes) -> None:
    """Vérifie que la clé possède une taille AES valide."""
    if not isinstance(key, bytes) or len(key) not in AES_KEY_SIZES:
        raise ValueError(
            "La clé AES doit contenir 16, 24 ou 32 octets."
        )


def encrypt_aes_cbc(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Chiffre un message avec AES-CBC.

    Retourne :
        (iv, ciphertext)
    """
    validate_key(key)

    if not isinstance(plaintext, bytes):
        raise TypeError("Le message doit être de type bytes.")

    # Génération d'un IV aléatoire et unique
    iv = os.urandom(IV_SIZE)

    # Ajout du padding PKCS7
    padder = PKCS7(AES_BLOCK_SIZE).padder()
    padded_data = padder.update(plaintext) + padder.finalize()

    # Initialisation du chiffrement AES-CBC
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )

    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return iv, ciphertext


def decrypt_aes_cbc(
    ciphertext: bytes,
    key: bytes,
    iv: bytes
) -> bytes:
    """
    Déchiffre un message AES-CBC.

    Retourne le message original après retrait du padding.
    """
    validate_key(key)

    if not isinstance(ciphertext, bytes) or len(ciphertext) == 0:
        raise ValueError("Le texte chiffré doit être non vide.")

    if len(ciphertext) % IV_SIZE != 0:
        raise ValueError(
            "La longueur du texte chiffré doit être un multiple de 16."
        )

    if not isinstance(iv, bytes) or len(iv) != IV_SIZE:
        raise ValueError("L'IV doit contenir exactement 16 octets.")

    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )

    decryptor = cipher.decryptor()
    padded_plaintext = (
        decryptor.update(ciphertext) + decryptor.finalize()
    )

    # Retrait du padding PKCS7
    unpadder = PKCS7(AES_BLOCK_SIZE).unpadder()
    plaintext = (
        unpadder.update(padded_plaintext) + unpadder.finalize()
    )

    return plaintext


if __name__ == "__main__":
    # Exemple de démonstration
    key = os.urandom(32)  # AES-256
    message = "Bonjour, ceci est un message du réseau mobile 5G."

    print("===== TEST AES-CBC =====")
    print("Message original :", message)

    iv, ciphertext = encrypt_aes_cbc(message.encode("utf-8"), key)

    print("Clé AES (hex)    :", key.hex())
    print("IV (hex)         :", iv.hex())
    print("Ciphertext (hex) :", ciphertext.hex())

    decrypted = decrypt_aes_cbc(ciphertext, key, iv)

    print("Message déchiffré:", decrypted.decode("utf-8"))
    print("Résultat         :", "SUCCÈS" if decrypted == message.encode("utf-8") else "ÉCHEC")
