
"""
Module AES-CTR
Projet : Simulateur5G_Crypto

Chiffrement et déchiffrement AES en mode CTR.

Attention :
- AES-CTR assure la confidentialité.
- AES-CTR seul ne garantit pas l'intégrité.
- Un même compteur/nonce ne doit jamais être réutilisé
  avec la même clé.
"""

import os

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.backends import default_backend


AES_KEY_SIZES = (16, 24, 32)
COUNTER_SIZE = 16


def validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) not in AES_KEY_SIZES:
        raise ValueError(
            "La clé AES doit contenir 16, 24 ou 32 octets."
        )


def encrypt_aes_ctr(
    plaintext: bytes,
    key: bytes,
    counter: bytes = None
) -> tuple[bytes, bytes]:
    """Chiffre un message avec AES-CTR.

    Retourne :
        (counter, ciphertext)
    """

    validate_key(key)

    if not isinstance(plaintext, bytes):
        raise TypeError("Le message doit être de type bytes.")

    if counter is None:
        counter = os.urandom(COUNTER_SIZE)

    if not isinstance(counter, bytes) or len(counter) != COUNTER_SIZE:
        raise ValueError("Le compteur initial doit contenir 16 octets.")

    cipher = Cipher(
        algorithms.AES(key),
        modes.CTR(counter),
        backend=default_backend()
    )

    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    return counter, ciphertext


def decrypt_aes_ctr(
    ciphertext: bytes,
    key: bytes,
    counter: bytes
) -> bytes:
    """Déchiffre un message avec AES-CTR."""

    validate_key(key)

    if not isinstance(ciphertext, bytes):
        raise TypeError("Le texte chiffré doit être de type bytes.")

    if not isinstance(counter, bytes) or len(counter) != COUNTER_SIZE:
        raise ValueError("Le compteur initial doit contenir 16 octets.")

    cipher = Cipher(
        algorithms.AES(key),
        modes.CTR(counter),
        backend=default_backend()
    )

    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    return plaintext


if __name__ == "__main__":

    print("===== TEST AES-CTR =====")

    key = os.urandom(32)
    message = b"Signalisation entre UE et gNodeB dans le reseau 5G"

    print("Message original :", message.decode())

    # Chiffrement
    counter, ciphertext = encrypt_aes_ctr(message, key)

    print("Cle AES (hex)    :", key.hex())
    print("Counter (hex)    :", counter.hex())
    print("Ciphertext (hex) :", ciphertext.hex())

    # Déchiffrement
    decrypted = decrypt_aes_ctr(ciphertext, key, counter)

    print("Message dechiffre:", decrypted.decode())
    print(
        "Resultat         :",
        "SUCCES" if decrypted == message else "ECHEC"
    )

    # Démonstration : CTR seul ne détecte pas la modification
    modified_ciphertext = bytearray(ciphertext)
    modified_ciphertext[0] ^= 1

    modified_plaintext = decrypt_aes_ctr(
        bytes(modified_ciphertext),
        key,
        counter
    )

    print(
        "Modification detectee par AES-CTR seul :",
        "OUI" if modified_plaintext == message else "NON"
    )
