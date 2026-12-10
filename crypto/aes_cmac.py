
"""
Module AES-CMAC
Projet : Simulateur5G_Crypto

AES-CMAC permet de produire et vérifier un code
d'authentification de message (MAC).
"""

import os
import hmac

from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms


AES_KEY_SIZES = (16, 24, 32)


def validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) not in AES_KEY_SIZES:
        raise ValueError("La clé AES doit contenir 16, 24 ou 32 octets.")


def generate_cmac(message: bytes, key: bytes) -> bytes:
    """Génère un tag AES-CMAC."""
    validate_key(key)

    if not isinstance(message, bytes):
        raise TypeError("Le message doit être de type bytes.")

    cmac = CMAC(algorithms.AES(key))
    cmac.update(message)

    return cmac.finalize()


def verify_cmac(message: bytes, key: bytes, received_tag: bytes) -> bool:
    """Vérifie un tag AES-CMAC reçu."""
    validate_key(key)

    if not isinstance(message, bytes):
        raise TypeError("Le message doit être de type bytes.")

    if not isinstance(received_tag, bytes):
        raise TypeError("Le tag doit être de type bytes.")

    expected_tag = generate_cmac(message, key)

    return hmac.compare_digest(expected_tag, received_tag)


if __name__ == "__main__":
    print("===== TEST AES-CMAC =====")

    key = os.urandom(32)
    message = b"Message de signalisation du reseau mobile 5G"

    # L'émetteur calcule le tag
    tag = generate_cmac(message, key)

    print("Message :", message.decode())
    print("Tag CMAC:", tag.hex())

    # Le récepteur vérifie le tag
    valid = verify_cmac(message, key, tag)
    print("Message original :", "ACCEPTE" if valid else "REJETE")

    # Simulation d'une modification du message
    modified_message = b"Message de signalisation du reseau mobile 4G"

    modified_valid = verify_cmac(modified_message, key, tag)
    print("Message modifie :", "ACCEPTE" if modified_valid else "REJETE")
