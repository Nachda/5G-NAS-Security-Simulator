
"""
Module RSA
Projet : Simulateur5G_Crypto

Fonctionnalités :
- Génération de clés RSA
- Chiffrement RSA-OAEP
- Déchiffrement RSA-OAEP
- Signature RSA-PSS
- Vérification de signature
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


def generate_key_pair():
    """Génère une paire de clés RSA de 2048 bits."""

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    return private_key, public_key


def encrypt_rsa(message: bytes, public_key) -> bytes:
    """Chiffre un message avec RSA-OAEP."""

    if not isinstance(message, bytes):
        raise TypeError("Le message doit être de type bytes.")

    return public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def decrypt_rsa(ciphertext: bytes, private_key) -> bytes:
    """Déchiffre un message avec RSA-OAEP."""

    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def sign_message(message: bytes, private_key) -> bytes:
    """Signe un message avec RSA-PSS."""

    return private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def verify_signature(message: bytes, signature: bytes, public_key) -> bool:
    """Vérifie une signature RSA-PSS."""

    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True

    except InvalidSignature:
        return False


if __name__ == "__main__":

    print("===== TEST RSA =====")

    # 1. Génération des clés
    private_key, public_key = generate_key_pair()

    print("[1] Paire de clés RSA générée.")

    # 2. Chiffrement
    message = b"Identite et signalisation du terminal mobile 5G"

    ciphertext = encrypt_rsa(message, public_key)

    print("[2] Message chiffre :", ciphertext.hex()[:60] + "...")

    # 3. Déchiffrement
    decrypted = decrypt_rsa(ciphertext, private_key)

    print("[3] Message dechiffre :", decrypted.decode())

    # 4. Signature
    signature = sign_message(message, private_key)

    print("[4] Signature generee.")

    # 5. Vérification
    valid = verify_signature(message, signature, public_key)

    print("[5] Signature originale :", "VALIDE" if valid else "INVALIDE")

    # 6. Modification du message
    modified_message = b"Identite et signalisation du terminal mobile 4G"

    modified_valid = verify_signature(
        modified_message,
        signature,
        public_key
    )

    print(
        "[6] Signature apres modification :",
        "VALIDE" if modified_valid else "INVALIDE"
    )
