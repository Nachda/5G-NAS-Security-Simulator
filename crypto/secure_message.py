"""Protection pédagogique des messages AES-CBC + AES-CMAC (Encrypt-then-MAC)."""
from crypto.aes_cbc_variants import encrypt_aes_cbc, decrypt_aes_cbc
from crypto.aes_ctr import encrypt_aes_ctr, decrypt_aes_ctr
from crypto.aes_cmac import generate_cmac, verify_cmac

MAX_SEQUENCE_NUMBER = 2**32 - 1
VERSION = b"SIM5G-SECMSG-v2"


def _authenticated_data(sequence, direction, iv, ciphertext, algorithm):
    direction_b = direction.encode("ascii")
    algorithm_b = algorithm.encode("ascii")
    if len(direction_b) > 32 or len(algorithm_b) > 32:
        raise ValueError("Métadonnées cryptographiques trop longues.")
    return (VERSION + bytes([len(direction_b)]) + direction_b +
            bytes([len(algorithm_b)]) + algorithm_b +
            sequence.to_bytes(4, "big") + iv + ciphertext)


def send_secure_message(message, encryption_key, mac_key, sequence=0,
                        direction="UE->gNodeB", algorithm="AES-256-CBC"):
    if isinstance(message, str):
        message = message.encode("utf-8")
    if not isinstance(message, bytes):
        raise TypeError("Le message doit être de type str ou bytes.")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or not 0 <= sequence <= MAX_SEQUENCE_NUMBER:
        raise ValueError("Numéro de séquence invalide.")
    if algorithm == "AES-256-CBC":
        iv, ciphertext = encrypt_aes_cbc(message, encryption_key)
    elif algorithm == "AES-256-CTR":
        iv, ciphertext = encrypt_aes_ctr(message, encryption_key)
    else:
        raise ValueError("Algorithme non pris en charge.")
    aad = _authenticated_data(sequence, direction, iv, ciphertext, algorithm)
    return {"version": 2, "sequence": sequence, "direction": direction,
            "algorithm": algorithm, "iv": iv, "ciphertext": ciphertext,
            "tag": generate_cmac(aad, mac_key)}


def receive_secure_message(packet, encryption_key, mac_key, security_context=None,
                           expected_direction="UE->gNodeB"):
    if not isinstance(packet, dict):
        raise ValueError("Paquet invalide.")
    try:
        sequence, direction = packet["sequence"], packet["direction"]
        algorithm, iv = packet["algorithm"], packet["iv"]
        ciphertext, tag = packet["ciphertext"], packet["tag"]
    except KeyError as exc:
        raise ValueError("Paquet incomplet.") from exc
    if isinstance(sequence, bool) or not isinstance(sequence, int) or not 0 <= sequence <= MAX_SEQUENCE_NUMBER:
        raise ValueError("Numéro de séquence invalide.")
    if direction != expected_direction:
        raise ValueError("Sens de transmission inattendu.")
    if not all(isinstance(x, bytes) for x in (iv, ciphertext, tag)):
        raise ValueError("Champs binaires invalides.")
    aad = _authenticated_data(sequence, direction, iv, ciphertext, algorithm)
    if not verify_cmac(aad, mac_key, tag):
        raise ValueError("Authentification AES-CMAC invalide.")
    if security_context is not None and not security_context.accept_rx_sequence(sequence):
        raise ValueError("Séquence déjà utilisée ou reçue hors ordre.")
    try:
        if algorithm == "AES-256-CBC":
            plaintext = decrypt_aes_cbc(ciphertext, encryption_key, iv)
        elif algorithm == "AES-256-CTR":
            plaintext = decrypt_aes_ctr(ciphertext, encryption_key, iv)
        else:
            raise ValueError("Algorithme non pris en charge.")
        return plaintext.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Déchiffrement ou format du message invalide.") from exc
