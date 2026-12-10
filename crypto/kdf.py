"""Dérivation de clés de session avec HKDF-SHA-256."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_session_material(shared_secret: bytes, salt: bytes, context: bytes, length: int = 128) -> bytes:
    if not isinstance(shared_secret, bytes) or len(shared_secret) < 16:
        raise ValueError("Le secret partagé doit contenir au moins 16 octets.")
    if not isinstance(salt, bytes) or len(salt) < 16:
        raise ValueError("Le sel HKDF doit contenir au moins 16 octets.")
    if not isinstance(context, bytes) or not context:
        raise ValueError("Le contexte HKDF est obligatoire.")
    if not isinstance(length, int) or not 1 <= length <= 8160:
        raise ValueError("Longueur HKDF invalide.")
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=context).derive(shared_secret)
