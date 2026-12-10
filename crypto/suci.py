
"""
Protection pédagogique de l'identité SUPI/IMSI avec ECIES.

Construction :
- ECDH sur secp256r1 (P-256)
- HKDF-SHA-256
- AES-128-CTR pour la confidentialité
- HMAC-SHA-256 pour l'intégrité

IMPORTANT :
Cette construction est pédagogique. Elle n'est pas une implémentation
conforme à un profil SUCI normalisé 3GPP.
"""

import base64
import hashlib
import hmac
import json
import os
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


CURVE = ec.SECP256R1()
VERSION = b"ESUCI1"
HKDF_INFO = b"EDUCATIONAL-SUCI-P256-V1"
MAC_CONTEXT = b"EDUCATIONAL-SUCI-AUTH-V1"

SALT_SIZE = 16
NONCE_SIZE = 16
MAC_SIZE = 32
PUBLIC_KEY_SIZE = 65
MAX_CIPHERTEXT_SIZE = 4096


class SUCIError(Exception):
    """Erreur liée à la protection ou à la récupération du SUCI."""


def generate_operator_key_pair():
    """
    Génère une paire de clés elliptique pour le réseau d'origine.

    La clé privée reste au niveau du réseau.
    La clé publique peut être distribuée au UE.
    """
    private_key = ec.generate_private_key(CURVE)
    public_key = private_key.public_key()

    return private_key, public_key


def export_public_key(public_key):
    """Exporte la clé publique au format PEM."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def export_private_key(private_key):
    """
    Exporte la clé privée au format PEM.

    Réservé aux tests et à la démonstration locale.
    Ne jamais afficher ou distribuer cette clé dans l'interface.
    """
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_public_key(pem_data):
    """Charge une clé publique elliptique depuis un PEM."""
    key = serialization.load_pem_public_key(pem_data)

    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise SUCIError("La clé fournie n'est pas une clé elliptique.")

    if not isinstance(key.curve, ec.SECP256R1):
        raise SUCIError("La courbe doit être secp256r1 (P-256).")

    return key


def _derive_keys(shared_secret, salt):
    """
    Dérive deux clés indépendantes :
    - 16 octets pour AES-128
    - 32 octets pour HMAC-SHA-256
    """
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=16 + 32,
        salt=salt,
        info=HKDF_INFO,
    ).derive(shared_secret)

    encryption_key = derived[:16]
    authentication_key = derived[16:]

    return encryption_key, authentication_key


def _validate_supi(supi):
    """Vérifie le format d'un IMSI fictif utilisé dans la démonstration."""
    if not isinstance(supi, str):
        raise SUCIError("Le SUPI doit être une chaîne de caractères.")

    if not supi.isdigit() or not 6 <= len(supi) <= 15:
        raise SUCIError(
            "Le SUPI de démonstration doit contenir entre 6 et 15 chiffres."
        )


def _encode_suci(payload):
    """Encode le paquet binaire en chaîne SUCI transportable."""
    encoded = base64.urlsafe_b64encode(payload).decode("ascii")
    return "suci1." + encoded.rstrip("=")


def _decode_suci(suci):
    """Décode et vérifie la structure générale du paquet."""
    if not isinstance(suci, str) or not suci.startswith("suci1."):
        raise SUCIError("Format SUCI invalide.")

    encoded = suci[6:]

    try:
        raw = base64.b64decode(
            encoded + "=" * (-len(encoded) % 4),
            altchars=b"-_",
            validate=True,
        )
    except Exception as exc:
        raise SUCIError("Encodage SUCI invalide.") from exc

    minimum_size = (
        len(VERSION)
        + SALT_SIZE
        + PUBLIC_KEY_SIZE
        + NONCE_SIZE
        + 2
        + MAC_SIZE
    )

    if len(raw) < minimum_size:
        raise SUCIError("Paquet SUCI incomplet.")

    if not raw.startswith(VERSION):
        raise SUCIError("Version SUCI non reconnue.")

    return raw


def protect_supi(supi, operator_public_key):
    """
    Protège le SUPI avec la clé publique du réseau d'origine.

    Le résultat SUCI ne contient pas le SUPI en clair.
    """
    _validate_supi(supi)

    if not isinstance(operator_public_key, ec.EllipticCurvePublicKey):
        raise SUCIError("Clé publique de l'opérateur invalide.")

    if not isinstance(operator_public_key.curve, ec.SECP256R1):
        raise SUCIError("La clé publique doit utiliser P-256.")

    # Création d'une clé éphémère pour cette protection.
    ephemeral_private_key = ec.generate_private_key(CURVE)
    ephemeral_public_key = ephemeral_private_key.public_key()

    # Secret ECDH partagé.
    shared_secret = ephemeral_private_key.exchange(
        ec.ECDH(),
        operator_public_key,
    )

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    encryption_key, authentication_key = _derive_keys(
        shared_secret,
        salt,
    )

    # Chiffrement AES-128-CTR.
    encryptor = Cipher(
        algorithms.AES(encryption_key),
        modes.CTR(nonce),
    ).encryptor()

    ciphertext = (
        encryptor.update(supi.encode("utf-8"))
        + encryptor.finalize()
    )

    # Clé publique éphémère au format X9.62 non compressé.
    ephemeral_public_bytes = ephemeral_public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )

    if len(ephemeral_public_bytes) != PUBLIC_KEY_SIZE:
        raise SUCIError("Format de clé éphémère inattendu.")

    # Authentification de tous les champs importants.
    authenticated_data = (
        VERSION
        + salt
        + ephemeral_public_bytes
        + nonce
        + struct.pack(">H", len(ciphertext))
        + ciphertext
    )

    tag = hmac.new(
        authentication_key,
        MAC_CONTEXT + authenticated_data,
        hashlib.sha256,
    ).digest()

    payload = authenticated_data + tag

    return _encode_suci(payload)


def unprotect_suci(suci, operator_private_key):
    """
    Récupère le SUPI à partir du SUCI.

    Le MAC est obligatoirement vérifié avant le déchiffrement.
    """
    if not isinstance(operator_private_key, ec.EllipticCurvePrivateKey):
        raise SUCIError("Clé privée de l'opérateur invalide.")

    if not isinstance(operator_private_key.curve, ec.SECP256R1):
        raise SUCIError("La clé privée doit utiliser P-256.")

    raw = _decode_suci(suci)

    offset = len(VERSION)

    salt = raw[offset:offset + SALT_SIZE]
    offset += SALT_SIZE

    ephemeral_public_bytes = raw[offset:offset + PUBLIC_KEY_SIZE]
    offset += PUBLIC_KEY_SIZE

    nonce = raw[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE

    ciphertext_length = struct.unpack(">H", raw[offset:offset + 2])[0]
    offset += 2

    if not 1 <= ciphertext_length <= MAX_CIPHERTEXT_SIZE:
        raise SUCIError("Longueur du texte chiffré invalide.")

    expected_size = offset + ciphertext_length + MAC_SIZE

    if len(raw) != expected_size:
        raise SUCIError("Structure du paquet SUCI invalide.")

    ciphertext = raw[offset:offset + ciphertext_length]
    offset += ciphertext_length

    received_tag = raw[offset:offset + MAC_SIZE]

    # Reconstruction de la clé publique éphémère.
    try:
        ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            CURVE,
            ephemeral_public_bytes,
        )
    except ValueError as exc:
        raise SUCIError("Clé publique éphémère invalide.") from exc

    # Calcul du secret ECDH.
    shared_secret = operator_private_key.exchange(
        ec.ECDH(),
        ephemeral_public_key,
    )

    encryption_key, authentication_key = _derive_keys(
        shared_secret,
        salt,
    )

    authenticated_data = raw[:-MAC_SIZE]

    expected_tag = hmac.new(
        authentication_key,
        MAC_CONTEXT + authenticated_data,
        hashlib.sha256,
    ).digest()

    # Vérification impérative avant tout déchiffrement.
    if not hmac.compare_digest(received_tag, expected_tag):
        raise SUCIError("Authentification SUCI invalide.")

    decryptor = Cipher(
        algorithms.AES(encryption_key),
        modes.CTR(nonce),
    ).decryptor()

    try:
        plaintext = (
            decryptor.update(ciphertext)
            + decryptor.finalize()
        ).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SUCIError("Identité récupérée invalide.") from exc

    _validate_supi(plaintext)

    return plaintext


def inspect_suci(suci):
    """
    Retourne les métadonnées non secrètes du SUCI.
    Ne révèle ni l'identité ni les clés.
    """
    raw = _decode_suci(suci)

    offset = len(VERSION) + SALT_SIZE + PUBLIC_KEY_SIZE + NONCE_SIZE
    ciphertext_length = struct.unpack(">H", raw[offset:offset + 2])[0]

    return {
        "format": "SUCI pédagogique",
        "profile": "ECIES-P256-HKDF-SHA256",
        "key_exchange": "ECDH secp256r1",
        "key_derivation": "HKDF-SHA-256",
        "encryption": "AES-128-CTR",
        "authentication": "HMAC-SHA-256",
        "ciphertext_length": ciphertext_length,
        "identity_exposed": False,
    }
