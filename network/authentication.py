"""Handshake pédagogique : signatures RSA-PSS + ECDH éphémère + HKDF."""
import os, json, hashlib, time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from crypto.rsa_utils import sign_message, verify_signature
from crypto.kdf import derive_session_material
from network.security_context import create_contexts_from_material

PROTOCOL = "SIM5G-AUTH-ECDH-RSA-PSS-v1"


def _pub_bytes(key):
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def perform_authenticated_handshake(ue_private_key, ue_public_key, gnb_private_key, gnb_public_key,
                                    ue_identity="UE-001", gnb_identity="gNodeB-001"):
    """Authentifie les deux extrémités, puis dérive quatre clés directionnelles."""
    started = time.perf_counter()
    ue_eph = ec.generate_private_key(ec.SECP256R1())
    gnb_eph = ec.generate_private_key(ec.SECP256R1())
    ue_nonce, gnb_nonce, salt = os.urandom(32), os.urandom(32), os.urandom(32)
    ue_eph_pub, gnb_eph_pub = _pub_bytes(ue_eph.public_key()), _pub_bytes(gnb_eph.public_key())
    transcript = json.dumps({"protocol": PROTOCOL, "ue": ue_identity, "gnb": gnb_identity,
        "ue_nonce": ue_nonce.hex(), "gnb_nonce": gnb_nonce.hex(), "ue_ephemeral": ue_eph_pub.hex(),
        "gnb_ephemeral": gnb_eph_pub.hex(), "salt": salt.hex()}, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(transcript).digest()
    ue_signature = sign_message(digest, ue_private_key)
    gnb_signature = sign_message(digest, gnb_private_key)
    if not verify_signature(digest, ue_signature, ue_public_key):
        raise ValueError("Signature de l'UE invalide.")
    if not verify_signature(digest, gnb_signature, gnb_public_key):
        raise ValueError("Signature du gNodeB invalide.")
    shared_ue = ue_eph.exchange(ec.ECDH(), gnb_eph.public_key())
    shared_gnb = gnb_eph.exchange(ec.ECDH(), ue_eph.public_key())
    if shared_ue != shared_gnb:
        raise ValueError("Échec de l'accord de clé ECDH.")
    material = derive_session_material(shared_ue, salt, b"SIM5G-SESSION|" + digest, 128)
    ue_context, gnb_context = create_contexts_from_material(material)
    elapsed_ms = (time.perf_counter() - started) * 1000
    events = [
      {"event_type":"authentication_step","source":"UE","destination":"gNodeB","protocol":PROTOCOL,"title":"Défi et identités","details":"Échange de nonces et de clés ECDH éphémères."},
      {"event_type":"authentication_step","source":"UE","destination":"gNodeB","protocol":"RSA-PSS / SHA-256","title":"Preuve d'identité UE","details":"Signature du transcript vérifiée avec la clé publique préenregistrée."},
      {"event_type":"authentication_step","source":"gNodeB","destination":"UE","protocol":"RSA-PSS / SHA-256","title":"Authentification du gNodeB","details":"Signature du transcript vérifiée par l'UE."},
      {"event_type":"key_derivation","source":"UE ↔ gNodeB","destination":"UE ↔ gNodeB","protocol":"ECDH P-256 + HKDF-SHA-256","title":"Contexte de session établi","details":"Quatre clés distinctes dérivées pour chiffrement et intégrité dans les deux sens.","duration_ms":round(elapsed_ms,3)}
    ]
    return ue_context, gnb_context, events
