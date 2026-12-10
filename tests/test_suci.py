
"""
Tests du mécanisme pédagogique de protection SUCI.

Profil utilisé :
- ECDH P-256
- HKDF-SHA-256
- AES-128-CTR
- HMAC-SHA-256

Ces tests valident notre construction pédagogique.
Elle ne constitue pas une implémentation SUCI 3GPP conforme.
"""

import base64

import pytest

from crypto.suci import (
    SUCIError,
    generate_operator_key_pair,
    protect_supi,
    unprotect_suci,
    inspect_suci,
)


# Identité fictive utilisée uniquement pour les tests.
TEST_SUPI = "208990123456789"


@pytest.fixture
def operator_keys():
    """Génère une paire de clés pour le réseau d'origine."""
    return generate_operator_key_pair()


@pytest.fixture
def protected_identity(operator_keys):
    """Crée un SUCI à partir de l'identité fictive."""
    private_key, public_key = operator_keys

    suci = protect_supi(TEST_SUPI, public_key)

    return private_key, public_key, suci


def test_suci_protection_and_recovery(protected_identity):
    """
    Test 1 :
    Le réseau d'origine doit pouvoir récupérer
    l'identité protégée avec sa clé privée.
    """
    private_key, public_key, suci = protected_identity

    recovered_supi = unprotect_suci(suci, private_key)

    assert recovered_supi == TEST_SUPI

    print("\n[SUCCÈS] Identité protégée puis récupérée correctement.")


def test_suci_does_not_expose_supi(protected_identity):
    """
    Test 2 :
    Le SUCI transmis ne doit pas contenir
    directement l'identité SUPI/IMSI en clair.
    """
    private_key, public_key, suci = protected_identity

    assert TEST_SUPI not in suci

    # Vérification supplémentaire dans le contenu binaire décodé.
    encoded_payload = suci.split(".", 1)[1]

    raw_payload = base64.urlsafe_b64decode(
        encoded_payload + "=" * (-len(encoded_payload) % 4)
    )

    assert TEST_SUPI.encode("utf-8") not in raw_payload

    metadata = inspect_suci(suci)

    assert metadata["identity_exposed"] is False

    print("\n[SUCCÈS] Le SUPI/IMSI n'est pas exposé dans le SUCI.")


def test_suci_rejects_wrong_private_key(protected_identity):
    """
    Test 3 :
    Une autre clé privée ne doit pas permettre
    de récupérer l'identité protégée.
    """
    private_key, public_key, suci = protected_identity

    wrong_private_key, wrong_public_key = generate_operator_key_pair()

    with pytest.raises(SUCIError):
        unprotect_suci(suci, wrong_private_key)

    print("\n[SUCCÈS] La mauvaise clé privée est rejetée.")


def test_suci_detects_modification(protected_identity):
    """
    Test 4 :
    Une modification du SUCI doit être détectée
    par la vérification HMAC-SHA-256.
    """
    private_key, public_key, suci = protected_identity

    encoded_payload = suci.split(".", 1)[1]

    raw_payload = bytearray(
        base64.urlsafe_b64decode(
            encoded_payload + "=" * (-len(encoded_payload) % 4)
        )
    )

    # Modification d'un octet du tag HMAC.
    raw_payload[-1] ^= 0x01

    modified_encoded = base64.urlsafe_b64encode(
        bytes(raw_payload)
    ).decode("ascii").rstrip("=")

    modified_suci = "suci1." + modified_encoded

    with pytest.raises(SUCIError, match="Authentification SUCI invalide"):
        unprotect_suci(modified_suci, private_key)

    print("\n[SUCCÈS] La modification du SUCI est détectée.")


def test_same_supi_generates_different_suci(operator_keys):
    """
    Test 5 :
    Deux protections du même SUPI doivent produire
    des SUCI différents grâce aux valeurs aléatoires
    et à la clé éphémère ECDH.
    """
    private_key, public_key = operator_keys

    suci_1 = protect_supi(TEST_SUPI, public_key)
    suci_2 = protect_supi(TEST_SUPI, public_key)

    assert suci_1 != suci_2

    # Les deux SUCI doivent néanmoins permettre
    # de récupérer exactement la même identité.
    assert unprotect_suci(suci_1, private_key) == TEST_SUPI
    assert unprotect_suci(suci_2, private_key) == TEST_SUPI

    print("\n[SUCCÈS] Deux SUCI différents protègent le même SUPI.")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
