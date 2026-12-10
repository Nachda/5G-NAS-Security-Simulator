from cryptography.hazmat.primitives.asymmetric import rsa
from network.authentication import perform_authenticated_handshake


def pair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def test_mutual_authentication_derives_matching_directional_contexts():
    ue_priv, ue_pub = pair(); gnb_priv, gnb_pub = pair()
    ue, gnb, events = perform_authenticated_handshake(ue_priv, ue_pub, gnb_priv, gnb_pub)
    assert ue.tx_encryption_key == gnb.rx_encryption_key
    assert ue.tx_mac_key == gnb.rx_mac_key
    assert ue.rx_encryption_key == gnb.tx_encryption_key
    assert ue.rx_mac_key == gnb.tx_mac_key
    assert len({ue.tx_encryption_key, ue.tx_mac_key, ue.rx_encryption_key, ue.rx_mac_key}) == 4
    assert len(events) >= 4


def test_wrong_registered_ue_public_key_fails_authentication():
    ue_priv, _ = pair(); _, wrong_pub = pair(); gnb_priv, gnb_pub = pair()
    import pytest
    with pytest.raises(ValueError, match="Signature de l'UE invalide"):
        perform_authenticated_handshake(ue_priv, wrong_pub, gnb_priv, gnb_pub)
