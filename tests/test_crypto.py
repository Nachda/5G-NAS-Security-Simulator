import pytest
from crypto.aes_cbc_variants import encrypt_aes_cbc, decrypt_aes_cbc
from crypto.aes_cmac import generate_cmac, verify_cmac
from crypto.kdf import derive_session_material
from crypto.secure_message import send_secure_message, receive_secure_message
from network.security_context import create_security_context_pair


def test_aes_cbc_round_trip_and_random_iv():
    key=b'K'*32; message=b"hello secure radio"
    iv1, ct1=encrypt_aes_cbc(message,key); iv2, ct2=encrypt_aes_cbc(message,key)
    assert decrypt_aes_cbc(ct1,key,iv1)==message
    assert iv1 != iv2 and ct1 != ct2


def test_cmac_detects_modification():
    key=b'K'*32; data=b"packet"
    tag=generate_cmac(data,key)
    assert verify_cmac(data,key,tag)
    assert not verify_cmac(data+b"!",key,tag)


def test_encrypt_then_mac_checks_before_decryption():
    ue,gnb=create_security_context_pair()
    packet=send_secure_message("payload",ue.tx_encryption_key,ue.tx_mac_key,0,"UE->gNodeB")
    assert receive_secure_message(packet,gnb.rx_encryption_key,gnb.rx_mac_key,gnb,"UE->gNodeB")=="payload"
    with pytest.raises(ValueError): receive_secure_message(packet,gnb.rx_encryption_key,gnb.rx_mac_key,gnb,"UE->gNodeB")


def test_hkdf_is_context_separated():
    secret=b's'*32; salt=b'a'*32
    one=derive_session_material(secret,salt,b'context-one')
    two=derive_session_material(secret,salt,b'context-two')
    assert len(one)==128 and one != two
