import pytest
from network.channel import NetworkChannel
from network.security_context import create_security_context_pair
from network.ue import UE
from network.gnb import GNodeB


def test_channel_transmits_packet_and_records_events():
    channel = NetworkChannel()
    envelope = channel.transmit({"message":"hello"}, "UE", "gNodeB", "TEST")
    assert channel.receive(envelope, "gNodeB") == {"message":"hello"}
    kinds = [e["event_type"] for e in channel.get_events()]
    assert "packet_sent" in kinds and "packet_received" in kinds


def test_channel_rejects_wrong_destination():
    channel = NetworkChannel()
    envelope = channel.transmit(b"data", "UE", "gNodeB")
    with pytest.raises(ValueError): channel.receive(envelope, "UE")


def test_channel_simulates_loss():
    channel = NetworkChannel(loss_rate=1.0, seed=10)
    envelope = channel.transmit(b"data", "UE", "gNodeB")
    assert channel.receive(envelope, "gNodeB") is None
    assert "packet_dropped" in [e["event_type"] for e in channel.get_events()]


def test_bidirectional_secure_channel():
    ue_ctx, gnb_ctx = create_security_context_pair()
    channel = NetworkChannel()
    ue, gnb = UE(ue_ctx, channel=channel), GNodeB(gnb_ctx, channel=channel)
    assert gnb.receive_message(ue.send_message("hello gNB")) == "hello gNB"
    assert ue.receive_message(gnb.send_message("hello UE")) == "hello UE"
    kinds = [e["event_type"] for e in channel.get_events()]
    assert "application_message" in kinds
    assert "decryption_success" in kinds


def test_modified_packet_rejected_without_consuming_sequence():
    ue_ctx, gnb_ctx = create_security_context_pair()
    channel = NetworkChannel()
    ue, gnb = UE(ue_ctx, channel=channel), GNodeB(gnb_ctx, channel=channel)
    packet = ue.send_message("original")
    attacked = {**packet, "payload": dict(packet["payload"])}
    ciphertext = bytearray(attacked["payload"]["ciphertext"]); ciphertext[0] ^= 1
    attacked["payload"]["ciphertext"] = bytes(ciphertext)
    channel.mark_modified(attacked)
    assert gnb.receive_message(attacked) is None
    assert gnb.receive_message(packet) == "original"


def test_replayed_packet_rejected():
    ue_ctx, gnb_ctx = create_security_context_pair()
    channel = NetworkChannel()
    ue, gnb = UE(ue_ctx, channel=channel), GNodeB(gnb_ctx, channel=channel)
    packet = ue.send_message("once")
    assert gnb.receive_message(packet) == "once"
    assert gnb.receive_message(packet) is None
