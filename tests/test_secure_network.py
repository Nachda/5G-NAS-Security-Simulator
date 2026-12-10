from network.simulation import run_simulation
from attacks.attack_simulation import run_modification_only, run_replay_only


def test_authenticated_bidirectional_simulation_succeeds():
    result = run_simulation(delay_ms=0)
    assert result["success"] is True
    assert result["metrics"]["accepted_messages"] == 2
    assert result["metrics"]["packets_sent"] == 2
    assert result["metrics"]["packets_received"] == 2
    assert any(e["event_type"] == "key_derivation" for e in result["events"])


def test_modification_attack_is_detected():
    result = run_modification_only()
    assert result["success"] is True
    assert result["metrics"]["rejected_messages"] == 1
    assert any(e["event_type"] == "packet_modified" for e in result["events"])


def test_replay_attack_is_detected_and_session_continues():
    result = run_replay_only()
    assert result["success"] is True
    assert result["metrics"]["rejected_messages"] == 1
    assert "Message suivant accepté." in result["gnb_console"]
