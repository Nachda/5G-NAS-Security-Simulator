from network.simulation import run_simulation
from attacks.attack_simulation import run_modification_only, run_replay_only
from network.security_context import create_security_context_pair


def test_nominal_scenario_has_only_real_endpoint_directions():
    result = run_simulation(delay_ms=0)
    assert result["success"] is True
    assert result["metrics"]["packets_sent"] == 2
    assert result["metrics"]["packets_received"] == 2
    assert result["metrics"]["packet_loss_rate"] == 0
    directions = {event["direction"] for event in result["events"]}
    assert "UE → UE" not in directions
    assert "gNodeB → gNodeB" not in directions
    assert "UE → gNodeB" in directions
    assert "gNodeB → UE" in directions
    assert "UE ↔ gNodeB" in directions
    assert all(event.get("destination") != event.get("source")
               for event in result["events"]
               if event.get("source") in {"UE", "gNodeB"} and event.get("destination") in {"UE", "gNodeB"})


def test_modification_scenario_counts_fresh_packet_and_security_rejection():
    result = run_modification_only()
    metrics = result["metrics"]
    assert result["success"] is True
    assert metrics["packets_sent"] == 2
    assert metrics["packets_received"] == 2
    assert metrics["accepted_messages"] == 1
    assert metrics["rejected_messages"] == 1
    assert metrics["packet_loss_rate"] == 0
    assert metrics["security_rejection_rate"] == 0.5
    assert any(event["event_type"] == "packet_modified" for event in result["events"])


def test_replay_is_a_separate_attacker_transmission():
    result = run_replay_only()
    metrics = result["metrics"]
    assert result["success"] is True
    assert metrics["packets_sent"] == 3
    assert metrics["packets_received"] == 3
    assert metrics["accepted_messages"] == 2
    assert metrics["rejected_messages"] == 1
    assert metrics["packet_loss_rate"] == 0
    assert abs(metrics["security_rejection_rate"] - 1 / 3) < 0.0001
    attacker_packets = [event for event in result["events"]
                        if event["event_type"] == "packet_sent" and event["source"] == "Attaquant"]
    assert len(attacker_packets) == 1
    assert attacker_packets[0]["direction"] == "Attaquant → gNodeB"


def test_local_events_have_no_transport_size_or_fake_self_direction():
    result = run_simulation(delay_ms=0)
    local = [event for event in result["events"] if event["event_type"] in {
        "application_message", "decryption_success", "security_rejection"
    }]
    assert local
    assert all(event["size_bytes"] is None for event in local)
    assert all(event["direction"].startswith("Traitement local · ") for event in local)


def test_replay_counter_is_rejected_but_a_later_higher_counter_is_accepted():
    ue_context, _ = create_security_context_pair()
    assert ue_context.accept_rx_sequence(0) is True
    assert ue_context.accept_rx_sequence(0) is False
    assert ue_context.accept_rx_sequence(2) is True
    assert ue_context.accept_rx_sequence(1) is False


def test_network_loss_is_not_counted_as_a_security_rejection():
    result = run_simulation(delay_ms=0, loss_rate=1.0)
    metrics = result["metrics"]
    assert result["success"] is False
    assert metrics["packets_sent"] == 1
    assert metrics["packets_received"] == 0
    assert metrics["packets_dropped"] == 1
    assert metrics["packet_loss_rate"] == 1.0
    assert metrics["security_rejection_rate"] == 0.0
    assert metrics["rejected_messages"] == 0
    assert metrics["undelivered_messages"] == 1
