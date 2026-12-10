"""Scénario nominal UE ↔ gNodeB : authentification et données protégées."""
import time
from cryptography.hazmat.primitives.asymmetric import rsa
from network.authentication import perform_authenticated_handshake
from network.channel import NetworkChannel
from network.ue import UE
from network.gnb import GNodeB


def _rsa_pair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def _build_authenticated_network(delay_ms=0, loss_rate=0.0, event_callback=None):
    channel = NetworkChannel(delay_ms=delay_ms, loss_rate=loss_rate, event_callback=event_callback)
    ue_private, ue_public = _rsa_pair()
    gnb_private, gnb_public = _rsa_pair()
    ue_ctx, gnb_ctx, auth_events = perform_authenticated_handshake(
        ue_private, ue_public, gnb_private, gnb_public)
    for event in auth_events:
        channel.record_protocol_event(
            event["event_type"], event["source"], event["destination"],
            event["protocol"], event["title"], event["details"],
            metadata={"operation": event["event_type"],
                      **({"duration_ms": event["duration_ms"]} if "duration_ms" in event else {})})
    ue = UE(ue_ctx, channel=channel)
    gnb = GNodeB(gnb_ctx, channel=channel)
    return ue, gnb, channel, auth_events


def _metrics(channel, started, cpu_started, accepted, rejected=0):
    events = channel.get_events()
    sent = [e for e in events if e["event_type"] == "packet_sent"]
    received = [e for e in events if e["event_type"] == "packet_received"]
    dropped = [e for e in events if e["event_type"] == "packet_dropped"]
    security_rejections = [e for e in events if e["event_type"] == "security_rejection"]
    total_bytes = sum(e.get("size_bytes") or 0 for e in sent)
    duration = max(time.perf_counter() - started, 1e-9)
    latencies = [e["latency_ms"] for e in received if e.get("latency_ms") is not None]
    return {
        "duration_ms": round(duration * 1000, 3),
        "cpu_time_ms": round((time.process_time() - cpu_started) * 1000, 3),
        "throughput_kbps": round((total_bytes * 8 / 1000) / duration, 3),
        "bytes_transmitted": total_bytes,
        "packets_sent": len(sent),
        "packets_received": len(received),
        "packets_dropped": len(dropped),
        "average_latency_ms": round(sum(latencies) / len(latencies), 3) if latencies else None,
        "accepted_messages": int(accepted),
        # Un rejet de sécurité suppose que le paquet est arrivé et a échoué à un contrôle.
        # Un paquet abandonné par le canal est compté uniquement dans la perte réseau.
        "rejected_messages": len(security_rejections),
        "security_rejections": len(security_rejections),
        "undelivered_messages": len(dropped),
        "packet_loss_rate": round(len(dropped) / len(sent), 4) if sent else 0.0,
        "security_rejection_rate": round(len(security_rejections) / len(received), 4) if received else 0.0,
    }


def run_simulation(delay_ms=5, loss_rate=0.0, visual_delay=0.0, on_event=None):
    started, cpu_started = time.perf_counter(), time.process_time()
    ue, gnb, channel, auth_events = _build_authenticated_network(delay_ms, loss_rate, on_event)
    ue_console = ["UE initialisé.", "Authentification mutuelle RSA-PSS validée.",
                  "ECDH P-256 et HKDF-SHA-256 : session établie."]
    gnb_console = ["gNodeB initialisé.", "Signature UE vérifiée.",
                   "Signature gNodeB vérifiée.", "Contexte de sécurité bidirectionnel actif."]
    accepted = rejected = 0
    outgoing = ue.send_message("Bonjour gNodeB : demande de service sécurisée.")
    if visual_delay: time.sleep(visual_delay)
    received = gnb.receive_message(outgoing)
    if received is not None:
        accepted += 1
        gnb_console.append(f"Message UE accepté : {received}")
    else:
        rejected += 1
        gnb_console.append("Message UE non reçu ou rejeté.")
    if received is not None:
        incoming = gnb.send_message("gNodeB : identité authentifiée, canal sécurisé opérationnel.")
        if visual_delay: time.sleep(visual_delay)
        answer = ue.receive_message(incoming)
        if answer is not None:
            accepted += 1
            ue_console.append(f"Réponse gNodeB acceptée : {answer}")
        else:
            rejected += 1
            ue_console.append("Réponse gNodeB non reçue ou rejetée.")
    metrics = _metrics(channel, started, cpu_started, accepted, rejected)
    return {"success": accepted == 2, "events": channel.get_events(), "metrics": metrics,
            "ue_console": ue_console, "gnb_console": gnb_console,
            "summary": "Authentification mutuelle et échange bidirectionnel terminés.",
            "authentication": auth_events}


if __name__ == "__main__":
    import json
    print(json.dumps(run_simulation(), ensure_ascii=False, indent=2))
