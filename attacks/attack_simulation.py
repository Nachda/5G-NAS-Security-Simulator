"""Scénarios d'attaque sur la liaison sécurisée UE ↔ gNodeB."""
import copy
import time
from network.simulation import _build_authenticated_network, _metrics
from network.channel import NetworkChannel


def _modify_packet(envelope, channel):
    attacked = copy.deepcopy(envelope)
    if not NetworkChannel.is_envelope(attacked):
        raise ValueError("Le scénario attend une enveloppe du canal.")
    payload = attacked["payload"]
    cipher = bytearray(payload["ciphertext"])
    if not cipher:
        raise ValueError("Texte chiffré vide.")
    cipher[0] ^= 1
    payload["ciphertext"] = bytes(cipher)
    channel.mark_modified(attacked)
    return attacked


def run_modification_only(visual_delay=0.0, on_event=None):
    started, cpu_started = time.perf_counter(), time.process_time()
    ue, gnb, channel, _ = _build_authenticated_network(event_callback=on_event)

    original = ue.send_message("Message confidentiel destiné au gNodeB.")
    altered = _modify_packet(original, channel)
    if visual_delay: time.sleep(visual_delay)
    rejected = gnb.receive_message(altered) is None

    # L'UE émet ensuite un NOUVEAU paquet intact : on ne redélivre pas l'ancien.
    fresh = ue.send_message("Nouveau message intact après détection de l'altération.")
    if visual_delay: time.sleep(visual_delay)
    accepted_message = gnb.receive_message(fresh)
    accepted = accepted_message is not None
    channel.record_protocol_event(
        "security_decision", "gNodeB", "gNodeB", "AES-CMAC",
        "Tentative de modification bloquée" if rejected else "Échec de détection",
        "Le tag CMAC du paquet altéré ne correspond plus au contenu reçu.",
        metadata={"operation": "integrity_decision", "accepted": not rejected})

    metrics = _metrics(channel, started, cpu_started, int(accepted), int(rejected))
    return {"success": rejected and accepted, "events": channel.get_events(), "metrics": metrics,
        "ue_console": ["Premier paquet émis.", "Après le rejet, l'UE émet un nouveau paquet intact."],
        "gnb_console": ["Paquet altéré rejeté avant déchiffrement." if rejected else "ALERTE : paquet altéré accepté.",
                        "Nouveau paquet intact accepté." if accepted else "Nouveau paquet intact rejeté."],
        "summary": "La modification est détectée par AES-CMAC ; un nouveau paquet intact est ensuite accepté."}


def run_replay_only(visual_delay=0.0, on_event=None):
    started, cpu_started = time.perf_counter(), time.process_time()
    ue, gnb, channel, _ = _build_authenticated_network(event_callback=on_event)

    original = ue.send_message("Message original à transmettre une seule fois.")
    if visual_delay: time.sleep(visual_delay)
    first = gnb.receive_message(original)

    channel.record_protocol_event(
        "attack_attempt", "Attaquant", "gNodeB", "Replay",
        "Tentative de rejeu", "L'attaquant injecte une nouvelle transmission contenant un ancien paquet.",
        metadata={"operation": "replay_attempt", "original_packet_id": original["packet_id"]})
    replay = channel.inject_replay(original, source="Attaquant")
    if visual_delay: time.sleep(visual_delay)
    replay_result = gnb.receive_message(replay)
    rejected = replay_result is None

    next_packet = ue.send_message("Message légitime suivant.")
    if visual_delay: time.sleep(visual_delay)
    next_result = gnb.receive_message(next_packet)
    accepted = int(first is not None) + int(next_result is not None)
    success = first is not None and rejected and next_result is not None
    metrics = _metrics(channel, started, cpu_started, accepted, int(rejected))
    return {"success": success, "events": channel.get_events(), "metrics": metrics,
        "ue_console": ["Message initial émis.", "Message légitime suivant émis après la tentative de rejeu."],
        "gnb_console": ["Premier message accepté." if first else "Premier message rejeté.",
                        "Rejeu rejeté : numéro de séquence déjà consommé." if rejected else "ALERTE : rejeu accepté.",
                        "Message suivant accepté." if next_result else "Message suivant rejeté."],
        "summary": "Le compteur de séquence bloque le rejeu sans désynchroniser la session."}


def run_attack_simulation():
    modification = run_modification_only()
    replay = run_replay_only()
    return {"success": modification["success"] and replay["success"],
            "modification": modification, "replay": replay,
            "events": modification["events"] + replay["events"],
            "summary": "Campagne de tests : modification et rejeu."}
