"""Canal simulé UE ↔ gNodeB avec journal de transport explicite."""
import copy
import random
import time
import uuid
from datetime import datetime, timezone


class NetworkChannel:
    ENVELOPE_MARKER = "_channel_envelope"

    def __init__(self, delay_ms=0, loss_rate=0.0, seed=None, event_callback=None):
        if not isinstance(delay_ms, (int, float)) or delay_ms < 0:
            raise ValueError("delay_ms doit être positif ou nul.")
        if not isinstance(loss_rate, (int, float)) or not 0 <= loss_rate <= 1:
            raise ValueError("loss_rate doit être compris entre 0 et 1.")
        self.delay_ms = float(delay_ms)
        self.loss_rate = float(loss_rate)
        self._random = random.Random(seed)
        self.events = []
        self.event_callback = event_callback

    @staticmethod
    def _timestamp():
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _estimate_size(value):
        if isinstance(value, bytes): return len(value)
        if isinstance(value, str): return len(value.encode("utf-8"))
        if isinstance(value, bool): return 1
        if isinstance(value, int): return 4
        if isinstance(value, float): return 8
        if isinstance(value, dict):
            return sum(NetworkChannel._estimate_size(k) + NetworkChannel._estimate_size(v) for k, v in value.items())
        if isinstance(value, (list, tuple)):
            return sum(NetworkChannel._estimate_size(v) for v in value)
        if value is None: return 0
        return len(str(value).encode("utf-8"))

    @classmethod
    def is_envelope(cls, value):
        return isinstance(value, dict) and value.get(cls.ENVELOPE_MARKER) is True

    @staticmethod
    def _direction(source, destination):
        return f"{source} → {destination}"

    def _record_event(self, event_type, packet_id, source, destination, protocol,
                      size_bytes=None, latency_ms=None, metadata=None, details=None,
                      direction=None):
        event = {
            "event_id": str(uuid.uuid4()), "timestamp": self._timestamp(),
            "event_type": event_type, "packet_id": packet_id,
            "source": source, "destination": destination,
            "direction": direction or self._direction(source, destination) if destination else direction or f"Traitement local · {source}",
            "protocol": protocol, "size_bytes": size_bytes,
            "latency_ms": latency_ms, "metadata": copy.deepcopy(metadata or {}),
            "details": copy.deepcopy(details)
        }
        self.events.append(event)
        if self.event_callback:
            try: self.event_callback(copy.deepcopy(event))
            except Exception: pass
        return event

    def transmit(self, packet, source, destination, protocol="SIMULATED", metadata=None):
        if not source or not destination:
            raise ValueError("La source et la destination sont obligatoires.")
        packet_id = str(uuid.uuid4())
        payload = copy.deepcopy(packet)
        size_bytes = self._estimate_size(payload)
        dropped = self._random.random() < self.loss_rate
        envelope = {
            self.ENVELOPE_MARKER: True, "packet_id": packet_id,
            "source": source, "destination": destination, "protocol": protocol,
            "payload": payload, "size_bytes": size_bytes,
            "sent_at": self._timestamp(), "sent_monotonic": time.perf_counter(),
            "delay_ms": self.delay_ms, "dropped": dropped,
            "metadata": copy.deepcopy(metadata or {})
        }
        self._record_event("packet_sent", packet_id, source, destination, protocol,
                           size_bytes, metadata=metadata,
                           details="Paquet placé dans le canal.")
        if dropped:
            self._record_event("packet_dropped", packet_id, source, destination, protocol,
                               size_bytes, metadata=metadata,
                               details="Perte simulée par le canal.")
        return envelope

    def inject_replay(self, original_envelope, source="Attaquant"):
        """Injecte une nouvelle transmission contenant un ancien paquet protégé."""
        if not self.is_envelope(original_envelope):
            raise ValueError("Enveloppe originale invalide.")
        metadata = copy.deepcopy(original_envelope.get("metadata", {}))
        metadata.update({"attack_type": "replay", "replayed_packet_id": original_envelope["packet_id"],
                         "operation": "replay_injection"})
        return self.transmit(original_envelope["payload"], source,
                             original_envelope["destination"],
                             original_envelope["protocol"], metadata)

    def receive(self, envelope, receiver):
        if not self.is_envelope(envelope):
            raise ValueError("Enveloppe du canal invalide.")
        if receiver != envelope["destination"]:
            raise ValueError(f"Destination incorrecte : paquet destiné à {envelope['destination']}.")
        if envelope["dropped"]:
            return None
        delay_seconds = envelope["delay_ms"] / 1000
        if delay_seconds: time.sleep(delay_seconds)
        latency_ms = (time.perf_counter() - envelope["sent_monotonic"]) * 1000
        self._record_event(
            "packet_received", envelope["packet_id"], envelope["source"], receiver,
            envelope["protocol"], envelope["size_bytes"], round(latency_ms, 3),
            envelope["metadata"], "Paquet arrivé à destination.")
        return copy.deepcopy(envelope["payload"])

    def mark_modified(self, envelope, details="Un bit du texte chiffré a été inversé."):
        if not self.is_envelope(envelope):
            raise ValueError("Enveloppe du canal invalide.")
        self._record_event(
            "packet_modified", envelope["packet_id"], "Attaquant", envelope["destination"],
            envelope["protocol"], envelope["size_bytes"], metadata={**envelope.get("metadata", {}), "attack_type": "modification"},
            details=details, direction="UE → gNodeB (paquet altéré en transit)")

    def record_protocol_event(self, event_type, source, destination, protocol, title,
                              details, metadata=None, size_bytes=None, latency_ms=None,
                              direction=None):
        """Journalise un traitement local, une étape bilatérale ou une décision."""
        local = source == destination and source in {"UE", "gNodeB"}
        if local:
            direction = direction or f"Traitement local · {source}"
            destination_value = None
        elif source == "UE ↔ gNodeB" and destination == "UE ↔ gNodeB":
            direction = direction or "UE ↔ gNodeB"
            destination_value = "UE ↔ gNodeB"
        else:
            direction = direction or self._direction(source, destination)
            destination_value = destination
        return self._record_event(
            event_type, str(uuid.uuid4()), source, destination_value, protocol,
            size_bytes=size_bytes, latency_ms=latency_ms, metadata=metadata,
            details={"title": title, "details": details}, direction=direction)

    def get_events(self):
        return copy.deepcopy(self.events)

    def clear_events(self):
        self.events.clear()
