"""Station de base gNodeB."""
from crypto.secure_message import send_secure_message, receive_secure_message
from network.channel import NetworkChannel


class GNodeB:
    def __init__(self, security_context, identity="gNodeB-001", channel=None):
        self.security_context = security_context
        self.identity = identity
        self.channel = channel

    def receive_message(self, packet):
        if NetworkChannel.is_envelope(packet):
            if self.channel is None:
                raise ValueError("Canal non configuré.")
            packet = self.channel.receive(packet, "gNodeB")
            if packet is None:
                return None
        try:
            message = receive_secure_message(packet, self.security_context.rx_encryption_key,
                self.security_context.rx_mac_key, self.security_context, "UE->gNodeB")
            if self.channel is not None:
                self.channel.record_protocol_event(
                    "decryption_success", "gNodeB", "gNodeB", "AES-256-CBC / AES-CMAC",
                    "Message déchiffré et authentifié", message,
                    metadata={"operation": "decrypt_and_verify", "endpoint": "gNodeB"})
            return message
        except (ValueError, TypeError, KeyError) as exc:
            print(f"[gNodeB] Paquet rejeté : {exc}")
            if self.channel is not None:
                self.channel.record_protocol_event(
                    "security_rejection", "gNodeB", "gNodeB", "Contrôle d'intégrité / anti-rejeu",
                    "Paquet rejeté", str(exc),
                    metadata={"operation": "security_check", "endpoint": "gNodeB"})
            return None

    def send_message(self, message):
        if self.channel is not None:
            text = message.decode("utf-8", errors="replace") if isinstance(message, bytes) else str(message)
            self.channel.record_protocol_event(
                "application_message", "gNodeB", "gNodeB", "Application locale / avant chiffrement",
                "Message applicatif préparé", text,
                metadata={"operation": "prepare_plaintext", "endpoint": "gNodeB"})
        sequence = self.security_context.next_tx_sequence()
        packet = send_secure_message(message, self.security_context.tx_encryption_key,
            self.security_context.tx_mac_key, sequence, direction="gNodeB->UE")
        if self.channel is None:
            return packet
        return self.channel.transmit(packet, "gNodeB", "UE",
            "PDCP pédagogique / AES-CBC + AES-CMAC",
            {"sequence": sequence, "operation": "secure_data", "direction": "gNodeB->UE",
             "algorithm": packet["algorithm"], "protection": "encrypted", "integrity": True})
