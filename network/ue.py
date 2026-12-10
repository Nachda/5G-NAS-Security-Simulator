"""Équipement utilisateur UE."""
from crypto.secure_message import send_secure_message, receive_secure_message
from network.channel import NetworkChannel


class UE:
    def __init__(self, security_context, identity="UE-001", channel=None):
        self.security_context = security_context
        self.identity = identity
        self.channel = channel

    def send_message(self, message):
        if self.channel is not None:
            text = message.decode("utf-8", errors="replace") if isinstance(message, bytes) else str(message)
            self.channel.record_protocol_event(
                "application_message", "UE", "UE", "Application locale / avant chiffrement",
                "Message applicatif préparé", text,
                metadata={"operation": "prepare_plaintext", "endpoint": "UE"})
        sequence = self.security_context.next_tx_sequence()
        packet = send_secure_message(message, self.security_context.tx_encryption_key,
            self.security_context.tx_mac_key, sequence, direction="UE->gNodeB")
        if self.channel is None:
            return packet
        return self.channel.transmit(packet, "UE", "gNodeB",
            "PDCP pédagogique / AES-CBC + AES-CMAC",
            {"sequence": sequence, "operation": "secure_data", "direction": "UE->gNodeB",
             "algorithm": packet["algorithm"], "protection": "encrypted", "integrity": True})

    def receive_message(self, packet):
        if NetworkChannel.is_envelope(packet):
            if self.channel is None:
                raise ValueError("Canal non configuré.")
            packet = self.channel.receive(packet, "UE")
            if packet is None:
                return None
        try:
            message = receive_secure_message(packet, self.security_context.rx_encryption_key,
                self.security_context.rx_mac_key, self.security_context, "gNodeB->UE")
            if self.channel is not None:
                self.channel.record_protocol_event(
                    "decryption_success", "UE", "UE", "AES-256-CBC / AES-CMAC",
                    "Message déchiffré et authentifié", message,
                    metadata={"operation": "decrypt_and_verify", "endpoint": "UE"})
            return message
        except (ValueError, TypeError, KeyError) as exc:
            print(f"[UE] Message rejeté : {exc}")
            if self.channel is not None:
                self.channel.record_protocol_event(
                    "security_rejection", "UE", "UE", "Contrôle d'intégrité / anti-rejeu",
                    "Message rejeté", str(exc),
                    metadata={"operation": "security_check", "endpoint": "UE"})
            return None
