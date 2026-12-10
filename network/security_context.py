"""Contexte de sécurité bidirectionnel avec clés séparées par sens."""
import secrets
import threading

AES_KEY_SIZE = 32
MAX_SEQUENCE_NUMBER = (2 ** 32) - 1


class SecurityContext:
    def __init__(self, tx_encryption_key: bytes, tx_mac_key: bytes,
                 rx_encryption_key: bytes, rx_mac_key: bytes,
                 initial_sequence: int = 0):
        keys = (tx_encryption_key, tx_mac_key, rx_encryption_key, rx_mac_key)
        if any(not isinstance(k, bytes) or len(k) != AES_KEY_SIZE for k in keys):
            raise ValueError("Chaque clé de session doit contenir 32 octets (AES-256).")
        if len(set(keys)) != 4:
            raise ValueError("Les clés de chiffrement, MAC et directions doivent être distinctes.")
        if isinstance(initial_sequence, bool) or not isinstance(initial_sequence, int) or not 0 <= initial_sequence <= MAX_SEQUENCE_NUMBER:
            raise ValueError("Numéro de séquence initial invalide.")
        self.tx_encryption_key, self.tx_mac_key = tx_encryption_key, tx_mac_key
        self.rx_encryption_key, self.rx_mac_key = rx_encryption_key, rx_mac_key
        # Alias de compatibilité pour les anciens exercices unidirectionnels.
        self.encryption_key, self.mac_key = tx_encryption_key, tx_mac_key
        self._tx_sequence = initial_sequence
        self._rx_sequence = initial_sequence
        self._lock = threading.Lock()

    def next_tx_sequence(self):
        with self._lock:
            if self._tx_sequence > MAX_SEQUENCE_NUMBER:
                raise OverflowError("Compteur d'émission épuisé : renouveler la session.")
            value = self._tx_sequence
            self._tx_sequence += 1
            return value

    def accept_rx_sequence(self, sequence):
        """Accepte un compteur strictement croissant, sans exiger la contiguïté.

        Un paquet perdu ou rejeté pour CMAC ne doit pas désynchroniser toute la
        session : le prochain compteur supérieur reste recevable. Tout compteur
        déjà consommé ou inférieur au dernier compteur accepté est rejeté.
        """
        if isinstance(sequence, bool) or not isinstance(sequence, int):
            return False
        with self._lock:
            if sequence < self._rx_sequence or sequence > MAX_SEQUENCE_NUMBER:
                return False
            self._rx_sequence = sequence + 1
            return True


def create_security_context_pair():
    """Provisionnement de test. En production, utiliser le handshake authentifié."""
    keys = [secrets.token_bytes(AES_KEY_SIZE) for _ in range(4)]
    ue = SecurityContext(keys[0], keys[1], keys[2], keys[3])
    gnb = SecurityContext(keys[2], keys[3], keys[0], keys[1])
    return ue, gnb


def create_contexts_from_material(material: bytes):
    if not isinstance(material, bytes) or len(material) != 128:
        raise ValueError("Le matériel de session doit contenir 128 octets.")
    k_ue_enc, k_ue_mac, k_gnb_enc, k_gnb_mac = (material[i:i+32] for i in range(0, 128, 32))
    return (
        SecurityContext(k_ue_enc, k_ue_mac, k_gnb_enc, k_gnb_mac),
        SecurityContext(k_gnb_enc, k_gnb_mac, k_ue_enc, k_ue_mac),
    )
